// Package alive provides the host alive detection engine for the scantool application.
// It supports multiple detection methods including ICMP ping, TCP connect, ARP, and UDP probing,
// with hybrid-mode confidence scoring that combines results from multiple probe types.
package alive

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"scantool/internal/logger"
	"scantool/internal/model"
)

// Package-level logger used by all probe implementations.
// Call SetLogger before any probe activity to configure output.
var log *logger.Logger

// SetLogger configures the package-level logger for all alive detection components.
func SetLogger(l *logger.Logger) {
	log = l
}

func getLogger() *logger.Logger {
	if log == nil {
		log = logger.NewDefault()
	}
	return log
}

// AliveProbe defines the interface that every host alive detection method must implement.
// Each probe independently determines whether a target IP address is reachable and
// gathers metadata such as latency, TTL, and MAC address.
type AliveProbe interface {
	// Name returns the unique identifier for this probe method.
	// The name must match one of the model.AliveMethod constant values.
	Name() string

	// Probe attempts to detect whether the target address is alive using this probe's method.
	// It returns an AliveResult populated with the probe's findings, or an error if the
	// probe could not be executed at all (e.g. missing privileges).
	// A non-nil error does not necessarily mean the target is down — it means the probe
	// itself failed to run. Check result.Alive to determine liveness.
	Probe(ctx context.Context, target netip.Addr) (model.AliveResult, error)

	// Priority returns the execution order of this probe. Lower values run first.
	// Probes with the same priority may run concurrently when hybrid mode is active.
	Priority() int
}

// ProbeRegistry manages a collection of alive probes and provides lookup
// and combinator creation for running multiple probes against targets.
type ProbeRegistry struct {
	mu     sync.RWMutex
	probes map[string]AliveProbe
}

// NewProbeRegistry creates an empty probe registry.
func NewProbeRegistry() *ProbeRegistry {
	return &ProbeRegistry{
		probes: make(map[string]AliveProbe),
	}
}

// Register adds a probe to the registry under its Name().
// If a probe with the same name already exists, it is replaced.
func (r *ProbeRegistry) Register(p AliveProbe) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.probes[p.Name()] = p
}

// Get returns the probe registered under the given name, and a boolean
// indicating whether one was found.
func (r *ProbeRegistry) Get(name string) (AliveProbe, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.probes[name]
	return p, ok
}

// Remove unregisters the probe with the given name.
func (r *ProbeRegistry) Remove(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.probes, name)
}

// Names returns all registered probe names.
func (r *ProbeRegistry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.probes))
	for name := range r.probes {
		names = append(names, name)
	}
	return names
}

// GetByNames returns the probes matching the given names, sorted by priority (ascending).
// Unknown names are silently skipped.
func (r *ProbeRegistry) GetByNames(names []string) []AliveProbe {
	r.mu.RLock()
	defer r.mu.RUnlock()
	probes := make([]AliveProbe, 0, len(names))
	for _, name := range names {
		if p, ok := r.probes[name]; ok {
			probes = append(probes, p)
		}
	}
	sort.Slice(probes, func(i, j int) bool {
		return probes[i].Priority() < probes[j].Priority()
	})
	return probes
}

// CreateCombinator produces a slice of probes from a list of method names,
// using the registry to resolve each name. Probes are returned in priority order.
// It also returns a separate list of method name strings used by callers for
// display purposes.
func (r *ProbeRegistry) CreateCombinator(methodNames []string) []AliveProbe {
	return r.GetByNames(methodNames)
}

// BuildDefaultRegistry creates a ProbeRegistry pre-populated with standard probe
// implementations configured with the given AliveConfig.
func BuildDefaultRegistry(cfg model.AliveConfig, ouiDB OuiLookup) *ProbeRegistry {
	reg := NewProbeRegistry()

	// ICMP probe
	icmpProbe := NewICMPProbe(ICMPConfig{
		Timeout:        cfg.Timeout,
		MaxRetries:     cfg.MaxRetries,
		EnableTTL:      cfg.EnableTTLAnalysis,
		PacketInterval: cfg.PacketInterval,
		SourceIP:       cfg.SourceIP,
	})
	reg.Register(icmpProbe)

	// TCP probe
	tcpProbe := NewTCPProbe(TCPConfig{
		Ports:    cfg.TCPPorts,
		Timeout:  cfg.Timeout,
		SourceIP: cfg.SourceIP,
	})
	reg.Register(tcpProbe)

	// UDP probe
	udpProbe := NewUDPProbe(UDPConfig{
		Ports:    cfg.UDPPorts,
		Timeout:  cfg.Timeout,
		SourceIP: cfg.SourceIP,
	})
	reg.Register(udpProbe)

	// ARP probe
	arpProbe := NewARPProbe(ARPConfig{
		Timeout:         cfg.Timeout,
		SourceInterface: cfg.SourceInterface,
		SourceIP:        cfg.SourceIP,
		OuiDB:           ouiDB,
	})
	reg.Register(arpProbe)

	return reg
}

// OuiLookup defines the interface for MAC vendor lookup used by ARP probes.
// scantool/internal/oui.Database satisfies this interface.
type OuiLookup interface {
	Lookup(mac net.HardwareAddr) string
}

// methodNames converts model.AliveMethod values to their string representations.
func methodNames(methods []model.AliveMethod) []string {
	names := make([]string, len(methods))
	for i, m := range methods {
		names[i] = string(m)
	}
	return names
}

// computeConfidence calculates the confidence score for a set of probe results
// based on the hybrid mode configuration.
func computeConfidence(results []probeOutcome, hybridMode bool) int {
	aliveCount := 0
	for _, r := range results {
		if r.alive {
			aliveCount++
		}
	}

	if aliveCount == 0 {
		return 0
	}

	if !hybridMode {
		return 100
	}

	switch {
	case aliveCount >= 2:
		// High confidence: 80-100, scaling with number of probes
		confidence := 80 + (aliveCount-2)*5
		if confidence > 100 {
			confidence = 100
		}
		return confidence
	case aliveCount == 1:
		// Medium confidence: 50-79, influenced by latency
		var bestLatency time.Duration
		for _, r := range results {
			if r.alive && (bestLatency == 0 || r.latency < bestLatency) {
				bestLatency = r.latency
			}
		}
		confidence := 50
		if bestLatency > 0 {
			ms := bestLatency.Milliseconds()
			switch {
			case ms < 10:
				confidence += 25
			case ms < 50:
				confidence += 15
			case ms < 200:
				confidence += 5
			default:
				confidence += 0
			}
		}
		if confidence > 79 {
			confidence = 79
		}
		return confidence
	default:
		return 0
	}
}

// probeOutcome is an internal type capturing the result of a single probe execution.
type probeOutcome struct {
	alive   bool
	name    string
	latency time.Duration
	ttl     uint8
	hopLimit uint8
	mac     net.HardwareAddr
	hostname string
	err     error
}
