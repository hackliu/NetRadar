package alive

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"scantool/internal/model"
	"scantool/internal/netutil"
)

// ScanAlive runs host alive detection against targets received from targetCh
// using the probe methods configured in cfg. It returns a channel that
// receives one AliveResult per target.
//
// The function orchestrates a worker pool controlled by cfg.ConcurrentHosts.
// Each worker runs the configured probes against a single target and merges
// the results into a final AliveResult with a confidence score computed
// according to the hybrid mode rules.
//
// ARP fast path: when an ARP probe succeeds, remaining probes for that
// target are skipped because the host is confirmed alive on the local
// segment with high certainty.
//
// The returned channel is closed when all targets have been processed or
// the context is cancelled. Callers should drain the channel or cancel
// the context to stop the scan.
func ScanAlive(ctx context.Context, targetCh <-chan netip.Addr, cfg model.AliveConfig) <-chan model.AliveResult {
	resultCh := make(chan model.AliveResult, cfg.ConcurrentHosts)

	go func() {
		defer close(resultCh)

		reg := BuildDefaultRegistry(cfg, nil)
		probes := reg.CreateCombinator(methodNames(cfg.Methods))

		if len(probes) == 0 {
			getLogger().Warn("no alive probes configured, scan will mark all targets offline")
			// Drain targets and report all as offline
			for target := range targetCh {
				select {
				case <-ctx.Done():
					return
				case resultCh <- model.AliveResult{
					IP:        target,
					Alive:     false,
					Confidence: 0,
					Timestamp: time.Now(),
				}:
				}
			}
			return
		}

		getLogger().Info("starting alive scan",
			"probes", len(probes),
			"methods", methodNames(cfg.Methods),
			"concurrency", cfg.ConcurrentHosts,
			"hybrid_mode", cfg.HybridMode,
			"timeout", cfg.Timeout.String(),
		)

		// Determine if ARP is among the probes for fast-path optimization
		hasARP := false
		for _, probe := range probes {
			if probe.Name() == string(model.AliveARP) {
				hasARP = true
				break
			}
		}

		var wg sync.WaitGroup
		sem := make(chan struct{}, cfg.ConcurrentHosts)

		targetCount := 0
		aliveCount := 0

		for target := range targetCh {
			select {
			case <-ctx.Done():
				wg.Wait()
				return
			case sem <- struct{}{}:
			}

			wg.Add(1)
			targetCount++

			go func(t netip.Addr) {
				defer wg.Done()
				defer func() { <-sem }()

				result := probeTarget(ctx, t, probes, cfg, hasARP)

				if result.Alive {
					aliveCount++
				}

				select {
				case resultCh <- result:
				case <-ctx.Done():
				}
			}(target)
		}

		wg.Wait()

		getLogger().Info("alive scan completed",
			"targets", targetCount,
			"alive", aliveCount,
		)
	}()

	return resultCh
}

// ScanAliveWithOUI runs alive detection with OUI vendor lookup support.
// The ouiDB parameter is used by the ARP probe to resolve MAC addresses
// to vendor names.
func ScanAliveWithOUI(
	ctx context.Context,
	targetCh <-chan netip.Addr,
	cfg model.AliveConfig,
	ouiDB OuiLookup,
) <-chan model.AliveResult {
	resultCh := make(chan model.AliveResult, cfg.ConcurrentHosts)

	go func() {
		defer close(resultCh)

		reg := BuildDefaultRegistry(cfg, ouiDB)
		probes := reg.CreateCombinator(methodNames(cfg.Methods))

		if len(probes) == 0 {
			getLogger().Warn("no alive probes configured, scan will mark all targets offline")
			for target := range targetCh {
				select {
				case <-ctx.Done():
					return
				case resultCh <- model.AliveResult{
					IP:        target,
					Alive:     false,
					Confidence: 0,
					Timestamp: time.Now(),
				}:
				}
			}
			return
		}

		hasARP := false
		for _, probe := range probes {
			if probe.Name() == string(model.AliveARP) {
				hasARP = true
				break
			}
		}

		var wg sync.WaitGroup
		sem := make(chan struct{}, cfg.ConcurrentHosts)

		targetCount := 0
		aliveCount := 0

		for target := range targetCh {
			select {
			case <-ctx.Done():
				wg.Wait()
				return
			case sem <- struct{}{}:
			}

			wg.Add(1)
			targetCount++

			go func(t netip.Addr) {
				defer wg.Done()
				defer func() { <-sem }()

				result := probeTarget(ctx, t, probes, cfg, hasARP)

				if result.Alive {
					aliveCount++
				}

				select {
				case resultCh <- result:
				case <-ctx.Done():
				}
			}(target)
		}

		wg.Wait()

		getLogger().Info("alive scan with OUI completed",
			"targets", targetCount,
			"alive", aliveCount,
		)
	}()

	return resultCh
}

// probeTarget runs all configured probes against a single target and merges
// the results into a final AliveResult. It respects the ARP fast path
// optimization and hybrid mode confidence scoring.
func probeTarget(
	ctx context.Context,
	target netip.Addr,
	probes []AliveProbe,
	cfg model.AliveConfig,
	hasARP bool,
) model.AliveResult {
	var outcomes []probeOutcome
	arpHit := false

	for _, probe := range probes {
		// ARP fast path: if ARP already succeeded, skip remaining probes
		if arpHit && probe.Name() != string(model.AliveARP) {
			getLogger().Debug("arp fast path: skipping probe",
				"probe", probe.Name(),
				"target", target.String(),
			)
			continue
		}

		select {
		case <-ctx.Done():
			return model.AliveResult{
				IP:        target,
				Alive:     false,
				Confidence: 0,
				Timestamp: time.Now(),
			}
		default:
		}

		probeCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
		probeResult, err := probe.Probe(probeCtx, target)
		cancel()

		outcome := probeOutcome{
			name:     probe.Name(),
			alive:    probeResult.Alive,
			latency:  probeResult.Latency,
			ttl:      probeResult.TTL,
			hopLimit: probeResult.HopLimit,
			mac:      probeResult.MAC,
			hostname: probeResult.Hostname,
			err:      err,
		}
		outcomes = append(outcomes, outcome)

		if probeResult.Alive {
			if probe.Name() == string(model.AliveARP) {
				arpHit = true
				getLogger().Debug("arp hit: fast path activated",
					"target", target.String(),
					"mac", probeResult.MAC.String(),
				)
			}
		}

		// Rate limit between probe types if packet interval is configured
		if cfg.PacketInterval > 0 && len(outcomes) < len(probes) {
			select {
			case <-time.After(cfg.PacketInterval):
			case <-ctx.Done():
				return model.AliveResult{
					IP:        target,
					Alive:     false,
					Confidence: 0,
					Timestamp: time.Now(),
				}
			}
		}
	}

	return mergeOutcomes(target, outcomes, cfg)
}

// mergeOutcomes combines multiple probe outcomes into a single AliveResult
// with a computed confidence score based on hybrid mode rules:
//
//   - 2 or more probes alive: high confidence (80-100)
//   - 1 probe alive: medium confidence (50-79)
//   - 0 probes alive: offline (0 confidence)
func mergeOutcomes(target netip.Addr, outcomes []probeOutcome, cfg model.AliveConfig) model.AliveResult {
	result := model.AliveResult{
		IP:        target,
		Timestamp: time.Now(),
	}

	// Collect successful outcomes
	var aliveOutcomes []probeOutcome
	var methodNames []string
	var bestLatency time.Duration
	var macAddr net.HardwareAddr
	var hostname string
	var ttl, hopLimit uint8

	for _, o := range outcomes {
		if o.alive {
			aliveOutcomes = append(aliveOutcomes, o)
			methodNames = append(methodNames, o.name)

			// Track best (lowest) latency
			if bestLatency == 0 || (o.latency > 0 && o.latency < bestLatency) {
				bestLatency = o.latency
			}

			// Pick up MAC address from ARP
			if len(o.mac) > 0 && len(macAddr) == 0 {
				macAddr = o.mac
			}

			// Pick up hostname
			if o.hostname != "" && hostname == "" {
				hostname = o.hostname
			}

			// Pick up TTL (prefer non-zero)
			if o.ttl > 0 && ttl == 0 {
				ttl = o.ttl
			}

			// Pick up Hop Limit (prefer non-zero)
			if o.hopLimit > 0 && hopLimit == 0 {
				hopLimit = o.hopLimit
			}
		}
	}

	aliveCount := len(aliveOutcomes)

	if aliveCount == 0 {
		result.Alive = false
		result.Confidence = 0
		return result
	}

	result.Alive = true
	result.Methods = methodNames
	result.Latency = bestLatency
	result.MAC = macAddr
	result.Hostname = hostname
	result.TTL = ttl
	result.HopLimit = hopLimit
	result.Confidence = computeConfidence(outcomes, cfg.HybridMode)

	// Apply confidence threshold — if minimum confidence not met,
	// mark as not alive
	if cfg.ConfidenceThreshold > 0 && result.Confidence < cfg.ConfidenceThreshold {
		result.Alive = false
		result.Confidence = 0
	}

	return result
}

// ScanTargets is a convenience function that accepts a slice of target
// addresses instead of a channel. It converts the slice to a channel
// internally and returns a channel of results.
func ScanTargets(
	ctx context.Context,
	targets []netip.Addr,
	cfg model.AliveConfig,
) <-chan model.AliveResult {
	targetCh := make(chan netip.Addr, len(targets))
	for _, t := range targets {
		targetCh <- t
	}
	close(targetCh)
	return ScanAlive(ctx, targetCh, cfg)
}

// ScanTargetsWithOUI is a convenience function that accepts a slice of
// targets and an OUI database for MAC vendor lookups.
func ScanTargetsWithOUI(
	ctx context.Context,
	targets []netip.Addr,
	cfg model.AliveConfig,
	ouiDB OuiLookup,
) <-chan model.AliveResult {
	targetCh := make(chan netip.Addr, len(targets))
	for _, t := range targets {
		targetCh <- t
	}
	close(targetCh)
	return ScanAliveWithOUI(ctx, targetCh, cfg, ouiDB)
}

// CollectResults drains the result channel and returns all results as a slice.
// The function blocks until the channel is closed or the context is cancelled.
// If the context is cancelled, partial results collected so far are returned.
func CollectResults(ctx context.Context, resultCh <-chan model.AliveResult) []model.AliveResult {
	var results []model.AliveResult
	for {
		select {
		case <-ctx.Done():
			return results
		case result, ok := <-resultCh:
			if !ok {
				return results
			}
			results = append(results, result)
		}
	}
}

// IsLocalSubnet checks whether the given target is on a local subnet
// according to the system's network interfaces. ARP probing is only
// effective for local-subnet targets.
func IsLocalSubnet(target netip.Addr) bool {
	if !netutil.IsIPv4(target) {
		return false
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			if ipnet.Contains(target.AsSlice()) {
				return true
			}
		}
	}
	return false
}

// FilterLocalSubnet returns only the targets that are on a local subnet,
// suitable for ARP probing.
func FilterLocalSubnet(targets []netip.Addr) []netip.Addr {
	var local []netip.Addr
	for _, t := range targets {
		if IsLocalSubnet(t) {
			local = append(local, t)
		}
	}
	return local
}

// GuessOS attempts to identify the operating system from the TTL or
// Hop Limit value extracted during alive detection.
func GuessOS(result model.AliveResult) string {
	if result.TTL > 0 {
		return netutil.TTLToOS(result.TTL)
	}
	if result.HopLimit > 0 {
		return netutil.HopLimitToOS(result.HopLimit)
	}
	return "Unknown"
}

// CountAlive counts the number of alive hosts in a slice of results.
func CountAlive(results []model.AliveResult) int {
	count := 0
	for _, r := range results {
		if r.Alive {
			count++
		}
	}
	return count
}

// FilterAlive returns only the alive results from a slice.
func FilterAlive(results []model.AliveResult) []model.AliveResult {
	var alive []model.AliveResult
	for _, r := range results {
		if r.Alive {
			alive = append(alive, r)
		}
	}
	return alive
}

// FilterByConfidence returns results meeting or exceeding the given
// confidence threshold.
func FilterByConfidence(results []model.AliveResult, minConfidence int) []model.AliveResult {
	var filtered []model.AliveResult
	for _, r := range results {
		if r.Confidence >= minConfidence {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

// Summary contains aggregate statistics from an alive scan.
type Summary struct {
	Total      int           `json:"total"`
	Alive      int           `json:"alive"`
	Offline    int           `json:"offline"`
	HighConf   int           `json:"high_confidence"`
	MedConf    int           `json:"medium_confidence"`
	LowConf    int           `json:"low_confidence"`
	AvgLatency time.Duration `json:"avg_latency"`
	MinLatency time.Duration `json:"min_latency"`
	MaxLatency time.Duration `json:"max_latency"`
}

// ComputeSummary calculates aggregate statistics from a set of alive results.
func ComputeSummary(results []model.AliveResult) Summary {
	s := Summary{Total: len(results)}

	var totalLatency time.Duration
	var latencyCount int

	for _, r := range results {
		if r.Alive {
			s.Alive++
			if r.Confidence >= 80 {
				s.HighConf++
			} else if r.Confidence >= 50 {
				s.MedConf++
			} else {
				s.LowConf++
			}
			if r.Latency > 0 {
				totalLatency += r.Latency
				latencyCount++
				if s.MinLatency == 0 || r.Latency < s.MinLatency {
					s.MinLatency = r.Latency
				}
				if r.Latency > s.MaxLatency {
					s.MaxLatency = r.Latency
				}
			}
		} else {
			s.Offline++
		}
	}

	if latencyCount > 0 {
		s.AvgLatency = totalLatency / time.Duration(latencyCount)
	}

	return s
}
