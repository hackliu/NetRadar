package alive

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"time"

	"scantool/internal/model"
)

// TCPConfig holds the tuning parameters for TCP connect probes.
type TCPConfig struct {
	// Ports is the list of TCP ports to probe. If empty, DefaultTCPPorts is used.
	Ports []int

	// Timeout is the per-connection-attempt dial timeout.
	Timeout time.Duration

	// SourceIP optionally overrides the local address used for outbound connections.
	SourceIP string
}

// DefaultTCPPorts is the standard set of TCP ports probed when no custom
// port list is configured.
var DefaultTCPPorts = []int{80, 443, 445, 22, 3389, 8080, 135}

// DefaultTCPConfig returns a conservative default TCP probe configuration.
func DefaultTCPConfig() TCPConfig {
	return TCPConfig{
		Ports:    DefaultTCPPorts,
		Timeout:  2 * time.Second,
		SourceIP: "",
	}
}

// TCPProbe attempts TCP connections to a configurable list of ports.
// The host is considered alive as soon as any port accepts the TCP handshake.
type TCPProbe struct {
	cfg TCPConfig
}

// NewTCPProbe creates a TCP probe with the given configuration.
func NewTCPProbe(cfg TCPConfig) *TCPProbe {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	if len(cfg.Ports) == 0 {
		cfg.Ports = DefaultTCPPorts
	}
	return &TCPProbe{cfg: cfg}
}

// Name returns the probe identifier matching model.AliveTCP.
func (p *TCPProbe) Name() string {
	return string(model.AliveTCP)
}

// Priority returns 1 so TCP runs after faster ICMP/ARP probes but before UDP.
func (p *TCPProbe) Priority() int {
	return 1
}

// Probe attempts TCP connections to each configured port in sequence.
// On the first successful connection the target is reported alive and
// remaining ports are skipped. If all ports fail to connect the target
// is reported as not alive by this probe.
func (p *TCPProbe) Probe(ctx context.Context, target netip.Addr) (model.AliveResult, error) {
	result := model.AliveResult{
		IP:        target,
		Timestamp: time.Now(),
	}

	ports := p.cfg.Ports
	if len(ports) == 0 {
		ports = DefaultTCPPorts
	}

	var localAddr *net.TCPAddr
	if p.cfg.SourceIP != "" {
		src, err := netip.ParseAddr(p.cfg.SourceIP)
		if err == nil {
			localAddr = &net.TCPAddr{IP: src.AsSlice()}
		}
	}

	dialer := net.Dialer{
		Timeout:   p.cfg.Timeout,
		LocalAddr: localAddr,
	}

	for _, port := range ports {
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		default:
		}

		addr := net.JoinHostPort(target.String(), strconv.Itoa(port))

		start := time.Now()
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		elapsed := time.Since(start)

		if err != nil {
			getLogger().Debug("tcp connect refused",
				"target", target.String(),
				"port", port,
				"error", err.Error(),
			)
			continue
		}

		conn.Close()

		result.Alive = true
		result.Latency = elapsed
		result.Methods = []string{string(model.AliveTCP)}
		result.Timestamp = time.Now()

		getLogger().Debug("tcp connect succeeded",
			"target", target.String(),
			"port", port,
			"latency", elapsed.String(),
		)

		return result, nil
	}

	return result, nil
}

// Ports returns the configured port list for this probe.
func (p *TCPProbe) Ports() []int {
	result := make([]int, len(p.cfg.Ports))
	copy(result, p.cfg.Ports)
	return result
}
