package alive

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"time"

	"scantool/internal/model"
)

// UDPConfig holds the tuning parameters for UDP ping probes.
type UDPConfig struct {
	// Ports is the list of UDP ports to probe. If empty, DefaultUDPPorts is used.
	Ports []int

	// Timeout is the per-port dial and read timeout.
	Timeout time.Duration

	// SourceIP optionally overrides the local address used for outbound datagrams.
	SourceIP string
}

// DefaultUDPPorts is the standard set of UDP ports probed when no custom
// port list is configured. These ports are commonly open or elicit ICMP
// Port Unreachable responses from live hosts.
var DefaultUDPPorts = []int{53, 161, 123, 137, 138, 500, 1900, 4500, 5353}

// DefaultUDPConfig returns a conservative default UDP probe configuration.
func DefaultUDPConfig() UDPConfig {
	return UDPConfig{
		Ports:    DefaultUDPPorts,
		Timeout:  2 * time.Second,
		SourceIP: "",
	}
}

// UDPProbe sends UDP datagrams to a configurable list of ports to determine
// host liveness. It relies on two signals:
//
//  1. An ICMP Destination Unreachable (Port Unreachable) response, which
//     indicates the host is alive but the UDP port is closed. The local
//     kernel translates this into a connection error on the UDP socket.
//
//  2. An actual UDP response from the target, which indicates the host is
//     alive and the port is open.
//
// UDP probing is an indirect method useful when ICMP is blocked or when
// targets filter TCP SYN packets.
type UDPProbe struct {
	cfg UDPConfig
}

// NewUDPProbe creates a UDP probe with the given configuration.
func NewUDPProbe(cfg UDPConfig) *UDPProbe {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	if len(cfg.Ports) == 0 {
		cfg.Ports = DefaultUDPPorts
	}
	return &UDPProbe{cfg: cfg}
}

// Name returns the probe identifier matching model.AliveUDP.
func (p *UDPProbe) Name() string {
	return string(model.AliveUDP)
}

// Priority returns 2 so UDP runs after ICMP/ARP and TCP probes.
func (p *UDPProbe) Priority() int {
	return 2
}

// Probe sends UDP datagrams to each configured port. The target is
// considered alive if any port elicits an ICMP Destination Unreachable
// response (kernel translation: "connection refused") or returns a UDP
// response.
func (p *UDPProbe) Probe(ctx context.Context, target netip.Addr) (model.AliveResult, error) {
	result := model.AliveResult{
		IP:        target,
		Timestamp: time.Now(),
	}

	ports := p.cfg.Ports
	if len(ports) == 0 {
		ports = DefaultUDPPorts
	}

	var localAddr *net.UDPAddr
	if p.cfg.SourceIP != "" {
		src, err := netip.ParseAddr(p.cfg.SourceIP)
		if err == nil {
			localAddr = &net.UDPAddr{IP: src.AsSlice()}
		}
	}

	dialer := net.Dialer{
		Timeout:   p.cfg.Timeout,
		LocalAddr: localAddr,
	}

	probeData := buildUDPProbeData()

	for _, port := range ports {
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		default:
		}

		addr := net.JoinHostPort(target.String(), strconv.Itoa(port))

		start := time.Now()

		conn, err := dialer.DialContext(ctx, "udp", addr)
		if err != nil {
			getLogger().Debug("udp dial failed",
				"target", target.String(),
				"port", port,
				"error", err.Error(),
			)
			continue
		}

		// Send probe data
		if _, err := conn.Write(probeData); err != nil {
			conn.Close()
			getLogger().Debug("udp send failed",
				"target", target.String(),
				"port", port,
				"error", err.Error(),
			)
			continue
		}

		// Set a read deadline so we don't block forever
		conn.SetReadDeadline(time.Now().Add(p.cfg.Timeout))

		// Try to read a response (or an ICMP error)
		recvBuf := make([]byte, 4096)
		n, err := conn.Read(recvBuf)

		conn.Close()
		elapsed := time.Since(start)

		if err != nil {
			// Check if this is an ICMP-related error indicating the host is alive
			if isICMPUnreachableError(err) {
				result.Alive = true
				result.Latency = elapsed
				result.Methods = []string{string(model.AliveUDP)}
				result.Timestamp = time.Now()

				getLogger().Debug("udp icmp unreachable (host alive)",
					"target", target.String(),
					"port", port,
					"latency", elapsed.String(),
				)

				return result, nil
			}

			// Other errors (timeout, network down, etc.) are inconclusive
			getLogger().Debug("udp read error",
				"target", target.String(),
				"port", port,
				"error", err.Error(),
			)
			continue
		}

		// We received actual data — host is definitely alive
		if n > 0 {
			result.Alive = true
			result.Latency = elapsed
			result.Methods = []string{string(model.AliveUDP)}
			result.Timestamp = time.Now()

			getLogger().Debug("udp response received",
				"target", target.String(),
				"port", port,
				"bytes", n,
				"latency", elapsed.String(),
			)

			return result, nil
		}
	}

	return result, nil
}

// Ports returns the configured port list for this probe.
func (p *UDPProbe) Ports() []int {
	result := make([]int, len(p.cfg.Ports))
	copy(result, p.cfg.Ports)
	return result
}

// buildUDPProbeData creates a small, safe payload for UDP probe datagrams.
func buildUDPProbeData() []byte {
	// Simple probe payload: a timestamp and magic bytes to help identify
	// our probe in captured traffic.
	now := time.Now().UnixNano()
	data := make([]byte, 16)
	data[0] = 0x73 // 's'
	data[1] = 0x63 // 'c'
	data[2] = 0x61 // 'a'
	data[3] = 0x6e // 'n'
	data[4] = byte(now >> 56)
	data[5] = byte(now >> 48)
	data[6] = byte(now >> 40)
	data[7] = byte(now >> 32)
	data[8] = byte(now >> 24)
	data[9] = byte(now >> 16)
	data[10] = byte(now >> 8)
	data[11] = byte(now)
	data[12] = 0x00
	data[13] = 0x00
	data[14] = 0x00
	data[15] = 0x00
	return data
}

// isICMPUnreachableError checks whether a network error is the kernel's
// translation of an ICMP Destination Unreachable message. On most platforms
// this appears as "connection refused" or "no route to host" on a connected
// UDP socket.
func isICMPUnreachableError(err error) bool {
	if err == nil {
		return false
	}

	// Check for timeout — not an unreachable indication
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return false
	}

	errStr := err.Error()

	// Common error strings indicating ICMP unreachable was received:
	// - "connection refused" (ICMP Port Unreachable)
	// - "no route to host" (ICMP Host Unreachable)
	// - "network is unreachable" (ICMP Network Unreachable)
	// - "host is unreachable"
	switch {
	case containsFold(errStr, "connection refused"):
		return true
	case containsFold(errStr, "no route to host"):
		return true
	case containsFold(errStr, "network is unreachable"):
		return true
	case containsFold(errStr, "host is unreachable"):
		return true
	case containsFold(errStr, "destination unreachable"):
		return true
	case containsFold(errStr, "port unreachable"):
		return true
	}

	// On Windows, ICMP errors may appear with specific error codes
	if opErr, ok := err.(*net.OpError); ok {
		if opErr.Err != nil {
			opErrStr := opErr.Err.Error()
			switch {
			case containsFold(opErrStr, "connection refused"):
				return true
			case containsFold(opErrStr, "forcibly closed"):
				return true
			case containsFold(opErrStr, "cannot reach"):
				return true
			}
		}
	}

	return false
}

// containsFold performs a simple case-insensitive substring match.
func containsFold(s, substr string) bool {
	if len(substr) > len(s) {
		return false
	}
	// Simple manual implementation to avoid importing strings for this one function
	sLower := make([]byte, len(s))
	subLower := make([]byte, len(substr))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		sLower[i] = c
	}
	for i := 0; i < len(substr); i++ {
		c := substr[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		subLower[i] = c
	}
	for i := 0; i <= len(sLower)-len(subLower); i++ {
		match := true
		for j := 0; j < len(subLower); j++ {
			if sLower[i+j] != subLower[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
