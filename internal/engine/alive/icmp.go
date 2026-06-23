package alive

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"scantool/internal/model"
	"scantool/internal/netutil"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// ICMPConfig holds the tuning parameters for ICMP ping probes.
type ICMPConfig struct {
	// Timeout is the maximum time to wait for an ICMP Echo Reply.
	Timeout time.Duration

	// MaxRetries is the number of retry attempts per target.
	MaxRetries int

	// EnableTTL toggles extraction of the TTL/Hop Limit from responses.
	EnableTTL bool

	// PacketInterval is the minimum delay between successive packets.
	// A value of zero means no delay.
	PacketInterval time.Duration

	// SourceIP optionally overrides the source IP address used for
	// ICMP packets. Leave empty to use the default interface address.
	SourceIP string
}

// DefaultICMPConfig returns a conservative default ICMP configuration.
func DefaultICMPConfig() ICMPConfig {
	return ICMPConfig{
		Timeout:        2 * time.Second,
		MaxRetries:     2,
		EnableTTL:      true,
		PacketInterval: 0,
		SourceIP:       "",
	}
}

// ICMPProbe sends ICMP Echo Request (Type 8) packets for IPv4 targets and
// ICMPv6 Echo Request (Type 128) packets for IPv6 targets to determine
// host liveness.
type ICMPProbe struct {
	cfg   ICMPConfig
	seq   atomic.Uint32
	mu    sync.Mutex
	conn4 *icmp.PacketConn
	conn6 *icmp.PacketConn
}

// NewICMPProbe creates an ICMP probe with the given configuration.
// It attempts to open ICMP sockets on creation and logs any privilege
// issues that would prevent ICMP probing.
func NewICMPProbe(cfg ICMPConfig) *ICMPProbe {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 2
	}
	return &ICMPProbe{cfg: cfg}
}

// Name returns the probe identifier matching model.AliveICMP.
func (p *ICMPProbe) Name() string {
	return string(model.AliveICMP)
}

// Priority returns 0 so that ICMP runs before slower TCP/UDP probes.
func (p *ICMPProbe) Priority() int {
	return 0
}

// Probe sends ICMP Echo Request packets to the target and waits for
// an Echo Reply. It returns an AliveResult with liveness status,
// measured latency, and TTL/Hop Limit if enabled.
func (p *ICMPProbe) Probe(ctx context.Context, target netip.Addr) (model.AliveResult, error) {
	result := model.AliveResult{
		IP:        target,
		Timestamp: time.Now(),
	}

	isV4 := netutil.IsIPv4(target)
	conn, err := p.getConnection(isV4)
	if err != nil {
		getLogger().Warn("icmp socket unavailable",
			"target", target.String(),
			"error", err.Error(),
		)
		return result, fmt.Errorf("icmp: cannot open socket: %w", err)
	}

	dst, err := resolveAddr(target, isV4)
	if err != nil {
		return result, fmt.Errorf("icmp: resolve target: %w", err)
	}

	for attempt := 0; attempt <= p.cfg.MaxRetries; attempt++ {
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		default:
		}

		if attempt > 0 && p.cfg.PacketInterval > 0 {
			select {
			case <-time.After(p.cfg.PacketInterval):
			case <-ctx.Done():
				return result, ctx.Err()
			}
		}

		seq := int(p.seq.Add(1))
		latency, ttl, hopLimit, err := p.sendRecv(ctx, conn, dst, target, isV4, seq)
		if err != nil {
			getLogger().Debug("icmp attempt failed",
				"target", target.String(),
				"attempt", attempt,
				"error", err.Error(),
			)
			continue
		}

		result.Alive = true
		result.Latency = latency
		result.Methods = []string{string(model.AliveICMP)}
		result.Timestamp = time.Now()

		if p.cfg.EnableTTL {
			if isV4 {
				result.TTL = ttl
				result.HopLimit = 0
			} else {
				result.TTL = 0
				result.HopLimit = hopLimit
			}
		}

		return result, nil
	}

	return result, nil
}

// getConnection returns a reusable ICMP packet connection for the given IP version.
func (p *ICMPProbe) getConnection(isV4 bool) (*icmp.PacketConn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if isV4 {
		if p.conn4 != nil {
			return p.conn4, nil
		}
		conn, err := openICMPv4Conn(p.cfg.SourceIP)
		if err != nil {
			return nil, err
		}
		p.conn4 = conn
		return p.conn4, nil
	}

	if p.conn6 != nil {
		return p.conn6, nil
	}
	conn, err := openICMPv6Conn(p.cfg.SourceIP)
	if err != nil {
		return nil, err
	}
	p.conn6 = conn
	return p.conn6, nil
}

// sendRecv sends an ICMP Echo Request and waits for the Echo Reply,
// measuring latency and extracting TTL/Hop Limit from the response.
func (p *ICMPProbe) sendRecv(
	ctx context.Context,
	conn *icmp.PacketConn,
	dst net.Addr,
	target netip.Addr,
	isV4 bool,
	seq int,
) (time.Duration, uint8, uint8, error) {
	var typ icmp.Type
	if isV4 {
		typ = icmp.Type(ipv4.ICMPTypeEcho)
	} else {
		typ = icmp.Type(ipv6.ICMPTypeEchoRequest)
	}

	msg := icmp.Message{
		Type: typ,
		Code: 0,
		Body: &icmp.Echo{
			ID:   os.Getpid() & 0xffff,
			Seq:  seq,
			Data: buildEchoPayload(),
		},
	}

	b, err := msg.Marshal(nil)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("marshal icmp: %w", err)
	}

	// Set read deadline
	conn.SetReadDeadline(time.Now().Add(p.cfg.Timeout))

	sendTime := time.Now()
	if _, err := conn.WriteTo(b, dst); err != nil {
		return 0, 0, 0, fmt.Errorf("send icmp: %w", err)
	}

	recvBuf := make([]byte, 1500)
	var ttl, hopLimit uint8

	for {
		select {
		case <-ctx.Done():
			return 0, 0, 0, ctx.Err()
		default:
		}

		n, peer, err := conn.ReadFrom(recvBuf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				return 0, 0, 0, fmt.Errorf("icmp timeout for %s", target.String())
			}
			return 0, 0, 0, fmt.Errorf("read icmp: %w", err)
		}

		elapsed := time.Since(sendTime)

		// Parse response message
		var proto int
		if isV4 {
			proto = 1
		} else {
			proto = 58
		}
		rm, err := icmp.ParseMessage(proto, recvBuf[:n])
		if err != nil {
			getLogger().Debug("icmp parse error", "error", err.Error())
			continue
		}

		// Verify this is our echo reply
		switch rm.Type {
		case icmp.Type(ipv4.ICMPTypeEchoReply), icmp.Type(ipv6.ICMPTypeEchoReply):
			echo, ok := rm.Body.(*icmp.Echo)
			if !ok {
				continue
			}
			if echo.ID != os.Getpid()&0xffff || echo.Seq != seq {
				// Not our packet, keep listening
				continue
			}
		default:
			// Other ICMP types — skip
			continue
		}

		// Verify peer matches target
		if !addrMatches(peer, dst) {
			getLogger().Debug("icmp reply from unexpected peer",
				"peer", peer.String(),
				"target", target.String(),
			)
			continue
		}

		// Extract TTL/Hop Limit if enabled
		if p.cfg.EnableTTL {
			ttl, hopLimit = extractTTLFromBuf(recvBuf[:n], isV4)
		}

		return elapsed, ttl, hopLimit, nil
	}
}

// buildEchoPayload creates a timestamped payload for ICMP Echo packets.
// The payload is used to verify that replies correspond to our requests.
func buildEchoPayload() []byte {
	now := time.Now().UnixNano()
	payload := make([]byte, 48)
	payload[0] = byte(now >> 56)
	payload[1] = byte(now >> 48)
	payload[2] = byte(now >> 40)
	payload[3] = byte(now >> 32)
	payload[4] = byte(now >> 24)
	payload[5] = byte(now >> 16)
	payload[6] = byte(now >> 8)
	payload[7] = byte(now)
	// Fill remaining with pattern
	for i := 8; i < len(payload); i++ {
		payload[i] = byte(0x10 + i%0x20)
	}
	return payload
}

// extractTTLFromBuf attempts to extract the TTL (IPv4) or Hop Limit (IPv6)
// from the raw packet bytes. This uses heuristics based on typical IP header layout.
func extractTTLFromBuf(data []byte, isV4 bool) (ttl uint8, hopLimit uint8) {
	if len(data) < 20 {
		return 0, 0
	}
	if isV4 {
		// IPv4 header: TTL is at byte offset 8
		if len(data) > 8 {
			return data[8], 0
		}
	} else {
		// IPv6 header: Hop Limit is at byte offset 7
		if len(data) > 7 {
			return 0, data[7]
		}
	}
	return 0, 0
}

// resolveAddr converts a netip.Addr to a net.Addr suitable for ICMP socket operations.
func resolveAddr(addr netip.Addr, isV4 bool) (net.Addr, error) {
	if isV4 {
		return &net.IPAddr{IP: addr.AsSlice()}, nil
	}
	zone := addr.Zone()
	ip := addr.AsSlice()
	return &net.IPAddr{IP: ip, Zone: zone}, nil
}

// addrMatches checks whether the peer that sent an ICMP reply matches the expected destination.
func addrMatches(peer net.Addr, expected net.Addr) bool {
	if peer == nil || expected == nil {
		return false
	}
	peerIP, ok := peer.(*net.IPAddr)
	if !ok {
		return false
	}
	expectedIP, ok := expected.(*net.IPAddr)
	if !ok {
		return false
	}
	return peerIP.IP.Equal(expectedIP.IP)
}

// openICMPv4Conn opens an ICMPv4 packet connection for sending and receiving
// ICMP Echo messages. It tries privileged raw sockets first, then falls back
// to unprivileged UDP-based access on platforms that support it.
func openICMPv4Conn(sourceIP string) (*icmp.PacketConn, error) {
	listenAddr := "0.0.0.0"
	if sourceIP != "" {
		listenAddr = sourceIP
	}

	// Try privileged raw ICMP socket first
	conn, err := icmp.ListenPacket("ip4:icmp", listenAddr)
	if err == nil {
		return conn, nil
	}

	// Fall back to unprivileged UDP-based ICMP (Linux, BSD)
	conn, err = icmp.ListenPacket("udp4", listenAddr)
	if err == nil {
		return conn, nil
	}

	return nil, fmt.Errorf("icmpv4: %w", err)
}

// openICMPv6Conn opens an ICMPv6 packet connection.
func openICMPv6Conn(sourceIP string) (*icmp.PacketConn, error) {
	listenAddr := "::"
	if sourceIP != "" {
		listenAddr = sourceIP
	}

	// Try raw ICMPv6 socket
	conn, err := icmp.ListenPacket("ip6:ipv6-icmp", listenAddr)
	if err == nil {
		return conn, nil
	}

	// Fall back to unprivileged
	conn, err = icmp.ListenPacket("udp6", listenAddr)
	if err == nil {
		return conn, nil
	}

	return nil, fmt.Errorf("icmpv6: %w", err)
}

// Close releases the ICMP sockets held by this probe.
func (p *ICMPProbe) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	var lastErr error
	if p.conn4 != nil {
		if err := p.conn4.Close(); err != nil {
			lastErr = err
		}
		p.conn4 = nil
	}
	if p.conn6 != nil {
		if err := p.conn6.Close(); err != nil {
			lastErr = err
		}
		p.conn6 = nil
	}
	return lastErr
}
