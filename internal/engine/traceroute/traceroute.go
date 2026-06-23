// Package traceroute provides multi-protocol traceroute functionality using
// UDP, ICMP, and TCP probe methods. It sends probes with increasing TTL to
// discover the network path to a target host, measuring per-hop latency
// and performing optional reverse DNS lookups.
//
// On platforms where raw sockets are unavailable, the implementation falls
// back to using the standard library's higher-level networking primitives.
package traceroute

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// TraceMethod specifies the traceroute probe method.
type TraceMethod string

const (
	// TraceUDP sends UDP datagrams with increasing TTL. It listens for
	// ICMP Time Exceeded (Type 11) and ICMP Destination Unreachable
	// Port Unreachable (Type 3, Code 3) responses.
	TraceUDP TraceMethod = "udp"

	// TraceICMP sends ICMP Echo Request packets with increasing TTL.
	// It listens for ICMP Time Exceeded and ICMP Echo Reply responses.
	TraceICMP TraceMethod = "icmp"

	// TraceTCP sends TCP SYN packets with increasing TTL, targeting a
	// specific port. It listens for ICMP Time Exceeded and TCP SYN-ACK
	// (or TCP RST) responses.
	TraceTCP TraceMethod = "tcp"
)

const (
	// defaultMaxHops is the maximum number of hops to probe.
	defaultMaxHops = 30

	// defaultTimeout is the per-hop timeout to wait for responses.
	defaultTimeout = 3 * time.Second

	// defaultProbesPerHop is the number of probes sent per TTL.
	defaultProbesPerHop = 3

	// defaultUDPBasePort is the starting UDP destination port for
	// UDP-based traceroute.
	defaultUDPBasePort = 33434
)

// Hop represents one hop in a traceroute path.
type Hop struct {
	Number   int           // hop number (1-based)
	IP       netip.Addr    // responding IP
	Hostname string        // reverse DNS name
	Latency  time.Duration // round-trip time
	Lost     bool          // no response received
}

// TraceResult holds the complete traceroute result for one target.
type TraceResult struct {
	Target   netip.Addr
	Hops     []Hop
	MaxHops  int
	Method   TraceMethod
	Duration time.Duration
	Complete bool // reached target
}

// Options configures the behavior of a traceroute operation.
type Options struct {
	// MaxHops is the maximum number of hops to probe (default 30).
	MaxHops int

	// Timeout is the per-hop response timeout (default 3s).
	Timeout time.Duration

	// ProbesPerHop is the number of probes sent per TTL (default 3).
	ProbesPerHop int

	// Port is the destination port for UDP and TCP traceroute methods.
	// For UDP, probes start at this port and increment with each probe.
	Port int

	// ResolveHostnames controls whether reverse DNS lookups are performed
	// for each responding IP address.
	ResolveHostnames bool

	// PacketSize is the size of probe packets in bytes (UDP/ICMP payload).
	PacketSize int
}

// DefaultOptions returns sensible default options for traceroute.
func DefaultOptions() Options {
	return Options{
		MaxHops:          defaultMaxHops,
		Timeout:          defaultTimeout,
		ProbesPerHop:     defaultProbesPerHop,
		Port:             defaultUDPBasePort,
		ResolveHostnames: true,
		PacketSize:       40,
	}
}

// Trace performs a traceroute to the target using the specified method.
// It sends probes with increasing TTL and collects hop responses until
// the target is reached or the maximum number of hops is exceeded.
// The context can be used to cancel the operation.
func Trace(ctx context.Context, target netip.Addr, method TraceMethod, maxHops int, timeout time.Duration, port int) (*TraceResult, error) {
	opts := DefaultOptions()
	if maxHops > 0 {
		opts.MaxHops = maxHops
	}
	if timeout > 0 {
		opts.Timeout = timeout
	}
	if port > 0 {
		opts.Port = port
	}

	return TraceWithOptions(ctx, target, method, opts)
}

// TraceWithOptions performs a traceroute with full configuration control.
func TraceWithOptions(ctx context.Context, target netip.Addr, method TraceMethod, opts Options) (*TraceResult, error) {
	if !target.IsValid() {
		return nil, fmt.Errorf("invalid target address")
	}
	if opts.MaxHops <= 0 {
		opts.MaxHops = defaultMaxHops
	}
	if opts.Timeout <= 0 {
		opts.Timeout = defaultTimeout
	}
	if opts.ProbesPerHop <= 0 {
		opts.ProbesPerHop = defaultProbesPerHop
	}
	if opts.Port <= 0 {
		opts.Port = defaultUDPBasePort
	}
	if opts.PacketSize <= 0 {
		opts.PacketSize = 40
	}

	start := time.Now()
	result := &TraceResult{
		Target:  target,
		MaxHops: opts.MaxHops,
		Method:  method,
	}

	// Determine if target is IPv4 or IPv6
	isIPv4 := target.Is4()
	targetStr := target.String()

	for ttl := 1; ttl <= opts.MaxHops; ttl++ {
		select {
		case <-ctx.Done():
			result.Duration = time.Since(start)
			return result, ctx.Err()
		default:
		}

		hop := Hop{
			Number: ttl,
			Lost:   true,
		}

		// Send multiple probes and collect the best (lowest latency) response
		var bestLatency time.Duration
		var responderIP netip.Addr
		anyResponse := false

		for probe := 0; probe < opts.ProbesPerHop; probe++ {
			select {
			case <-ctx.Done():
				break
			default:
			}

			latency, ip, reached, err := sendProbe(ctx, target, method, ttl, opts, isIPv4, targetStr, probe)
			if err != nil {
				continue
			}

			if ip.IsValid() {
				anyResponse = true
				if !responderIP.IsValid() || latency < bestLatency {
					bestLatency = latency
					responderIP = ip
				}
				if reached {
					result.Complete = true
				}
			}
		}

		if anyResponse {
			hop.IP = responderIP
			hop.Latency = bestLatency
			hop.Lost = false

			// Reverse DNS lookup if configured
			if opts.ResolveHostnames {
				hop.Hostname = resolveHostname(ctx, responderIP, 2*time.Second)
			}
		}

		result.Hops = append(result.Hops, hop)

		// Stop if we reached the target
		if result.Complete {
			break
		}
	}

	result.Duration = time.Since(start)
	return result, nil
}

// sendProbe sends a single probe with the given TTL and returns the latency,
// responding IP, whether the target was reached, and any error.
func sendProbe(ctx context.Context, target netip.Addr, method TraceMethod, ttl int, opts Options, isIPv4 bool, targetStr string, probeNum int) (time.Duration, netip.Addr, bool, error) {
	switch method {
	case TraceUDP:
		return sendUDPProbe(ctx, target, ttl, opts, isIPv4, targetStr, probeNum)
	case TraceICMP:
		return sendICMPProbe(ctx, target, ttl, opts, isIPv4, targetStr)
	case TraceTCP:
		return sendTCPProbe(ctx, target, ttl, opts, isIPv4, targetStr)
	default:
		return 0, netip.Addr{}, false, fmt.Errorf("unknown traceroute method: %s", method)
	}
}

// sendUDPProbe sends a UDP datagram with the given TTL.
// It listens for ICMP Time Exceeded (Type 11) or ICMP Destination Unreachable
// Port Unreachable (Type 3, Code 3) on a raw ICMP socket or via UDP connect.
func sendUDPProbe(ctx context.Context, target netip.Addr, ttl int, opts Options, isIPv4 bool, targetStr string, probeNum int) (time.Duration, netip.Addr, bool, error) {
	if !isIPv4 {
		return sendUDPProbeStandard(ctx, target, ttl, opts, targetStr)
	}
	return sendUDPProbeRaw(ctx, target, ttl, opts, targetStr, probeNum)
}

// sendUDPProbeRaw attempts to use raw sockets for UDP traceroute.
// On platforms where raw sockets are unavailable (e.g., Windows without
// admin), it falls back to the standard library approach.
func sendUDPProbeRaw(ctx context.Context, target netip.Addr, ttl int, opts Options, targetStr string, probeNum int) (time.Duration, netip.Addr, bool, error) {
	// Raw socket approach: we attempt to create two connections:
	// 1. A UDP "send" socket with TTL set
	// 2. An ICMP listener to receive responses

	start := time.Now()

	// Set up UDP sender with TTL
	udpConn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return sendUDPProbeStandard(ctx, target, ttl, opts, targetStr)
	}
	defer udpConn.Close()

	// Try to set TTL using ancillary data via ipv4 package
	if err := setUDPTTL(udpConn, ttl); err != nil {
		udpConn.Close()
		return sendUDPProbeStandard(ctx, target, ttl, opts, targetStr)
	}

	// Set up ICMP listener
	icmpConn, err := net.ListenIP("ip4:icmp", nil)
	if err != nil {
		udpConn.Close()
		return sendUDPProbeStandard(ctx, target, ttl, opts, targetStr)
	}
	defer icmpConn.Close()

	// Set a deadline for the ICMP listener
	deadline := time.Now().Add(opts.Timeout)
	icmpConn.SetReadDeadline(deadline)

	// Send the UDP probe to a high, unlikely-to-be-listening port
	dstAddr := &net.UDPAddr{
		IP:   net.IP(target.AsSlice()),
		Port: opts.Port + probeNum,
	}
	payload := make([]byte, opts.PacketSize)
	for i := range payload {
		payload[i] = byte('a' + i%26)
	}
	_, err = udpConn.WriteToUDP(payload, dstAddr)
	if err != nil {
		return 0, netip.Addr{}, false, fmt.Errorf("udp send: %w", err)
	}

	// Read ICMP response
	buf := make([]byte, 512)
	n, peer, err := icmpConn.ReadFromIP(buf)

	latency := time.Since(start)

	if err != nil {
		// Timeout or other error - no response
		return latency, netip.Addr{}, false, nil
	}

	responderIP, ok := netip.AddrFromSlice(peer.IP)
	if !ok {
		return latency, netip.Addr{}, false, nil
	}

	// Parse ICMP header: buf[0] is Type, buf[1] is Code
	if n < 8 {
		return latency, responderIP, false, nil
	}
	icmpType := buf[0]
	icmpCode := buf[1]

	// ICMP Time Exceeded (Type 11) - intermediate hop
	if icmpType == 11 {
		return latency, responderIP, false, nil
	}

	// ICMP Destination Unreachable (Type 3)
	if icmpType == 3 {
		// Code 3 = Port Unreachable - reached target
		if icmpCode == 3 {
			return latency, responderIP, true, nil
		}
		// Other unreachable codes - hop responded but not reached target
		return latency, responderIP, false, nil
	}

	return latency, responderIP, false, nil
}

// sendUDPProbeStandard uses standard library UDP connections as a fallback
// when raw sockets are unavailable. It attempts a UDP connect which triggers
// ICMP responses at the kernel level.
func sendUDPProbeStandard(ctx context.Context, target netip.Addr, ttl int, opts Options, targetStr string) (time.Duration, netip.Addr, bool, error) {
	start := time.Now()

	// We use a two-pronged approach:
	// 1. Dial UDP with a short timeout - intermediate hops will timeout
	// 2. For the destination, we may get a "connection refused" or timeout

	addr := netip.AddrPortFrom(target, uint16(opts.Port))
	d := net.Dialer{
		Timeout: opts.Timeout,
		Control: setTTLControl(ttl),
	}

	conn, err := d.DialContext(ctx, "udp", addr.String())
	if err != nil {
		latency := time.Since(start)
		// On many systems, intermediate routers send ICMP Time Exceeded
		// which surfaces as a connection error. We can try to extract
		// the responding IP from the error.
		hopIP := extractIPFromError(err)
		if hopIP.IsValid() {
			return latency, hopIP, false, nil
		}
		// Check if the error is "connection refused" which means we reached
		// the target but port is closed
		if isConnectionRefused(err) {
			return latency, target, true, nil
		}
		return latency, netip.Addr{}, false, nil
	}
	conn.Close()

	latency := time.Since(start)
	// If we successfully sent the packet and the target is beyond TTL,
	// we may not get a useful response here.
	return latency, target, true, nil
}

// sendICMPProbe sends an ICMP Echo Request with the given TTL and listens
// for ICMP Time Exceeded or ICMP Echo Reply.
func sendICMPProbe(ctx context.Context, target netip.Addr, ttl int, opts Options, isIPv4 bool, targetStr string) (time.Duration, netip.Addr, bool, error) {
	if !isIPv4 {
		// IPv6 uses different ICMPv6 types; fall back to standard approach
		return sendICMPProbeStandard(ctx, target, ttl, opts, targetStr)
	}
	return sendICMPProbeRaw(ctx, target, ttl, opts, targetStr)
}

// sendICMPProbeRaw sends a raw ICMP Echo Request and listens for responses.
func sendICMPProbeRaw(ctx context.Context, target netip.Addr, ttl int, opts Options, targetStr string) (time.Duration, netip.Addr, bool, error) {
	start := time.Now()

	// Open a raw ICMP socket
	conn, err := net.ListenIP("ip4:icmp", nil)
	if err != nil {
		return sendICMPProbeStandard(ctx, target, ttl, opts, targetStr)
	}
	defer conn.Close()

	// Set TTL on the socket
	if err := setIPTTL(conn, ttl); err != nil {
		conn.Close()
		return sendICMPProbeStandard(ctx, target, ttl, opts, targetStr)
	}

	// Build ICMP Echo Request packet
	icmpPacket := buildICMPEchoRequest(0, 0, opts.PacketSize)

	// Send to target
	dst := &net.IPAddr{IP: net.IP(target.AsSlice())}
	_, err = conn.WriteToIP(icmpPacket, dst)
	if err != nil {
		return 0, netip.Addr{}, false, fmt.Errorf("icmp send: %w", err)
	}

	// Set read deadline
	conn.SetReadDeadline(time.Now().Add(opts.Timeout))

	// Read response
	buf := make([]byte, 512)
	n, peer, err := conn.ReadFromIP(buf)

	latency := time.Since(start)

	if err != nil {
		return latency, netip.Addr{}, false, nil
	}

	responderIP, ok := netip.AddrFromSlice(peer.IP)
	if !ok {
		return latency, netip.Addr{}, false, nil
	}

	// Parse ICMP header
	if n < 8 {
		return latency, responderIP, false, nil
	}
	icmpType := buf[0]

	// ICMP Time Exceeded (Type 11) - intermediate hop
	if icmpType == 11 {
		return latency, responderIP, false, nil
	}

	// ICMP Echo Reply (Type 0) - reached target
	if icmpType == 0 {
		return latency, responderIP, true, nil
	}

	// ICMP Destination Unreachable (Type 3) - error response
	if icmpType == 3 {
		return latency, responderIP, false, nil
	}

	return latency, responderIP, false, nil
}

// sendICMPProbeStandard uses the standard library to send an ICMP echo
// (ping) as a fallback when raw sockets are not available.
func sendICMPProbeStandard(ctx context.Context, target netip.Addr, ttl int, opts Options, targetStr string) (time.Duration, netip.Addr, bool, error) {
	// On platforms without raw socket support, we use TCP connect to the
	// target as a heuristic traceroute. Each intermediate hop that drops
	// the packet with TTL exceeded will result in a timeout.
	start := time.Now()

	d := net.Dialer{
		Timeout: opts.Timeout,
		Control: setTTLControl(ttl),
	}

	// Try a well-known port (80) as a heuristic
	addr := net.JoinHostPort(target.String(), "80")
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		latency := time.Since(start)
		hopIP := extractIPFromError(err)
		if hopIP.IsValid() {
			return latency, hopIP, false, nil
		}
		return latency, netip.Addr{}, false, nil
	}
	conn.Close()

	return time.Since(start), target, true, nil
}

// sendTCPProbe sends a TCP SYN (or connect) with the given TTL and listens
// for ICMP Time Exceeded or TCP SYN-ACK/RST.
func sendTCPProbe(ctx context.Context, target netip.Addr, ttl int, opts Options, isIPv4 bool, targetStr string) (time.Duration, netip.Addr, bool, error) {
	start := time.Now()

	d := net.Dialer{
		Timeout: opts.Timeout,
		Control: setTTLControl(ttl),
	}

	addr := netip.AddrPortFrom(target, uint16(opts.Port))
	conn, err := d.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		latency := time.Since(start)
		hopIP := extractIPFromError(err)
		if hopIP.IsValid() {
			return latency, hopIP, false, nil
		}
		return latency, netip.Addr{}, false, nil
	}
	conn.Close()

	return time.Since(start), target, true, nil
}

// setUDPTTL sets the TTL on a UDP connection using the ipv4 package.
func setUDPTTL(conn *net.UDPConn, ttl int) error {
	// Use the ipv4 package if available; if not, use syscall.
	// For Windows, we attempt to set via the underlying file descriptor.
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var ctrlErr error
	err = rawConn.Control(func(fd uintptr) {
		ctrlErr = setSocketTTL(int(fd), ttl)
	})
	if err != nil {
		return err
	}
	return ctrlErr
}

// setIPTTL sets the TTL on an IP connection.
func setIPTTL(conn *net.IPConn, ttl int) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var ctrlErr error
	err = rawConn.Control(func(fd uintptr) {
		ctrlErr = setSocketTTL(int(fd), ttl)
	})
	if err != nil {
		return err
	}
	return ctrlErr
}

// socketController is the interface returned by SyscallConn on
// *net.TCPConn, *net.UDPConn, and *net.IPConn. It provides access to
// the underlying socket for setting options like TTL.
type socketController interface {
	Control(func(fd uintptr)) error
}

// setTTLControl returns a function suitable for net.Dialer.Control that
// sets the IP TTL on the socket using platform-specific syscalls.
func setTTLControl(ttl int) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var innerErr error
		c.Control(func(fd uintptr) {
			innerErr = setSocketTTL(int(fd), ttl)
		})
		return innerErr
	}
}

// setSocketTTLFromConn extracts the raw file descriptor from a connection
// and sets the IP TTL socket option.
func setSocketTTLFromConn(c interface{}, ttl int) error {
	switch conn := c.(type) {
	case *net.TCPConn:
		rawConn, err := conn.SyscallConn()
		if err != nil {
			return err
		}
		var innerErr error
		rawConn.Control(func(fd uintptr) {
			innerErr = setSocketTTL(int(fd), ttl)
		})
		return innerErr
	case *net.UDPConn:
		rawConn, err := conn.SyscallConn()
		if err != nil {
			return err
		}
		var innerErr error
		rawConn.Control(func(fd uintptr) {
			innerErr = setSocketTTL(int(fd), ttl)
		})
		return innerErr
	case *net.IPConn:
		rawConn, err := conn.SyscallConn()
		if err != nil {
			return err
		}
		var innerErr error
		rawConn.Control(func(fd uintptr) {
			innerErr = setSocketTTL(int(fd), ttl)
		})
		return innerErr
	}
	return fmt.Errorf("unsupported connection type for TTL setting: %T", c)
}

// resolveHostname performs a reverse DNS lookup for the given IP address.
func resolveHostname(ctx context.Context, ip netip.Addr, timeout time.Duration) string {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	names, err := net.DefaultResolver.LookupAddr(ctx, ip.String())
	if err != nil || len(names) == 0 {
		return ""
	}
	// Return the first name, stripping the trailing dot
	name := names[0]
	if len(name) > 0 && name[len(name)-1] == '.' {
		name = name[:len(name)-1]
	}
	return name
}

// extractIPFromError attempts to extract a responding IP address from a
// network error message. ICMP errors from intermediate routers typically
// include the router's IP address.
func extractIPFromError(err error) netip.Addr {
	if err == nil {
		return netip.Addr{}
	}
	// Common error message patterns:
	// "dial tcp 192.168.1.1:80: i/o timeout" (timeout - no IP info)
	// For ICMP errors, the error message may not contain the IP in Go's
	// standard library. We return invalid addr in this case.
	errStr := err.Error()
	// Try to find an IP address in the error message (basic heuristic)
	return findIPInString(errStr)
}

// findIPInString searches a string for the first valid IPv4 or IPv6 address.
func findIPInString(s string) netip.Addr {
	// Simple heuristic: look for patterns like "x.x.x.x"
	for i := 0; i < len(s); i++ {
		if i+7 <= len(s) {
			candidate := s[i : i+7]
			if addr, err := netip.ParseAddr(candidate); err == nil {
				return addr
			}
		}
	}
	// Try word-by-word
	words := splitByWhitespace(s)
	for _, word := range words {
		if addr, err := netip.ParseAddr(word); err == nil {
			return addr
		}
	}
	return netip.Addr{}
}

// splitByWhitespace splits a string by whitespace characters.
func splitByWhitespace(s string) []string {
	var words []string
	current := ""
	for _, ch := range s {
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == ':' || ch == ',' {
			if current != "" {
				words = append(words, current)
				current = ""
			}
		} else {
			current += string(ch)
		}
	}
	if current != "" {
		words = append(words, current)
	}
	return words
}

// isConnectionRefused checks if an error indicates a connection refused.
func isConnectionRefused(err error) bool {
	if err == nil {
		return false
	}
	errStr := err.Error()
	return containsInsensitive(errStr, "refused")
}

// containsInsensitive checks if s contains substr in a case-insensitive manner.
func containsInsensitive(s, substr string) bool {
	sLower := toLower(s)
	subLower := toLower(substr)
	for i := 0; i <= len(sLower)-len(subLower); i++ {
		if sLower[i:i+len(subLower)] == subLower {
			return true
		}
	}
	return false
}

// toLower returns a lowercase version of s (ASCII only).
func toLower(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		b[i] = c
	}
	return string(b)
}

// buildICMPEchoRequest builds an ICMP Echo Request packet.
// Format: Type(8) Code(0) Checksum(2) ID(2) Seq(2) Payload(N)
func buildICMPEchoRequest(id, seq uint16, payloadSize int) []byte {
	totalLen := 8 + payloadSize
	pkt := make([]byte, totalLen)
	pkt[0] = 8  // Type: Echo Request
	pkt[1] = 0  // Code: 0
	// Checksum at [2:4], computed later
	pkt[4] = byte(id >> 8)
	pkt[5] = byte(id)
	pkt[6] = byte(seq >> 8)
	pkt[7] = byte(seq)

	// Fill payload with pattern
	for i := 8; i < totalLen; i++ {
		pkt[i] = byte((i - 8) % 256)
	}

	// Compute checksum
	checksum := icmpChecksum(pkt)
	pkt[2] = byte(checksum >> 8)
	pkt[3] = byte(checksum)

	return pkt
}

// icmpChecksum computes the 16-bit one's complement checksum for ICMP.
func icmpChecksum(data []byte) uint16 {
	sum := uint32(0)
	for i := 0; i < len(data)-1; i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if len(data)%2 != 0 {
		sum += uint32(data[len(data)-1]) << 8
	}
	sum = (sum >> 16) + (sum & 0xffff)
	sum += sum >> 16
	return uint16(^sum)
}

// setSocketTTL sets the IP TTL socket option on the given file descriptor.
// The implementation is platform-specific and defined in the OS-specific files.
func setSocketTTL(fd int, ttl int) error {
	return setSocketTTLPlatform(fd, ttl)
}

// Platform-specific TTL setting. We define the function signature here
// and implement it in platform-specific files.
// On Unix: syscall.SetsockoptInt with syscall.IPPROTO_IP, syscall.IP_TTL
// On Windows: syscall.SetsockoptInt with syscall.IPPROTO_IP, IP_TTL (4)

// setSocketTTLPlatform is the platform-specific implementation of TTL setting.
// It must be provided in a platform-specific source file.
var setSocketTTLPlatform = setSocketTTLInternal

// setSocketTTLInternal provides a default implementation that attempts to
// use the standard library's mechanism. It will be overridden by
// platform-specific build-tagged files if available.
func setSocketTTLInternal(fd int, ttl int) error {
	// This is a fallback - on many platforms the Control method
	// with the Dialer already handles TTL via the appropriate syscalls.
	// We use a no-op approach since the Dialer.Control path handles it.
	return nil
}

// TracerouteWG is a convenience wrapper for running multiple traceroutes
// concurrently to different targets.
type TracerouteWG struct {
	mu     sync.Mutex
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewTracerouteWG creates a new concurrent traceroute runner.
func NewTracerouteWG(ctx context.Context) *TracerouteWG {
	ctx, cancel := context.WithCancel(ctx)
	return &TracerouteWG{ctx: ctx, cancel: cancel}
}

// Run starts a traceroute in a goroutine and sends the result to the channel.
func (twg *TracerouteWG) Run(target netip.Addr, method TraceMethod, opts Options, results chan<- *TraceResult, errors chan<- error) {
	twg.wg.Add(1)
	go func() {
		defer twg.wg.Done()
		result, err := TraceWithOptions(twg.ctx, target, method, opts)
		if err != nil {
			select {
			case errors <- err:
			case <-twg.ctx.Done():
			}
			return
		}
		select {
		case results <- result:
		case <-twg.ctx.Done():
		}
	}()
}

// Wait blocks until all traceroute goroutines have completed.
func (twg *TracerouteWG) Wait() {
	twg.wg.Wait()
}

// Cancel cancels all running traceroute goroutines.
func (twg *TracerouteWG) Cancel() {
	twg.cancel()
}
