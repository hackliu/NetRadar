package portscan

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"sync"
	"time"

	"scantool/internal/model"
)

// tcpScannerFactory returns the TCP scanner function for the given scan type.
// The returned function must respect context cancellation and report results
// through the provided callback, which is safe to call concurrently.
func tcpScannerFactory(scanType model.ScanType) (tcpScanFunc, error) {
	switch scanType {
	case model.ScanTCPConnect:
		return tcpConnectScan, nil
	case model.ScanTCPSYN:
		return tcpSYNScan, nil
	case model.ScanTCPACK:
		return tcpACKScan, nil
	case model.ScanTCPNull:
		return tcpNullScan, nil
	case model.ScanTCPFIN:
		return tcpFINScan, nil
	case model.ScanTCPXmas:
		return tcpXmasScan, nil
	case model.ScanTCPWindow:
		return tcpWindowScan, nil
	case model.ScanTCPMaimon:
		return tcpMaimonScan, nil
	default:
		return nil, fmt.Errorf("unsupported TCP scan type: %s", scanType)
	}
}

// tcpScanFunc is a function that scans a single IP:port pair using a specific
// TCP technique and reports the result.
type tcpScanFunc func(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) model.PortResult

// ---------------------------------------------------------------------------
// TCP Connect scan — full TCP handshake via the OS network stack.
// ---------------------------------------------------------------------------

// tcpConnectScan performs a full TCP connection using net.DialTimeout.
// If the connection succeeds the port is Open; otherwise it is Closed or
// Filtered based on the error type.
func tcpConnectScan(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) model.PortResult {
	addr := netip.AddrPortFrom(ip, uint16(port))
	dialer := net.Dialer{
		Timeout:   timeout,
		LocalAddr: nil,
		KeepAlive: -1, // disable keep-alive
	}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr.String())
	latency := time.Since(start)

	result := model.PortResult{
		IP:       ip,
		Port:     port,
		Protocol: "tcp",
		ScanType: model.ScanTCPConnect,
		Latency:  latency,
		Timestamp: time.Now(),
	}

	if err != nil {
		result.State, result.ExtraInfo = classifyTCPConnectError(err)
	} else {
		conn.Close()
		result.State = model.PortOpen
	}

	return result
}

// classifyTCPConnectError maps a dial error to a PortState and optional extra info.
func classifyTCPConnectError(err error) (model.PortState, string) {
	if err == nil {
		return model.PortOpen, ""
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return model.PortFiltered, "connection timed out"
	}
	errStr := err.Error()
	switch {
	case containsAny(errStr, "refused", "connection refused"):
		return model.PortClosed, "connection refused"
	case containsAny(errStr, "reset", "connection reset"):
		return model.PortClosed, "connection reset"
	case containsAny(errStr, "no route", "unreachable", "host is down"):
		return model.PortFiltered, errStr
	case containsAny(errStr, "too many open"):
		return model.PortFiltered, "rate limited"
	default:
		return model.PortFiltered, errStr
	}
}

// ---------------------------------------------------------------------------
// TCP SYN scan — raw SYN packet and listen for SYN-ACK/RST (root required).
// ---------------------------------------------------------------------------

// syncSentinel tracks what we sent so we can match responses.
type synSentinel struct {
	srcPort uint16
	dstPort uint16
	dstIP   netip.Addr
	sentAt  time.Time
}

// synSentinelMu protects the active sentinels map.
var synSem sync.Mutex

// tcpSYNScan sends a raw TCP SYN packet and listens for the response.
// If the current process lacks raw socket privileges, it automatically
// falls back to a TCP Connect scan.
func tcpSYNScan(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) model.PortResult {
	// Check for raw socket capability. On platforms without it (e.g.,
	// unprivileged processes on most OS), fall back to Connect scan.
	if !canSendRawPackets() {
		return tcpConnectScan(ctx, ip, port, timeout)
	}

	start := time.Now()

	state, extraInfo, err := sendSYNProbe(ctx, ip, port, timeout)
	latency := time.Since(start)

	result := model.PortResult{
		IP:        ip,
		Port:      port,
		Protocol:  "tcp",
		State:     state,
		ScanType:  model.ScanTCPSYN,
		Latency:   latency,
		ExtraInfo: extraInfo,
		Timestamp: time.Now(),
	}

	if err != nil {
		if result.State == "" {
			result.State = model.PortFiltered
		}
		if result.ExtraInfo == "" {
			result.ExtraInfo = err.Error()
		}
	}

	return result
}

// sendSYNProbe sends a raw TCP SYN and interprets the response.
// It uses the OS-level raw socket facility via the netutil OS helpers.
func sendSYNProbe(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) (model.PortState, string, error) {
	// Determine source port ephemerally.
	srcPort := uint16(rand.Intn(16383) + 49152)

	sock, err := newRawSocket(ip)
	if err != nil {
		return "", "", fmt.Errorf("create raw socket: %w", err)
	}
	defer sock.close()

	// Build SYN packet.
	synPkt := buildTCPPacket(ip, srcPort, uint16(port), flagSYN, 0, 0, 1024, nil)
	if err := sock.send(synPkt); err != nil {
		return model.PortFiltered, "send failed", err
	}

	// Wait for response.
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return model.PortFiltered, "cancelled", ctx.Err()
		default:
		}

		resp, addr, err := sock.recv(deadline)
		if err != nil {
			if isTimeoutErr(err) {
				return model.PortFiltered, "no response", nil
			}
			continue
		}

		if !ipAddrMatches(addr, ip) {
			continue // not from our target
		}

		flags := tcpFlags(resp)
		srcP := tcpSrcPort(resp)
		dstP := tcpDstPort(resp)

		if dstP != srcPort || srcP != uint16(port) {
			continue // not our conversation
		}

		switch {
		case flags&flagSYNACK == flagSYNACK:
			// Send RST to close the half-open connection.
			rst := buildTCPPacket(ip, srcPort, uint16(port), flagRST, tcpSeq(resp)+1, 0, 1024, nil)
			sock.send(rst)
			return model.PortOpen, "syn-ack received", nil

		case flags&flagRST != 0:
			return model.PortClosed, "rst received", nil
		}
	}

	return model.PortFiltered, "timeout", nil
}

// ---------------------------------------------------------------------------
// TCP ACK scan — sends bare ACK; state depends on response.
// ---------------------------------------------------------------------------

// tcpACKScan sends a TCP ACK packet and classifies based on the response:
//   - RST received → Unfiltered (port is reachable through firewall)
//   - No response or ICMP unreachable → Filtered
func tcpACKScan(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) model.PortResult {
	if !canSendRawPackets() {
		return tcpConnectScan(ctx, ip, port, timeout)
	}

	start := time.Now()
	state, extraInfo := sendACKProbe(ctx, ip, port, timeout)
	latency := time.Since(start)

	return model.PortResult{
		IP:        ip,
		Port:      port,
		Protocol:  "tcp",
		State:     state,
		ScanType:  model.ScanTCPACK,
		Latency:   latency,
		ExtraInfo: extraInfo,
		Timestamp: time.Now(),
	}
}

// sendACKProbe sends an ACK probe and waits for a response.
func sendACKProbe(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) (model.PortState, string) {
	srcPort := uint16(rand.Intn(16383) + 49152)

	sock, err := newRawSocket(ip)
	if err != nil {
		return model.PortFiltered, fmt.Sprintf("raw socket: %v", err)
	}
	defer sock.close()

	ackPkt := buildTCPPacket(ip, srcPort, uint16(port), flagACK, rand.Uint32(), 0, 1024, nil)
	if err := sock.send(ackPkt); err != nil {
		return model.PortFiltered, "send failed"
	}

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return model.PortFiltered, "cancelled"
		default:
		}

		resp, addr, err := sock.recv(deadline)
		if err != nil {
			if isTimeoutErr(err) {
				return model.PortFiltered, "no response (filtered)"
			}
			continue
		}

		if !ipAddrMatches(addr, ip) {
			continue
		}

		flags := tcpFlags(resp)
		srcP := tcpSrcPort(resp)
		dstP := tcpDstPort(resp)

		if dstP != srcPort || srcP != uint16(port) {
			continue
		}

		switch {
		case flags&flagRST != 0:
			return model.PortUnfiltered, "rst received"
		case isICMPUnreachable(resp):
			return model.PortFiltered, "icmp unreachable"
		}
	}

	return model.PortFiltered, "no response"
}

// ---------------------------------------------------------------------------
// TCP Null scan — sends packet with no flags set (flag value 0).
// ---------------------------------------------------------------------------

// tcpNullScan sends a TCP packet with no flags. According to RFC 793 a
// closed port MUST respond with RST; an open port MUST NOT respond.
//   - No response → Open|Filtered
//   - RST → Closed
//   - ICMP unreachable → Filtered
func tcpNullScan(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) model.PortResult {
	if !canSendRawPackets() {
		return tcpConnectScan(ctx, ip, port, timeout)
	}

	start := time.Now()
	state, extraInfo := sendFlagProbe(ctx, ip, port, timeout, 0) // no flags
	latency := time.Since(start)

	return model.PortResult{
		IP:        ip,
		Port:      port,
		Protocol:  "tcp",
		State:     state,
		ScanType:  model.ScanTCPNull,
		Latency:   latency,
		ExtraInfo: extraInfo,
		Timestamp: time.Now(),
	}
}

// ---------------------------------------------------------------------------
// TCP FIN scan — sends FIN packet (RFC 793: closed port → RST, open → silent).
// ---------------------------------------------------------------------------

// tcpFINScan sends a TCP FIN packet.
//   - No response → Open|Filtered
//   - RST → Closed
//   - ICMP unreachable → Filtered
func tcpFINScan(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) model.PortResult {
	if !canSendRawPackets() {
		return tcpConnectScan(ctx, ip, port, timeout)
	}

	start := time.Now()
	state, extraInfo := sendFlagProbe(ctx, ip, port, timeout, flagFIN)
	latency := time.Since(start)

	return model.PortResult{
		IP:        ip,
		Port:      port,
		Protocol:  "tcp",
		State:     state,
		ScanType:  model.ScanTCPFIN,
		Latency:   latency,
		ExtraInfo: extraInfo,
		Timestamp: time.Now(),
	}
}

// ---------------------------------------------------------------------------
// TCP Xmas scan — sends FIN+PSH+URG (lights up like a Christmas tree).
// ---------------------------------------------------------------------------

// tcpXmasScan sends a TCP packet with FIN, PSH, and URG flags set.
//   - No response → Open|Filtered
//   - RST → Closed
//   - ICMP unreachable → Filtered
func tcpXmasScan(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) model.PortResult {
	if !canSendRawPackets() {
		return tcpConnectScan(ctx, ip, port, timeout)
	}

	start := time.Now()
	state, extraInfo := sendFlagProbe(ctx, ip, port, timeout, flagFIN|flagPSH|flagURG)
	latency := time.Since(start)

	return model.PortResult{
		IP:        ip,
		Port:      port,
		Protocol:  "tcp",
		State:     state,
		ScanType:  model.ScanTCPXmas,
		Latency:   latency,
		ExtraInfo: extraInfo,
		Timestamp: time.Now(),
	}
}

// ---------------------------------------------------------------------------
// TCP Window scan — sends ACK and examines the TCP window field in the RST.
// ---------------------------------------------------------------------------

// tcpWindowScan sends an ACK packet and inspects the TCP window size in the
// RST response. Some systems return a non-zero window for open ports and zero
// for closed ports. This is OS-specific and may not be reliable.
//   - RST with non-zero window → Open
//   - RST with zero window → Closed
//   - No response → Filtered
func tcpWindowScan(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) model.PortResult {
	if !canSendRawPackets() {
		return tcpConnectScan(ctx, ip, port, timeout)
	}

	start := time.Now()
	state, extraInfo := sendWindowProbe(ctx, ip, port, timeout)
	latency := time.Since(start)

	return model.PortResult{
		IP:        ip,
		Port:      port,
		Protocol:  "tcp",
		State:     state,
		ScanType:  model.ScanTCPWindow,
		Latency:   latency,
		ExtraInfo: extraInfo,
		Timestamp: time.Now(),
	}
}

// sendWindowProbe sends an ACK and checks the window size in the RST.
func sendWindowProbe(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) (model.PortState, string) {
	srcPort := uint16(rand.Intn(16383) + 49152)

	sock, err := newRawSocket(ip)
	if err != nil {
		return model.PortFiltered, fmt.Sprintf("raw socket: %v", err)
	}
	defer sock.close()

	ackPkt := buildTCPPacket(ip, srcPort, uint16(port), flagACK, rand.Uint32(), 0, 1024, nil)
	if err := sock.send(ackPkt); err != nil {
		return model.PortFiltered, "send failed"
	}

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return model.PortFiltered, "cancelled"
		default:
		}

		resp, addr, err := sock.recv(deadline)
		if err != nil {
			if isTimeoutErr(err) {
				return model.PortFiltered, "no response"
			}
			continue
		}

		if !ipAddrMatches(addr, ip) {
			continue
		}

		flags := tcpFlags(resp)
		srcP := tcpSrcPort(resp)
		dstP := tcpDstPort(resp)

		if dstP != srcPort || srcP != uint16(port) {
			continue
		}

		if flags&flagRST != 0 {
			win := tcpWindow(resp)
			if win > 0 {
				return model.PortOpen, fmt.Sprintf("window size %d", win)
			}
			return model.PortClosed, fmt.Sprintf("window size %d", win)
		}

		if isICMPUnreachable(resp) {
			return model.PortFiltered, "icmp unreachable"
		}
	}

	return model.PortFiltered, "no response"
}

// ---------------------------------------------------------------------------
// TCP Maimon scan — sends FIN/ACK packet (probe for BSD-derived systems).
// ---------------------------------------------------------------------------

// tcpMaimonScan sends a packet with both FIN and ACK flags set. Named after
// Uriel Maimon, this technique is effective against some BSD-derived systems
// where a FIN/ACK probe can distinguish open from closed ports.
//   - No response → Open|Filtered
//   - RST → Closed
//   - ICMP unreachable → Filtered
func tcpMaimonScan(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) model.PortResult {
	if !canSendRawPackets() {
		return tcpConnectScan(ctx, ip, port, timeout)
	}

	start := time.Now()
	state, extraInfo := sendFlagProbe(ctx, ip, port, timeout, flagFIN|flagACK)
	latency := time.Since(start)

	return model.PortResult{
		IP:        ip,
		Port:      port,
		Protocol:  "tcp",
		State:     state,
		ScanType:  model.ScanTCPMaimon,
		Latency:   latency,
		ExtraInfo: extraInfo,
		Timestamp: time.Now(),
	}
}

// ---------------------------------------------------------------------------
// Shared TCP flag-probe helper.
// ---------------------------------------------------------------------------

// sendFlagProbe sends a TCP packet with the given flags and interprets the response
// according to the rules shared by Null, FIN, Xmas, and Maimon scans.
//
// According to RFC 793 section 3.9 (page 65):
//   - If the port is CLOSED and the incoming segment does not have RST,
//     a RST is sent in response.
//   - If the port is OPEN and the incoming segment has no SYN, RST, or ACK,
//     the segment is silently dropped.
//
// Therefore:
//   - RST response → Closed
//   - No response → Open|Filtered (could be open, or filtered/dropped)
//   - ICMP Type 3 Code 1/2/3/9/10/13 → Filtered
func sendFlagProbe(ctx context.Context, ip netip.Addr, port int, timeout time.Duration, flags uint8) (model.PortState, string) {
	srcPort := uint16(rand.Intn(16383) + 49152)

	sock, err := newRawSocket(ip)
	if err != nil {
		return model.PortFiltered, fmt.Sprintf("raw socket: %v", err)
	}
	defer sock.close()

	pkt := buildTCPPacket(ip, srcPort, uint16(port), flags, rand.Uint32(), 0, 1024, nil)
	if err := sock.send(pkt); err != nil {
		return model.PortFiltered, "send failed"
	}

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return model.PortFiltered, "cancelled"
		default:
		}

		resp, addr, err := sock.recv(deadline)
		if err != nil {
			if isTimeoutErr(err) {
				return model.PortOpenFiltered, "no response"
			}
			continue
		}

		if !ipAddrMatches(addr, ip) {
			continue
		}

		respFlags := tcpFlags(resp)
		srcP := tcpSrcPort(resp)
		dstP := tcpDstPort(resp)

		if dstP != srcPort || srcP != uint16(port) {
			continue
		}

		if respFlags&flagRST != 0 {
			return model.PortClosed, "rst received"
		}

		if isICMPUnreachable(resp) {
			return model.PortFiltered, "icmp unreachable"
		}
	}

	return model.PortOpenFiltered, "no response"
}

// ---------------------------------------------------------------------------
// Raw-socket abstraction layer for TCP packet I/O.
// ---------------------------------------------------------------------------

// rawSocket abstracts platform-specific raw socket operations.
type rawSocket struct {
	fd       int
	ip       netip.Addr
	isV6     bool
	recvBuf  []byte
}

// canSendRawPackets reports whether the current process is capable of sending
// raw IP packets. On Windows this requires Npcap/WinPcap and admin privileges;
// on Unix this requires CAP_NET_RAW or root.
var canSendRawPackets = sync.OnceValue(func() bool {
	sock, err := newRawSocket(netip.AddrFrom4([4]byte{127, 0, 0, 1}))
	if err != nil {
		return false
	}
	sock.close()
	return true
})

var newRawSocket = defaultNewRawSocket

// defaultNewRawSocket creates a raw socket for the given destination IP.
// The actual implementation is OS-dependent; this default implementation
// returns an error indicating raw sockets are not supported.
func defaultNewRawSocket(ip netip.Addr) (*rawSocket, error) {
	return nil, fmt.Errorf("raw sockets not available on this platform")
}

// close releases the raw socket resources.
func (rs *rawSocket) close() error {
	if rs.fd >= 0 {
		return rawSocketClose(rs.fd)
	}
	return nil
}

// send transmits a raw packet on the socket.
func (rs *rawSocket) send(pkt []byte) error {
	return rawSocketSend(rs.fd, rs.ip, pkt)
}

// recv reads a raw packet from the socket, blocking until the deadline.
func (rs *rawSocket) recv(deadline time.Time) ([]byte, *net.IPAddr, error) {
	return rawSocketRecv(rs.fd, rs.recvBuf, deadline)
}

// Platform-specific stubs — these are replaced by OS-specific files
// (e.g., tcp_scanner_unix.go, tcp_scanner_windows.go).
var (
	rawSocketClose = func(fd int) error { return fmt.Errorf("not implemented") }
	rawSocketSend  = func(fd int, ip netip.Addr, pkt []byte) error { return fmt.Errorf("not implemented") }
	rawSocketRecv  = func(fd int, buf []byte, deadline time.Time) ([]byte, *net.IPAddr, error) {
		return nil, nil, fmt.Errorf("not implemented")
	}
)

// ---------------------------------------------------------------------------
// TCP packet building and parsing helpers.
// ---------------------------------------------------------------------------

// TCP flag constants.
const (
	flagFIN = 0x01
	flagSYN = 0x02
	flagRST = 0x04
	flagPSH = 0x08
	flagACK = 0x10
	flagURG = 0x20

	flagSYNACK = flagSYN | flagACK
)

// buildTCPPacket constructs a raw TCP packet (including IP header) with the given
// parameters. The payload is optional and may be nil for empty payloads.
//
// The returned slice includes both the IP header and the TCP segment.
func buildTCPPacket(dstIP netip.Addr, srcPort, dstPort uint16, flags uint8, seq, ack uint32, window uint16, payload []byte) []byte {
	// Select IP version.
	var ipVer uint8 = 4
	var ipHdrLen int = 20
	var dstBytes []byte
	if dstIP.Is6() && !dstIP.Is4In6() {
		ipVer = 6
		ipHdrLen = 40
		dstBytes = dstIP.AsSlice()
	} else {
		a4 := dstIP.As4()
		dstBytes = a4[:]
	}

	tcpHdrLen := 20
	totalLen := ipHdrLen + tcpHdrLen + len(payload)
	buf := make([]byte, totalLen)

	// --- IP header ---
	if ipVer == 4 {
		buf[0] = 0x45 // Version 4, IHL 5
		buf[1] = 0    // DSCP/ECN
		putUint16(buf[2:4], uint16(totalLen))
		putUint16(buf[4:6], 0) // ID (kernel fills for raw socket, placeholder)
		putUint16(buf[6:8], 0) // Flags + Fragment offset
		buf[8] = 64            // TTL
		buf[9] = 6             // Protocol TCP
		// Checksum at 10:12 — computed later by kernel for raw sockets
		// Source IP at 12:16 — kernel fills for raw sockets
		copy(buf[16:20], dstBytes)
	} else {
		// IPv6 header: simplified; kernel fills most fields.
		buf[0] = 0x60                              // Version 6, Traffic Class 0
		buf[1] = 0                                 // Traffic Class + Flow Label
		buf[2] = 0                                 // Flow Label continued
		buf[3] = 0                                 // Flow Label end
		putUint16(buf[4:6], uint16(tcpHdrLen+len(payload))) // Payload length
		buf[6] = 6                                 // Next header TCP
		buf[7] = 64                                // Hop limit
		copy(buf[8:24], dstBytes)                  // Destination addr
	}

	tcpStart := ipHdrLen

	// --- TCP header ---
	putUint16(buf[tcpStart:tcpStart+2], srcPort)
	putUint16(buf[tcpStart+2:tcpStart+4], dstPort)
	putUint32(buf[tcpStart+4:tcpStart+8], seq)
	putUint32(buf[tcpStart+8:tcpStart+12], ack)
	buf[tcpStart+12] = uint8(tcpHdrLen/4) << 4 // Data offset (5 words = 20 bytes)
	buf[tcpStart+13] = flags                    // Flags
	putUint16(buf[tcpStart+14:tcpStart+16], window)
	// Checksum at tcpStart+16:18 — set later
	putUint16(buf[tcpStart+18:tcpStart+20], 0) // Urgent pointer

	// --- Payload ---
	if len(payload) > 0 {
		copy(buf[tcpStart+tcpHdrLen:], payload)
	}

	// --- TCP checksum (pseudo-header + tcp segment) ---
	tcpSeg := buf[tcpStart:]
	tcpChk := tcpChecksum(dstIP, tcpSeg)
	putUint16(tcpSeg[16:18], tcpChk)

	return buf
}

// tcpChecksum computes the TCP checksum over the pseudo-header and segment.
func tcpChecksum(dst netip.Addr, tcpSeg []byte) uint16 {
	var pseudo []byte

	if dst.Is6() && !dst.Is4In6() {
		// IPv6 pseudo-header: src(16) + dst(16) + tcpLen(4) + nextHeader(4 0s + 6)
		srcBytes := dst.AsSlice() // source placeholder; kernel fills real address
		pseudo = make([]byte, 40)
		copy(pseudo[0:16], srcBytes)   // source (placeholder)
		copy(pseudo[16:32], srcBytes)  // destination
		putUint32(pseudo[32:36], uint32(len(tcpSeg)))
		pseudo[39] = 6 // Next Header = TCP
	} else {
		// IPv4 pseudo-header: src(4) + dst(4) + zero(1) + protocol(1) + tcpLen(2)
		pseudo = make([]byte, 12)
		a4 := dst.As4()
		copy(pseudo[4:8], a4[:]) // destination
		pseudo[9] = 6                // Protocol TCP
		putUint16(pseudo[10:12], uint16(len(tcpSeg)))
	}

	return onesComplementSum(append(pseudo, tcpSeg...))
}

// onesComplementSum computes the 16-bit one's complement sum for IP checksums.
func onesComplementSum(data []byte) uint16 {
	var sum uint32
	for i := 0; i < len(data)-1; i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if len(data)%2 != 0 {
		sum += uint32(data[len(data)-1]) << 8
	}
	// Fold carry.
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// tcpFlags extracts the TCP flags byte from a raw packet.
// Assumes the packet contains an IP header followed by a TCP header.
func tcpFlags(pkt []byte) uint8 {
	tcpOff := tcpOffset(pkt)
	if tcpOff+14 >= len(pkt) {
		return 0
	}
	return pkt[tcpOff+13]
}

// tcpSrcPort extracts the TCP source port from a raw packet.
func tcpSrcPort(pkt []byte) uint16 {
	tcpOff := tcpOffset(pkt)
	if tcpOff+2 >= len(pkt) {
		return 0
	}
	return uint16(pkt[tcpOff])<<8 | uint16(pkt[tcpOff+1])
}

// tcpDstPort extracts the TCP destination port from a raw packet.
func tcpDstPort(pkt []byte) uint16 {
	tcpOff := tcpOffset(pkt)
	if tcpOff+4 >= len(pkt) {
		return 0
	}
	return uint16(pkt[tcpOff+2])<<8 | uint16(pkt[tcpOff+3])
}

// tcpSeq extracts the TCP sequence number from a raw packet.
func tcpSeq(pkt []byte) uint32 {
	tcpOff := tcpOffset(pkt)
	if tcpOff+8 >= len(pkt) {
		return 0
	}
	return uint32(pkt[tcpOff+4])<<24 | uint32(pkt[tcpOff+5])<<16 |
		uint32(pkt[tcpOff+6])<<8 | uint32(pkt[tcpOff+7])
}

// tcpWindow extracts the TCP window size from a raw packet.
func tcpWindow(pkt []byte) uint16 {
	tcpOff := tcpOffset(pkt)
	if tcpOff+16 >= len(pkt) {
		return 0
	}
	return uint16(pkt[tcpOff+14])<<8 | uint16(pkt[tcpOff+15])
}

// tcpOffset determines the byte offset where the TCP header starts in a raw IP packet.
func tcpOffset(pkt []byte) int {
	if len(pkt) < 1 {
		return 0
	}
	ver := pkt[0] >> 4
	switch ver {
	case 4:
		if len(pkt) < 20 {
			return 0
		}
		ihl := int(pkt[0]&0x0F) * 4
		if ihl < 20 || ihl > len(pkt) {
			return 0
		}
		return ihl
	case 6:
		if len(pkt) < 40 {
			return 0
		}
		// IPv6 header is always 40 bytes; skip extension headers naively.
		off := 40
		nextHdr := pkt[6]
		for nextHdr != 6 && off < len(pkt) {
			if nextHdr == 0 || nextHdr == 43 || nextHdr == 44 ||
				nextHdr == 51 || nextHdr == 60 {
				if off+2 > len(pkt) {
					break
				}
				extLen := int(pkt[off+1])*8 + 8
				nextHdr = pkt[off]
				off += extLen
			} else {
				break
			}
		}
		return off
	default:
		return 0
	}
}

// isICMPUnreachable checks whether a raw packet is an ICMP Destination Unreachable
// message (ICMPv4 Type 3 or ICMPv6 Type 1) that embeds the original TCP segment.
func isICMPUnreachable(pkt []byte) bool {
	if len(pkt) < 20 {
		return false
	}
	ver := pkt[0] >> 4
	switch ver {
	case 4:
		proto := pkt[9]
		if proto != 1 { // ICMP
			return false
		}
		ihl := int(pkt[0]&0x0F) * 4
		if ihl+1 >= len(pkt) {
			return false
		}
		icmpType := pkt[ihl]
		return icmpType == 3 // Destination Unreachable
	case 6:
		nextHdr := pkt[6]
		if nextHdr != 58 { // ICMPv6
			return false
		}
		if len(pkt) < 41 {
			return false
		}
		icmpType := pkt[40]
		return icmpType == 1 // Destination Unreachable
	}
	return false
}

// isTimeoutErr reports whether err represents a timeout condition.
func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if ne, ok := err.(net.Error); ok {
		return ne.Timeout()
	}
	return false
}

// ---------------------------------------------------------------------------
// Utility functions.
// ---------------------------------------------------------------------------

func containsAny(s string, substrs ...string) bool {
	for _, sub := range substrs {
		if len(s) >= len(sub) {
			for i := 0; i <= len(s)-len(sub); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
		}
	}
	return false
}

func putUint16(b []byte, v uint16) {
	b[0] = byte(v >> 8)
	b[1] = byte(v)
}

func putUint32(b []byte, v uint32) {
	b[0] = byte(v >> 24)
	b[1] = byte(v >> 16)
	b[2] = byte(v >> 8)
	b[3] = byte(v)
}

// ipAddrMatches checks whether the given net.Addr represents the same IP
// as the target netip.Addr. It handles both *net.IPAddr and *net.UDPAddr types.
func ipAddrMatches(addr net.Addr, target netip.Addr) bool {
	if addr == nil {
		return false
	}
	var ip net.IP
	switch a := addr.(type) {
	case *net.IPAddr:
		ip = a.IP
	case *net.UDPAddr:
		ip = a.IP
	case *net.TCPAddr:
		ip = a.IP
	default:
		return false
	}
	ra, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	return ra.Unmap().Compare(target.Unmap()) == 0
}
