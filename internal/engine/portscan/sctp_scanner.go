package portscan

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"time"

	"scantool/internal/model"
)

// ---------------------------------------------------------------------------
// SCTP INIT scan — sends an SCTP INIT chunk and classifies based on response.
//
// SCTP (Stream Control Transmission Protocol, RFC 4960) is a transport-layer
// protocol used by telecom (SS7/SIGTRAN), Diameter, and other applications.
//
// Scan logic:
//   - Send SCTP INIT chunk to the target port.
//   - INIT-ACK response → Port is Open.
//   - ABORT response → Port is Closed.
//   - No response within timeout → Filtered.
// ---------------------------------------------------------------------------

// SCTP chunk type constants (RFC 4960).
const (
	sctpChunkData          = 0
	sctpChunkInit          = 1
	sctpChunkInitAck       = 2
	sctpChunkSack          = 3
	sctpChunkHeartbeat     = 4
	sctpChunkHeartbeatAck  = 5
	sctpChunkAbort         = 6
	sctpChunkShutdown      = 7
	sctpChunkShutdownAck   = 8
	sctpChunkError         = 9
	sctpChunkCookieEcho    = 10
	sctpChunkCookieAck     = 11
	sctpChunkECNE          = 12
	sctpChunkCWR           = 13
	sctpChunkShutdownComplete = 14
)

// sctpScanner performs an SCTP INIT scan on a single IP:port pair.
//
// SCTP uses a four-way handshake for association establishment:
//   INIT → INIT-ACK → COOKIE-ECHO → COOKIE-ACK
//
// The scan sends an INIT and observes the first response:
//   - INIT-ACK: port is open (server accepts associations)
//   - ABORT: port is closed (server rejects the association)
//   - ICMP unreachable or timeout: port is filtered
//
// RFC 4960 section 26.4 specifies that an ABORT may optionally be sent
// in response to an INIT that is not acceptable, but this is implementation-
// dependent. A closed port may also silently discard the INIT.
func sctpScanner(ctx context.Context, ip netip.Addr, port int, timeout time.Duration, maxRetries int) model.PortResult {
	start := time.Now()

	result := model.PortResult{
		IP:        ip,
		Port:      port,
		Protocol:  "sctp",
		ScanType:  model.ScanSCTPINIT,
		Timestamp: time.Now(),
	}

	attempts := maxRetries + 1
	if attempts < 1 {
		attempts = 1
	}

	for attempt := 0; attempt < attempts; attempt++ {
		select {
		case <-ctx.Done():
			result.State = model.PortFiltered
			result.ExtraInfo = "cancelled"
			result.Latency = time.Since(start)
			return result
		default:
		}

		state, extraInfo, lat := sendSCTPINITProbe(ctx, ip, port, timeout)

		switch state {
		case model.PortOpen:
			result.State = model.PortOpen
			result.ExtraInfo = extraInfo
			result.Latency = lat
			return result
		case model.PortClosed:
			result.State = model.PortClosed
			result.ExtraInfo = extraInfo
			result.Latency = lat
			return result
		case model.PortFiltered:
			// Keep trying on retries.
			result.State = model.PortFiltered
			result.ExtraInfo = extraInfo
			result.Latency = timeout
		}

		// Small delay between retries.
		if attempt < attempts-1 {
			select {
			case <-ctx.Done():
				return result
			case <-time.After(time.Duration(50+rand.Intn(100)) * time.Millisecond):
			}
		}
	}

	result.Latency = time.Since(start)
	return result
}

// sendSCTPINITProbe sends a single SCTP INIT chunk and interprets the response.
func sendSCTPINITProbe(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) (model.PortState, string, time.Duration) {
	// Generate random source port and verification tag.
	srcPort := uint16(rand.Intn(16383) + 49152)
	initTag := rand.Uint32()
	initiateTag := rand.Uint32()

	// Build SCTP INIT packet.
	initChunk := buildSCTPINITChunk(initiateTag)
	sctpPkt := buildSCTPPacket(srcPort, uint16(port), initTag, initChunk)

	start := time.Now()

	// Send via raw IP socket (SCTP is IP protocol 132).
	conn, err := dialSCTP(ip, port, timeout)
	if err != nil {
		return model.PortFiltered, fmt.Sprintf("dial error: %v", err), time.Since(start)
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(timeout))

	_, err = conn.Write(sctpPkt)
	if err != nil {
		return model.PortFiltered, fmt.Sprintf("send error: %v", err), time.Since(start)
	}

	// Read response.
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)

	lat := time.Since(start)

	if err != nil {
		if isTimeoutErr(err) {
			return model.PortFiltered, "no response", lat
		}
		if isConnectionRefused(err) {
			return model.PortClosed, "icmp unreachable", lat
		}
		return model.PortFiltered, fmt.Sprintf("recv error: %v", err), lat
	}

	// Parse SCTP common header and chunk type.
	chunkType := parseSCTPChunkType(buf[:n])

	switch chunkType {
	case sctpChunkInitAck:
		// INIT-ACK received — port is open.
		return model.PortOpen, "init-ack received", lat

	case sctpChunkAbort:
		// ABORT received — port is closed.
		abortCause := parseSCTPAbortCause(buf[:n])
		extra := "abort received"
		if abortCause != "" {
			extra = fmt.Sprintf("abort: %s", abortCause)
		}
		return model.PortClosed, extra, lat

	case sctpChunkInit:
		// Another INIT? Collision — consider open.
		return model.PortOpen, "init collision", lat

	case sctpChunkShutdown:
		// Shutdown — port is closing, but was open.
		return model.PortOpen, "shutdown received", lat

	default:
		// Unexpected response.
		return model.PortOpen, fmt.Sprintf("unexpected chunk type %d", chunkType), lat
	}
}

// ---------------------------------------------------------------------------
// SCTP packet construction.
// ---------------------------------------------------------------------------

// buildSCTPPacket builds an SCTP common header followed by one or more chunks.
//
// SCTP Common Header (12 bytes):
//
//	0                   1                   2                   3
//	0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|     Source Port Number        |     Destination Port Number   |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                      Verification Tag                        |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                          Checksum                            |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
func buildSCTPPacket(srcPort, dstPort uint16, vTag uint32, chunks []byte) []byte {
	pkt := make([]byte, 12+len(chunks))
	putUint16(pkt[0:2], srcPort)
	putUint16(pkt[2:4], dstPort)
	putUint32(pkt[4:8], vTag)
	// Checksum at 8:12 — computed later.
	copy(pkt[12:], chunks)

	// Compute CRC32c checksum (RFC 4960 section 3.1).
	// For simplicity, a zero checksum is accepted by some implementations
	// but we compute the proper CRC32c here.
	crc := sctpCRC32c(pkt)
	putUint32(pkt[8:12], crc)

	return pkt
}

// buildSCTPINITChunk builds an SCTP INIT chunk (chunk type 1).
//
// INIT Chunk format:
//
//	0                   1                   2                   3
//	0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|   Type = 1    | Chunk Flags   |       Chunk Length          |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                         Initiate Tag                         |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|           Advertised Receiver Window Credit                  |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|  Number of Outbound Streams  |  Number of Inbound Streams   |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                          Initial TSN                         |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	\                                                               \
//	/              Optional/Variable-Length Parameters              /
//	\                                                               \
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
func buildSCTPINITChunk(initiateTag uint32) []byte {
	const (
		initChunkLen  = 20 // minimum length
		numOutStreams = 10
		numInStreams  = 65535
		initialTSN    = 0
		aRWND         = 131072 // 128KB
	)

	// Add optional supported address types parameter.
	// Parameter Type 12 (Supported Address Types) with IPv4 type.
	suppAddrParam := []byte{
		0x00, 0x0C, // Type = 12 (Supported Address Types)
		0x00, 0x08, // Length = 8
		0x00, 0x05, 0x00, 0x00, // IPv4 address type (5), padding
	}

	totalLen := initChunkLen + len(suppAddrParam)
	chunk := make([]byte, totalLen)

	chunk[0] = sctpChunkInit  // Type
	chunk[1] = 0              // Flags
	putUint16(chunk[2:4], uint16(totalLen))
	putUint32(chunk[4:8], initiateTag)
	putUint32(chunk[8:12], aRWND)
	putUint16(chunk[12:14], numOutStreams)
	putUint16(chunk[14:16], numInStreams)
	putUint32(chunk[16:20], initialTSN)

	copy(chunk[initChunkLen:], suppAddrParam)

	return chunk
}

// parseSCTPChunkType extracts the type of the first SCTP chunk from a packet.
func parseSCTPChunkType(pkt []byte) uint8 {
	if len(pkt) < 13 { // 12-byte common header + 1 byte chunk type
		return 255 // invalid
	}
	return pkt[12] // first byte of first chunk
}

// parseSCTPAbortCause extracts a human-readable cause from an ABORT chunk (type 6).
func parseSCTPAbortCause(pkt []byte) string {
	// ABORT chunk: common header (12) + chunk header (4: type, flags, length)
	if len(pkt) < 16 {
		return ""
	}
	// Check if there are error causes (variable-length).
	// Error Cause format: Cause Code (2) + Cause Length (2) + Cause-Specific Info
	if len(pkt) >= 20 {
		causeCode := uint16(pkt[16])<<8 | uint16(pkt[17])
		causeName := sctpCauseName(causeCode)
		if causeName != "" {
			return causeName
		}
	}
	chunkLen := uint16(pkt[14])<<8 | uint16(pkt[15])
	if chunkLen > 4 {
		return "abort with cause"
	}
	return ""
}

// sctpCauseName returns a human-readable name for common SCTP cause codes.
func sctpCauseName(code uint16) string {
	switch code {
	case 1:
		return "invalid stream identifier"
	case 2:
		return "missing mandatory parameter"
	case 3:
		return "stale cookie error"
	case 4:
		return "out of resource"
	case 5:
		return "unresolvable address"
	case 6:
		return "unrecognized chunk type"
	case 7:
		return "invalid mandatory parameter"
	case 8:
		return "unrecognized parameter"
	case 9:
		return "no user data"
	case 10:
		return "cookie received while shutting down"
	case 11:
		return "restart of an association with new addresses"
	case 12:
		return "user initiated abort"
	case 13:
		return "protocol violation"
	default:
		return ""
	}
}

// ---------------------------------------------------------------------------
// SCTP CRC32c checksum (RFC 4960 Appendix B).
// ---------------------------------------------------------------------------

// sctpCRC32c computes the CRC32c (Castagnoli) checksum for an SCTP packet.
// RFC 4960 section 3.1 specifies the use of CRC32c with polynomial
// 0x1EDC6F41 (also known as iSCSI CRC).
func sctpCRC32c(data []byte) uint32 {
	// CRC32c uses the Castagnoli polynomial 0x1EDC6F41.
	crc := uint32(0xFFFFFFFF)

	for _, b := range data {
		crc ^= uint32(b)
		for i := 0; i < 8; i++ {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0x82F63B78
			} else {
				crc >>= 1
			}
		}
	}

	return crc ^ 0xFFFFFFFF
}

// ---------------------------------------------------------------------------
// SCTP transport — uses raw socket or UDP-encapsulated transport.
//
// Pure SCTP over IP (protocol 132) requires raw socket support. When raw
// sockets are not available, we fall back to SCTP over UDP encapsulation
// (RFC 6951), though this is rarely supported by targets. The primary
// mechanism is raw IP.
// ---------------------------------------------------------------------------

// dialSCTP opens an SCTP connection for sending and receiving SCTP packets.
// It attempts raw IP (protocol 132) first and falls back to the OS SCTP stack.
func dialSCTP(ip netip.Addr, port int, timeout time.Duration) (net.Conn, error) {
	return dialSCTPOS(ip, port, timeout)
}

// dialSCTPOS is the platform-specific SCTP dial function.
// On platforms with native SCTP support (Linux with sctp kernel module),
// this uses the "sctp" network type. Otherwise it falls back to raw IP.
var dialSCTPOS = func(ip netip.Addr, port int, timeout time.Duration) (net.Conn, error) {
	// Try native SCTP first (Linux with sctp.ko loaded).
	addr := netip.AddrPortFrom(ip, uint16(port))
	dialer := net.Dialer{
		Timeout: timeout,
	}
	conn, err := dialer.Dial("sctp", addr.String())
	if err == nil {
		return conn, nil
	}

	// Fallback: raw IP with protocol 132 (SCTP).
	conn, err = dialer.Dial("ip4:132", addr.Addr().String())
	if err != nil {
		return nil, fmt.Errorf("sctp: %w", err)
	}
	return conn, nil
}
