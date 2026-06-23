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

// ---------------------------------------------------------------------------
// UDP scan — sends UDP probes and classifies based on ICMP/response.
// ---------------------------------------------------------------------------

// udpPayloadEntry maps a port to a known application-layer payload that
// is likely to elicit a response if the service is listening.
type udpPayloadEntry struct {
	port    int
	payload []byte
	desc    string
}

// knownUDPPayloads holds protocol-specific probe payloads for common UDP services.
// These payloads are designed to trigger a response from an open port, allowing
// the scanner to distinguish Open from Open|Filtered.
var knownUDPPayloads = []udpPayloadEntry{
	// DNS query for "google.com" A record.
	{
		port: 53,
		payload: []byte{
			0x00, 0x01, 0x01, 0x00, // ID + flags (standard query)
			0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // QDCOUNT=1
			0x06, 'g', 'o', 'o', 'g', 'l', 'e',
			0x03, 'c', 'o', 'm',
			0x00, // null terminator
			0x00, 0x01, // QTYPE A
			0x00, 0x01, // QCLASS IN
		},
		desc: "DNS query",
	},
	// SNMP GetRequest for sysDescr OID (1.3.6.1.2.1.1.1.0).
	{
		port: 161,
		payload: []byte{
			0x30, 0x2a, // SEQUENCE
			0x02, 0x01, 0x00, // version 1
			0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c', // community "public"
			0xa1, 0x1d, // GetRequest PDU
			0x02, 0x01, 0x01, // request-id 1
			0x02, 0x01, 0x00, // error
			0x02, 0x01, 0x00, // error-index
			0x30, 0x12, // varbind list
			0x30, 0x10, // varbind
			0x06, 0x0a, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, // OID 1.3.6.1.2.1.1.1.0
			0x05, 0x00, // NULL value
		},
		desc: "SNMP GetRequest",
	},
	// NTP client request (mode 3).
	{
		port: 123,
		payload: []byte{
			0x1b, // LI=0, VN=3, Mode=3 (client)
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		},
		desc: "NTP client",
	},
	// DHCP Discover.
	{
		port: 67,
		payload: buildDHCPDiscover(),
		desc: "DHCP Discover",
	},
	// SSDP M-SEARCH for UPnP devices.
	{
		port: 1900,
		payload: []byte(
			"M-SEARCH * HTTP/1.1\r\n" +
				"HOST: 239.255.255.250:1900\r\n" +
				"MAN: \"ssdp:discover\"\r\n" +
				"MX: 1\r\n" +
				"ST: ssdp:all\r\n" +
				"\r\n",
		),
		desc: "SSDP M-SEARCH",
	},
	// mDNS query.
	{
		port: 5353,
		payload: []byte{
			0x00, 0x00, 0x00, 0x00, // ID + flags (query)
			0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // QDCOUNT=1
			0x08, '_', 's', 'e', 'r', 'v', 'i', 'c', 'e', 's',
			0x07, '_', 'd', 'n', 's', '-', 's', 'd',
			0x04, '_', 'u', 'd', 'p',
			0x05, 'l', 'o', 'c', 'a', 'l',
			0x00,       // null terminator
			0x00, 0x0c, // QTYPE PTR
			0x00, 0x01, // QCLASS IN
		},
		desc: "mDNS query",
	},
	// NetBIOS Name Service query.
	{
		port: 137,
		payload: []byte{
			0x00, 0x00, // Transaction ID
			0x00, 0x10, // Flags: query
			0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // QDCOUNT=1
			0x20, 'C', 'K', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
			0x00,       // Name terminator
			0x00, 0x21, // QTYPE NBSTAT
			0x00, 0x01, // QCLASS IN
		},
		desc: "NetBIOS query",
	},
}

// buildDHCPDiscover constructs a minimal DHCP DISCOVER packet.
func buildDHCPDiscover() []byte {
	const (
		opBOOTREQUEST = 1
		htypeEthernet = 1
		hlenEther     = 6
		dhcpDiscover  = 1
	)

	// Build a minimal DHCP packet inside a BOOTP frame.
	pkt := make([]byte, 300)
	pkt[0] = opBOOTREQUEST
	pkt[1] = htypeEthernet
	pkt[2] = hlenEther
	pkt[3] = 0 // hops
	// Transaction ID: random
	pkt[4] = byte(rand.Intn(256))
	pkt[5] = byte(rand.Intn(256))
	pkt[6] = byte(rand.Intn(256))
	pkt[7] = byte(rand.Intn(256))
	// Flags: 0x8000 = broadcast
	pkt[10] = 0x80
	// Client hardware address: zero for probe (we don't know the MAC)
	// Bootp legacy: 236 bytes of padding already zero.

	// DHCP magic cookie at offset 236
	pkt[236] = 99
	pkt[237] = 130
	pkt[238] = 83
	pkt[239] = 99

	// DHCP option 53: DHCP Message Type = Discover
	pkt[240] = 53  // option code
	pkt[241] = 1   // length
	pkt[242] = 1   // DHCPDISCOVER

	// DHCP option 55: Parameter Request List
	pkt[243] = 55  // option code
	pkt[244] = 4   // length
	pkt[245] = 1   // Subnet Mask
	pkt[246] = 3   // Router
	pkt[247] = 6   // DNS Server
	pkt[248] = 15  // Domain Name

	// DHCP option 255: End
	pkt[249] = 255

	return pkt[:250]
}

// selectUDPPayload returns the best-known payload for the given port, or a
// generic single-byte probe packet if no protocol-specific payload is known.
func selectUDPPayload(port int, fragment bool) ([]byte, string) {
	for _, e := range knownUDPPayloads {
		if e.port == port {
			payload := make([]byte, len(e.payload))
			copy(payload, e.payload)
			return payload, e.desc
		}
	}

	// Generic probe: a single zero byte. Many UDP services respond
	// with an error or banner to any data.
	return []byte{0x00}, "generic udp probe"
}

// ---------------------------------------------------------------------------
// UDP scan function.
// ---------------------------------------------------------------------------

// udpScanResult holds the outcome of a single UDP probe attempt.
type udpScanResult struct {
	state     model.PortState
	extraInfo string
	latency   time.Duration
	retries   int
}

// udpScan performs a UDP scan against a single IP:port pair.
//
// Strategy:
//  1. Send a protocol-specific payload (if known for the port).
//  2. If an ICMP Port Unreachable (Type 3, Code 3) is received, the port is
//     Closed.
//  3. If a valid UDP response arrives from the target, the port is Open.
//  4. If no response arrives within the timeout, the port is Open|Filtered
//     (the firewall may have dropped our packet or the service may have
//     silently discarded our probe).
//  5. Retry logic: on Open|Filtered, retry up to cfg.MaxRetries times to
//     reduce false positives from packet loss.
func udpScan(ctx context.Context, ip netip.Addr, port int, timeout time.Duration, maxRetries int, fragment bool) model.PortResult {
	start := time.Now()

	result := udpScanResult{
		state:   model.PortOpenFiltered,
		latency: timeout, // worst-case default
	}

	attempts := maxRetries + 1
	if attempts < 1 {
		attempts = 1
	}

	for attempt := 0; attempt < attempts; attempt++ {
		select {
		case <-ctx.Done():
			return model.PortResult{
				IP:        ip,
				Port:      port,
				Protocol:  "udp",
				State:     model.PortFiltered,
				ScanType:  model.ScanUDP,
				Latency:   time.Since(start),
				ExtraInfo: "cancelled",
				Timestamp: time.Now(),
			}
		default:
		}

		attemptStart := time.Now()
		r := udpProbeSingle(ctx, ip, port, timeout, fragment)
		r.retries = attempt

		switch r.state {
		case model.PortOpen:
			// Definitive response — done.
			result = r
			goto done
		case model.PortClosed:
			// ICMP unreachable — done, port is definitively closed.
			result = r
			goto done
		case model.PortOpenFiltered:
			// Ambiguous — may retry.
			if r.latency < result.latency {
				result.latency = r.latency
			}
			result.state = model.PortOpenFiltered
			result.extraInfo = r.extraInfo
		}

		// Small delay between retries to avoid triggering rate limits.
		if attempt < attempts-1 {
			select {
			case <-ctx.Done():
				goto done
			case <-time.After(time.Duration(50+rand.Intn(100)) * time.Millisecond):
			}
			_ = attemptStart
		}
	}

done:
	return model.PortResult{
		IP:        ip,
		Port:      port,
		Protocol:  "udp",
		State:     result.state,
		ScanType:  model.ScanUDP,
		Latency:   result.latency,
		ExtraInfo: fmtExtraInfo(result),
		Timestamp: time.Now(),
	}
}

// fmtExtraInfo formats the extra info string with retry information.
func fmtExtraInfo(r udpScanResult) string {
	if r.extraInfo == "" {
		return ""
	}
	if r.retries > 0 {
		return fmt.Sprintf("%s (retry %d/%d)", r.extraInfo, r.retries, r.retries+1)
	}
	return r.extraInfo
}

// udpProbeSingle sends one UDP probe and interprets the result.
func udpProbeSingle(ctx context.Context, ip netip.Addr, port int, timeout time.Duration, fragment bool) udpScanResult {
	payload, payloadDesc := selectUDPPayload(port, fragment)

	// Create a UDP connection.
	addr := netip.AddrPortFrom(ip, uint16(port))
	udpAddr := net.UDPAddrFromAddrPort(addr)

	dialer := net.Dialer{
		Timeout:  0, // we handle timeout ourselves via context
		LocalAddr: nil,
	}

	conn, err := dialer.DialContext(ctx, "udp", udpAddr.String())
	if err != nil {
		return udpScanResult{
			state:     model.PortFiltered,
			extraInfo: fmt.Sprintf("dial error: %v", err),
		}
	}
	defer conn.Close()

	// Set deadline for write + read.
	dl := time.Now().Add(timeout)
	conn.SetDeadline(dl)

	// Write the probe.
	_, err = conn.Write(payload)
	if err != nil {
		// Check for ICMP errors reflected via the socket error model.
		if isConnectionRefused(err) {
			return udpScanResult{
				state:     model.PortClosed,
				extraInfo: "icmp port unreachable",
			}
		}
		return udpScanResult{
			state:     model.PortFiltered,
			extraInfo: fmt.Sprintf("write error: %v", err),
		}
	}

	// Try to read a response.
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)

	switch {
	case err == nil:
		// Got actual UDP data back — port is open.
		respLen := n
		respPreview := ""
		if respLen > 0 {
			if respLen > 32 {
				respLen = 32
			}
			respPreview = fmt.Sprintf(", response %d bytes", n)
		}
		return udpScanResult{
			state:     model.PortOpen,
			extraInfo: fmt.Sprintf("%s%s", payloadDesc, respPreview),
		}

	case isTimeoutErr(err):
		// No response — could be open (service ignored our probe) or filtered.
		return udpScanResult{
			state:     model.PortOpenFiltered,
			extraInfo: "no response",
			latency:   timeout,
		}

	case isConnectionRefused(err):
		// ICMP Port Unreachable reflected.
		return udpScanResult{
			state:     model.PortClosed,
			extraInfo: "icmp port unreachable",
		}

	default:
		// Some other network error.
		return udpScanResult{
			state:     model.PortFiltered,
			extraInfo: fmt.Sprintf("error: %v", err),
		}
	}
}

// isConnectionRefused reports whether err represents an ICMP port unreachable
// error. On many platforms this surfaces as "connection refused" on a UDP socket.
func isConnectionRefused(err error) bool {
	if err == nil {
		return false
	}
	errStr := err.Error()
	return containsAny(errStr, "refused", "connection refused", "unreachable")
}

// ---------------------------------------------------------------------------
// ICMP listener goroutine for passive ICMP error detection.
// ---------------------------------------------------------------------------

// icmpListener listens for incoming ICMP Destination Unreachable messages
// and reports them via a channel so that UDP and SCTP scanners can
// distinguish "filtered" from "closed" more reliably.
type icmpListener struct {
	conn   *icmpConn
	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	pendings map[udpKey]chan icmpResult
}

// udpKey identifies a pending UDP probe (IP + port + source port).
type udpKey struct {
	ip   netip.Addr
	port int
}

// icmpResult is delivered when an ICMP error is received.
type icmpResult struct {
	icmpType uint8
	icmpCode uint8
}

// newICMPListener starts an ICMP listener goroutine that watches for
// Destination Unreachable messages and routes them to pending probes.
func newICMPListener(ctx context.Context) (*icmpListener, error) {
	l := &icmpListener{
		pendings: make(map[udpKey]chan icmpResult),
	}
	l.ctx, l.cancel = context.WithCancel(ctx)

	c, err := listenICMP()
	if err != nil {
		l.cancel()
		return nil, err
	}
	l.conn = c

	go l.run()
	return l, nil
}

// run is the main loop of the ICMP listener goroutine.
func (l *icmpListener) run() {
	defer l.conn.close()
	defer l.cancel()

	buf := make([]byte, 2048)
	for {
		select {
		case <-l.ctx.Done():
			return
		default:
		}

		n, addr, err := l.conn.read(buf, time.Now().Add(100*time.Millisecond))
		if err != nil {
			if isTimeoutErr(err) {
				continue
			}
			return
		}

		icmpType, icmpCode, embeddedIP, embeddedPort := parseICMPError(buf[:n])
		if embeddedIP.IsValid() {
			key := udpKey{ip: embeddedIP, port: embeddedPort}
			l.mu.Lock()
			ch, ok := l.pendings[key]
			if ok {
				select {
				case ch <- icmpResult{icmpType: icmpType, icmpCode: icmpCode}:
				default:
				}
			}
			l.mu.Unlock()
		}
		_ = addr
	}
}

// registerPending registers a probe for ICMP error notification.
func (l *icmpListener) registerPending(key udpKey) chan icmpResult {
	l.mu.Lock()
	defer l.mu.Unlock()
	ch := make(chan icmpResult, 1)
	l.pendings[key] = ch
	return ch
}

// unregisterPending removes a pending probe registration.
func (l *icmpListener) unregisterPending(key udpKey) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ch, ok := l.pendings[key]
	if ok {
		close(ch)
		delete(l.pendings, key)
	}
}

// close stops the ICMP listener.
func (l *icmpListener) close() {
	l.cancel()
	if l.conn != nil {
		l.conn.close()
	}
}

// ---------------------------------------------------------------------------
// Platform-abstracted ICMP socket.
// ---------------------------------------------------------------------------

// icmpConn abstracts an ICMP listening socket.
type icmpConn struct {
	conn net.PacketConn
}

// listenICMP opens an ICMP socket for receiving ICMP error messages.
func listenICMP() (*icmpConn, error) {
	return listenICMPOS()
}

// listenICMPOS is the platform-specific implementation for opening an ICMP socket.
var listenICMPOS = func() (*icmpConn, error) {
	// Try IPv4 ICMP first.
	conn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		// Fallback: try raw IP socket.
		conn, err = net.ListenPacket("ip4:1", "0.0.0.0")
		if err != nil {
			return nil, fmt.Errorf("cannot open ICMP listener: %w", err)
		}
	}
	return &icmpConn{conn: conn}, nil
}

func (c *icmpConn) read(buf []byte, deadline time.Time) (int, net.Addr, error) {
	c.conn.SetReadDeadline(deadline)
	return c.conn.ReadFrom(buf)
}

func (c *icmpConn) close() error {
	return c.conn.Close()
}

// parseICMPError extracts the embedded IP address and port from an ICMP
// Destination Unreachable (Type 3) or Time Exceeded (Type 11) message.
func parseICMPError(pkt []byte) (icmpType, icmpCode uint8, ip netip.Addr, port int) {
	if len(pkt) < 8 {
		return
	}
	icmpType = pkt[0]
	icmpCode = pkt[1]

	// ICMP error messages embed the original IP header + 8 bytes of the
	// original datagram starting at offset 8.
	if len(pkt) < 36 {
		return
	}

	originalIP := pkt[8:]
	if len(originalIP) < 20 {
		return
	}

	// Extract destination IP from the embedded original IP header.
	ipHeaderLen := int(originalIP[0]&0x0F) * 4
	if ipHeaderLen < 20 || len(originalIP) < ipHeaderLen+4 {
		return
	}

	// Extract protocol field.
	proto := originalIP[9]

	// Only handle UDP (17) — the embedded port is in the UDP header
	// which follows the IP header.
	if proto != 17 {
		return
	}
	if len(originalIP) < ipHeaderLen+4 {
		return
	}

	ipBytes := originalIP[16:20]
	ip, _ = netip.AddrFromSlice(ipBytes)

	// UDP header: source port (2) + dest port (2)
	udpHdr := originalIP[ipHeaderLen:]
	if len(udpHdr) < 4 {
		return
	}
	port = int(uint16(udpHdr[2])<<8 | uint16(udpHdr[3]))

	return
}

// ---------------------------------------------------------------------------
// ICMP Time Exceeded listener (for traceroute-like use).
// ---------------------------------------------------------------------------

// listenICMPTimeout opens a listener that also captures ICMP Time Exceeded
// (Type 11), which firewalls may send instead of Destination Unreachable.
// This is the same as listenICMP but also matches Type 11.
var listenICMPTimeout = listenICMPOS // reuse the same listening mechanism
