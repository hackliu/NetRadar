package alive

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"scantool/internal/model"
	"scantool/internal/netutil"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// ARPConfig holds the tuning parameters for ARP ping probes.
type ARPConfig struct {
	// Timeout is the maximum time to wait for an ARP reply.
	Timeout time.Duration

	// SourceInterface is the network interface name to use for ARP requests.
	// Leave empty for automatic selection.
	SourceInterface string

	// SourceIP optionally overrides the source IP in ARP requests.
	SourceIP string

	// OuiDB is the MAC vendor lookup database. If nil, vendor lookup is skipped.
	OuiDB OuiLookup
}

// DefaultARPConfig returns a conservative default ARP probe configuration.
func DefaultARPConfig() ARPConfig {
	return ARPConfig{
		Timeout:         2 * time.Second,
		SourceInterface: "",
		SourceIP:        "",
		OuiDB:           nil,
	}
}

// ARPProbe sends ARP request packets to determine whether an IPv4 target
// on the local subnet is alive, and to discover its MAC address.
// This probe is only effective for targets on the same Layer 2 segment.
type ARPProbe struct {
	cfg      ARPConfig
	disabled bool
	reason   string
}

// NewARPProbe creates an ARP probe with the given configuration.
// If pcap is not available on this system, the probe is created in a
// disabled state and will silently return not-alive for all targets.
func NewARPProbe(cfg ARPConfig) *ARPProbe {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}

	p := &ARPProbe{cfg: cfg}

	// Verify pcap availability
	devs, err := pcap.FindAllDevs()
	if err != nil || len(devs) == 0 {
		p.disabled = true
		if err != nil {
			p.reason = fmt.Sprintf("pcap not available: %v", err)
		} else {
			p.reason = "no network devices found"
		}
		getLogger().Info("arp probe disabled", "reason", p.reason)
	}

	return p
}

// Name returns the probe identifier matching model.AliveARP.
func (p *ARPProbe) Name() string {
	return string(model.AliveARP)
}

// Priority returns 0 so ARP runs first for fast-path detection.
func (p *ARPProbe) Priority() int {
	return 0
}

// Enabled reports whether the ARP probe is capable of running on this system.
func (p *ARPProbe) Enabled() bool {
	return !p.disabled
}

// DisableReason returns a human-readable explanation of why ARP is unavailable.
func (p *ARPProbe) DisableReason() string {
	return p.reason
}

// Probe sends an ARP request for the target IPv4 address and waits for
// an ARP reply. If successful, the result includes the target's MAC address
// and vendor information. For IPv6 targets or disabled probes, it returns
// not-alive without error.
func (p *ARPProbe) Probe(ctx context.Context, target netip.Addr) (model.AliveResult, error) {
	result := model.AliveResult{
		IP:        target,
		Timestamp: time.Now(),
	}

	// ARP is IPv4 only
	if !netutil.IsIPv4(target) {
		return result, nil
	}

	if p.disabled {
		return result, nil
	}

	// Determine the network interface and source addresses
	iface, srcIP, srcMAC, err := p.selectInterface(target)
	if err != nil {
		getLogger().Debug("arp interface selection failed",
			"target", target.String(),
			"error", err.Error(),
		)
		return result, fmt.Errorf("arp: select interface: %w", err)
	}

	// Open live pcap handle
	handle, err := pcap.OpenLive(iface.Name, 65535, true, p.cfg.Timeout)
	if err != nil {
		getLogger().Warn("arp pcap open failed",
			"interface", iface.Name,
			"error", err.Error(),
		)
		return result, fmt.Errorf("arp: open pcap: %w", err)
	}
	defer handle.Close()

	// Set BPF filter to only capture ARP packets
	if err := handle.SetBPFFilter("arp"); err != nil {
		return result, fmt.Errorf("arp: set filter: %w", err)
	}

	// Build and send ARP request
	arpReq, err := buildARPRequest(srcMAC, srcIP, target)
	if err != nil {
		return result, fmt.Errorf("arp: build request: %w", err)
	}

	if err := handle.WritePacketData(arpReq); err != nil {
		return result, fmt.Errorf("arp: send request: %w", err)
	}

	sendTime := time.Now()

	// Wait for ARP reply with context cancellation
	deadline := time.After(p.cfg.Timeout)
	packetSource := gopacket.NewPacketSource(handle, layers.LayerTypeEthernet)

	for {
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		case <-deadline:
			return result, nil
		case packet, ok := <-packetSource.Packets():
			if !ok {
				return result, nil
			}

			arpLayer := packet.Layer(layers.LayerTypeARP)
			if arpLayer == nil {
				continue
			}

			arp, _ := arpLayer.(*layers.ARP)
			if arp == nil {
				continue
			}

			// Check if this is a reply to our request
			if arp.Operation != layers.ARPReply {
				continue
			}

			if !net.IP(arp.SourceProtAddress).Equal(target.AsSlice()) {
				continue
			}

			// Found our reply
			elapsed := time.Since(sendTime)
			mac := net.HardwareAddr(arp.SourceHwAddress)

			result.Alive = true
			result.Latency = elapsed
			result.MAC = mac
			result.Methods = []string{string(model.AliveARP)}
			result.Timestamp = time.Now()

			if p.cfg.OuiDB != nil {
				result.MACVendor = p.cfg.OuiDB.Lookup(mac)
			}

			getLogger().Debug("arp reply received",
				"target", target.String(),
				"mac", mac.String(),
				"vendor", result.MACVendor,
				"latency", elapsed.String(),
			)

			return result, nil
		}
	}
}

// selectInterface determines the best network interface to use for ARP probing
// the given target. It returns the interface, source IP, and source MAC.
func (p *ARPProbe) selectInterface(target netip.Addr) (*net.Interface, net.IP, net.HardwareAddr, error) {
	// If a specific interface was configured, use it
	if p.cfg.SourceInterface != "" {
		iface, err := net.InterfaceByName(p.cfg.SourceInterface)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("interface %s: %w", p.cfg.SourceInterface, err)
		}
		srcIP, srcMAC, err := interfaceAddresses(iface)
		if err != nil {
			return nil, nil, nil, err
		}
		return iface, srcIP, srcMAC, nil
	}

	// Auto-select: find the interface with a route to the target
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("list interfaces: %w", err)
	}

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if len(iface.HardwareAddr) == 0 {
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
			if ipnet.IP.To4() == nil {
				continue
			}
			if ipnet.Contains(target.AsSlice()) {
				return &iface, ipnet.IP.To4(), iface.HardwareAddr, nil
			}
		}
	}

	// No direct match; pick the first non-loopback IPv4 interface with a MAC
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if len(iface.HardwareAddr) == 0 {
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
			if ipnet.IP.To4() == nil {
				continue
			}
			return &iface, ipnet.IP.To4(), iface.HardwareAddr, nil
		}
	}

	return nil, nil, nil, fmt.Errorf("no suitable interface found for ARP probing")
}

// interfaceAddresses extracts the IPv4 address and MAC from a network interface.
func interfaceAddresses(iface *net.Interface) (net.IP, net.HardwareAddr, error) {
	if len(iface.HardwareAddr) == 0 {
		return nil, nil, fmt.Errorf("interface %s has no MAC address", iface.Name)
	}

	addrs, err := iface.Addrs()
	if err != nil {
		return nil, nil, fmt.Errorf("list addresses for %s: %w", iface.Name, err)
	}

	for _, addr := range addrs {
		ipnet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipnet.IP.To4()
		if ip4 != nil {
			return ip4, iface.HardwareAddr, nil
		}
	}

	return nil, nil, fmt.Errorf("interface %s has no IPv4 address", iface.Name)
}

// buildARPRequest constructs a raw Ethernet+ARP request packet.
func buildARPRequest(srcMAC net.HardwareAddr, srcIP net.IP, target netip.Addr) ([]byte, error) {
	dstMAC, _ := net.ParseMAC("ff:ff:ff:ff:ff:ff")

	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       dstMAC,
		EthernetType: layers.EthernetTypeARP,
	}

	arp := &layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   srcMAC,
		SourceProtAddress: srcIP.To4(),
		DstHwAddress:      net.HardwareAddr{0, 0, 0, 0, 0, 0},
		DstProtAddress:    target.AsSlice(),
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}

	if err := gopacket.SerializeLayers(buf, opts, eth, arp); err != nil {
		return nil, fmt.Errorf("serialize arp: %w", err)
	}

	return buf.Bytes(), nil
}

// BuildARPPacket is a convenience function for external code that needs to
// construct ARP packets programmatically. It returns a copy of the raw bytes.
func BuildARPPacket(srcMAC string, srcIP string, targetIP string) ([]byte, error) {
	srcHW, err := net.ParseMAC(srcMAC)
	if err != nil {
		return nil, fmt.Errorf("parse src MAC: %w", err)
	}

	srcAddr := net.ParseIP(srcIP)
	if srcAddr == nil {
		return nil, fmt.Errorf("parse src IP: %s", srcIP)
	}
	srcAddr = srcAddr.To4()
	if srcAddr == nil {
		return nil, fmt.Errorf("src IP must be IPv4: %s", srcIP)
	}

	target, err := netip.ParseAddr(targetIP)
	if err != nil {
		return nil, fmt.Errorf("parse target IP: %w", err)
	}

	return buildARPRequest(srcHW, srcAddr, target)
}

// SerializeARPLayers serializes Ethernet and ARP layers into a byte slice.
func SerializeARPLayers(eth *layers.Ethernet, arp *layers.ARP) ([]byte, error) {
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}
	if err := gopacket.SerializeLayers(buf, opts, eth, arp); err != nil {
		return nil, err
	}
	result := make([]byte, len(buf.Bytes()))
	copy(result, buf.Bytes())
	return result, nil
}

// ReadARPReply reads a single ARP reply from a pcap handle, blocking up to
// the configured timeout. It returns the parsed ARP layer or an error.
func ReadARPReply(handle *pcap.Handle, target netip.Addr, timeout time.Duration) (*layers.ARP, error) {
	deadline := time.Now().Add(timeout)

	packetSource := gopacket.NewPacketSource(handle, layers.LayerTypeEthernet)

	for {
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timeout waiting for ARP reply from %s", target.String())
		}
		packet, err := packetSource.NextPacket()
		if err != nil {
			return nil, fmt.Errorf("read arp: %w", err)
		}

		arpLayer := packet.Layer(layers.LayerTypeARP)
		if arpLayer == nil {
			continue
		}

		arp, ok := arpLayer.(*layers.ARP)
		if !ok || arp.Operation != layers.ARPReply {
			continue
		}

		if !bytes.Equal(arp.SourceProtAddress, target.AsSlice()) {
			continue
		}

		return arp, nil
	}
}

// FindARPInterface locates a network interface suitable for ARP probing
// the given target. It is exported for use by other engine components.
func FindARPInterface(target netip.Addr) (*net.Interface, net.IP, net.HardwareAddr, error) {
	probe := &ARPProbe{cfg: ARPConfig{Timeout: 1 * time.Second}}
	return probe.selectInterface(target)
}
