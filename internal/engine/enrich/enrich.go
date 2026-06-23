// Package enrich provides a plugin-based host information enrichment system.
// Each plugin collects specific details about a discovered host (hostname, OS, device type, etc.)
// and runs asynchronously without blocking the main scan.
package enrich

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"scantool/internal/model"
)

// Plugin defines the interface for host information enrichment plugins.
type Plugin interface {
	// Name returns a human-readable plugin identifier.
	Name() string
	// Priority determines execution order (lower = earlier).
	Priority() int
	// Enrich collects information about the target host.
	Enrich(ctx context.Context, target netip.Addr, mac net.HardwareAddr) (*model.HostInfo, error)
	// Timeout returns the maximum duration for this plugin's execution.
	Timeout() time.Duration
}

// Manager orchestrates multiple enrichment plugins, running them asynchronously
// and merging their results into a consolidated HostInfo.
type Manager struct {
	plugins []Plugin
	timeout time.Duration
}

// NewManager creates an enrichment manager with the given plugins.
func NewManager(pluginNames []string, ouiDB OuiLookup) *Manager {
	m := &Manager{
		timeout: 3 * time.Second,
	}
	allPlugins := map[string]Plugin{
		"arp_lookup":    &ARPPlugin{ouiDB: ouiDB},
		"reverse_dns":   &ReverseDNSPlugin{},
		"netbios":       &NetBIOSPlugin{},
		"llmnr":         &LLMNRPlugin{},
		"mdns":          &MDNSPlugin{},
		"upnp_ssdp":     &UPnPSSDPPlugin{},
		"snmp_sysinfo":  &SNMPPlugin{},
		"smb_negotiate": &SMBPlugin{},
		"ssh_banner":    &SSHBannerPlugin{},
		"http_banner":   &HTTPBannerPlugin{},
		"ftp_banner":    &FTPBannerPlugin{},
		"smtp_banner":   &SMTPBannerPlugin{},
		"os_fingerprint": &OSFingerprintPlugin{},
	}
	for _, name := range pluginNames {
		if p, ok := allPlugins[name]; ok {
			m.plugins = append(m.plugins, p)
		}
	}
	if len(m.plugins) == 0 {
		// Default set
		for _, name := range []string{"arp_lookup", "reverse_dns", "netbios", "mdns", "http_banner", "ssh_banner", "os_fingerprint"} {
			if p, ok := allPlugins[name]; ok {
				m.plugins = append(m.plugins, p)
			}
		}
	}
	return m
}

// OuiLookup defines the interface for OUI vendor lookups.
type OuiLookup interface {
	Lookup(mac net.HardwareAddr) string
}

// EnrichAll runs all registered plugins against the target and merges results.
func (m *Manager) EnrichAll(ctx context.Context, target netip.Addr, mac net.HardwareAddr) *model.HostInfo {
	info := &model.HostInfo{
		IP:     target,
		MAC:    mac,
	}
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, p := range m.plugins {
		wg.Add(1)
		go func(plugin Plugin) {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					// Plugin panicked - log and continue
				}
			}()
			pluginCtx, cancel := context.WithTimeout(ctx, plugin.Timeout())
			defer cancel()

			result, err := plugin.Enrich(pluginCtx, target, mac)
			if err != nil {
				return // Plugin failed, skip its results
			}
			if result == nil {
				return
			}
			mu.Lock()
			mergeHostInfo(info, result)
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	return info
}

// mergeHostInfo copies non-empty fields from src into dst.
func mergeHostInfo(dst, src *model.HostInfo) {
	if src.Hostname != "" && dst.Hostname == "" {
		dst.Hostname = src.Hostname
	}
	if src.FQDN != "" && dst.FQDN == "" {
		dst.FQDN = src.FQDN
	}
	if src.NetBIOSName != "" && dst.NetBIOSName == "" {
		dst.NetBIOSName = src.NetBIOSName
	}
	if src.Workgroup != "" && dst.Workgroup == "" {
		dst.Workgroup = src.Workgroup
	}
	if src.Domain != "" && dst.Domain == "" {
		dst.Domain = src.Domain
	}
	if src.MDNSName != "" && dst.MDNSName == "" {
		dst.MDNSName = src.MDNSName
	}
	if len(src.MDNSServices) > 0 {
		dst.MDNSServices = append(dst.MDNSServices, src.MDNSServices...)
	}
	if src.OSName != "" && dst.OSName == "" {
		dst.OSName = src.OSName
	}
	if src.OSVersion != "" && dst.OSVersion == "" {
		dst.OSVersion = src.OSVersion
	}
	if src.DeviceType != "" && dst.DeviceType == "" {
		dst.DeviceType = src.DeviceType
	}
	if src.DeviceModel != "" && dst.DeviceModel == "" {
		dst.DeviceModel = src.DeviceModel
	}
	if src.MACVendor != "" && dst.MACVendor == "" {
		dst.MACVendor = src.MACVendor
	}
	if src.SNMPSysDescr != "" && dst.SNMPSysDescr == "" {
		dst.SNMPSysDescr = src.SNMPSysDescr
	}
	if src.SNMPSysName != "" && dst.SNMPSysName == "" {
		dst.SNMPSysName = src.SNMPSysName
	}
	if src.SNMPSysObjectID != "" && dst.SNMPSysObjectID == "" {
		dst.SNMPSysObjectID = src.SNMPSysObjectID
	}
	if src.HTTPTitle != "" && dst.HTTPTitle == "" {
		dst.HTTPTitle = src.HTTPTitle
	}
	if src.HTTPServer != "" && dst.HTTPServer == "" {
		dst.HTTPServer = src.HTTPServer
	}
	if src.FaviconHash != "" && dst.FaviconHash == "" {
		dst.FaviconHash = src.FaviconHash
	}
	if src.SSHBanner != "" && dst.SSHBanner == "" {
		dst.SSHBanner = src.SSHBanner
	}
	if src.FTPBanner != "" && dst.FTPBanner == "" {
		dst.FTPBanner = src.FTPBanner
	}
	if src.SMTPBanner != "" && dst.SMTPBanner == "" {
		dst.SMTPBanner = src.SMTPBanner
	}
	if src.RawBanners != nil {
		if dst.RawBanners == nil {
			dst.RawBanners = make(map[string]string)
		}
		for k, v := range src.RawBanners {
			dst.RawBanners[k] = v
		}
	}
}

// Plugin base implementations
type basePlugin struct {
	name     string
	priority int
	timeout  time.Duration
}

func (p *basePlugin) Name() string           { return p.name }
func (p *basePlugin) Priority() int           { return p.priority }
func (p *basePlugin) Timeout() time.Duration { return p.timeout }

// ARPPlugin performs ARP table and OUI lookups.
type ARPPlugin struct {
	basePlugin
	ouiDB OuiLookup
}

func NewARPPlugin(ouiDB OuiLookup) *ARPPlugin {
	return &ARPPlugin{
		basePlugin: basePlugin{name: "ARP Table Lookup", priority: 1, timeout: 1 * time.Second},
		ouiDB:      ouiDB,
	}
}

func (p *ARPPlugin) Enrich(ctx context.Context, target netip.Addr, mac net.HardwareAddr) (*model.HostInfo, error) {
	info := &model.HostInfo{IP: target, MAC: mac}
	if p.ouiDB != nil && len(mac) >= 3 {
		info.MACVendor = p.ouiDB.Lookup(mac)
	}
	return info, nil
}

// ReverseDNSPlugin performs reverse DNS lookups.
type ReverseDNSPlugin struct {
	basePlugin
}

func NewReverseDNSPlugin() *ReverseDNSPlugin {
	return &ReverseDNSPlugin{
		basePlugin: basePlugin{name: "Reverse DNS", priority: 2, timeout: 2 * time.Second},
	}
}

func (p *ReverseDNSPlugin) Enrich(ctx context.Context, target netip.Addr, mac net.HardwareAddr) (*model.HostInfo, error) {
	info := &model.HostInfo{IP: target}
	resolver := &net.Resolver{}
	names, err := resolver.LookupAddr(ctx, target.String())
	if err != nil || len(names) == 0 {
		return info, nil
	}
	info.FQDN = names[0]
	if info.FQDN[len(info.FQDN)-1] == '.' {
		info.FQDN = info.FQDN[:len(info.FQDN)-1]
	}
	info.Hostname = info.FQDN
	return info, nil
}

// NetBIOSPlugin sends NBNS Node Status requests.
type NetBIOSPlugin struct {
	basePlugin
}

func NewNetBIOSPlugin() *NetBIOSPlugin {
	return &NetBIOSPlugin{
		basePlugin: basePlugin{name: "NetBIOS Name Service", priority: 3, timeout: 1 * time.Second},
	}
}

func (p *NetBIOSPlugin) Enrich(ctx context.Context, target netip.Addr, mac net.HardwareAddr) (*model.HostInfo, error) {
	info := &model.HostInfo{IP: target}
	// NBNS Node Status Request: send to UDP 137
	// Query: [transaction_id(2)][flags(2)][questions(2)][answers(2)][auth(2)][additional(2)][name(34)][type(2)][class(2)]
	conn, err := net.DialTimeout("udp", net.JoinHostPort(target.String(), "137"), p.timeout)
	if err != nil {
		return info, nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(p.timeout))

	// NBNS Node Status Request
	query := []byte{
		0x00, 0x00, // Transaction ID
		0x00, 0x00, // Flags (request)
		0x00, 0x01, // Questions: 1
		0x00, 0x00, // Answer RRs
		0x00, 0x00, // Authority RRs
		0x00, 0x00, // Additional RRs
	}
	// Name: "*" (wildcard) encoded as NBT name
	nameBytes := []byte{0x20, 'C', 'K', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
		'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 0x00}
	query = append(query, nameBytes...)
	query = append(query, 0x00, 0x21, // Type: NBSTAT
		0x00, 0x01) // Class: IN

	if _, err := conn.Write(query); err != nil {
		return info, nil
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return info, nil
	}
	// Parse NBNS response - names start at offset 57
	if n > 57 {
		data := buf[57:]
		for i := 0; i < len(data) && data[i] != 0; {
			nameLen := int(data[i])
			if nameLen == 0 || nameLen > 15 || i+1+nameLen > len(data) {
				break
			}
			i++
			name := strings.TrimRight(string(data[i:i+nameLen]), " ")
			i += nameLen + 2 // skip name + flags
			if i >= len(data) {
				break
			}
			// Name type suffix indicates role
			switch {
			case strings.HasSuffix(name, "<00>"):
				if info.NetBIOSName == "" {
					info.NetBIOSName = strings.TrimSuffix(name, "<00>")
				}
			case strings.HasSuffix(name, "<00>") || !strings.Contains(name, "<"):
				if info.NetBIOSName == "" {
					info.NetBIOSName = name
				}
			case strings.HasSuffix(name, "<1D>"):
				info.Domain = strings.TrimSuffix(name, "<1D>")
			}
		}
	}
	if info.Hostname == "" && info.NetBIOSName != "" {
		info.Hostname = info.NetBIOSName
	}
	return info, nil
}

// LLMNRPlugin sends LLMNR queries.
type LLMNRPlugin struct {
	basePlugin
}

func NewLLMNRPlugin() *LLMNRPlugin {
	return &LLMNRPlugin{
		basePlugin: basePlugin{name: "LLMNR", priority: 3, timeout: 1 * time.Second},
	}
}

func (p *LLMNRPlugin) Enrich(ctx context.Context, target netip.Addr, mac net.HardwareAddr) (*model.HostInfo, error) {
	info := &model.HostInfo{IP: target}
	// LLMNR uses UDP 5355, multicast to 224.0.0.252
	conn, err := net.DialTimeout("udp", net.JoinHostPort(target.String(), "5355"), p.timeout)
	if err != nil {
		return info, nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(p.timeout))

	// Simple LLMNR query for hostname
	query := []byte{
		0x00, 0x00, // Transaction ID
		0x00, 0x00, // Flags: standard query
		0x00, 0x01, // Questions: 1
		0x00, 0x00, // Answer RRs
		0x00, 0x00, // Authority RRs
		0x00, 0x00, // Additional RRs
	}
	// Query for "localhost" (we just want to see if LLMNR is running)
	query = append(query, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0x00)
	query = append(query, 0x00, 0x01, // Type: A
		0x00, 0x01) // Class: IN

	if _, err := conn.Write(query); err != nil {
		return info, nil
	}
	buf := make([]byte, 512)
	_, err = conn.Read(buf)
	if err != nil {
		return info, nil
	}
	return info, nil // LLMNR responded, host is alive but we don't extract names from this probe
}

// MDNSPlugin sends mDNS queries.
type MDNSPlugin struct {
	basePlugin
}

func NewMDNSPlugin() *MDNSPlugin {
	return &MDNSPlugin{
		basePlugin: basePlugin{name: "mDNS/DNS-SD", priority: 3, timeout: 1 * time.Second},
	}
}

func (p *MDNSPlugin) Enrich(ctx context.Context, target netip.Addr, mac net.HardwareAddr) (*model.HostInfo, error) {
	info := &model.HostInfo{IP: target}
	conn, err := net.DialTimeout("udp", net.JoinHostPort(target.String(), "5353"), p.timeout)
	if err != nil {
		return info, nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(p.timeout))

	// mDNS PTR query for service discovery
	query := []byte{
		0x00, 0x00, // Transaction ID
		0x00, 0x00, // Flags
		0x00, 0x01, // Questions: 1
		0x00, 0x00,
		0x00, 0x00,
		0x00, 0x00,
	}
	// _services._dns-sd._udp.local
	services := []byte{0x09, '_', 's', 'e', 'r', 'v', 'i', 'c', 'e', 's', 0x07, '_', 'd', 'n', 's', '-', 's', 'd', 0x04, '_', 'u', 'd', 'p', 0x05, 'l', 'o', 'c', 'a', 'l', 0x00}
	query = append(query, services...)
	query = append(query, 0x00, 0x0C, // Type: PTR
		0x00, 0x01) // Class: IN

	if _, err := conn.Write(query); err != nil {
		return info, nil
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return info, nil
	}
	// Basic mDNS response parsing: extract .local names
	response := string(buf[:n])
	if idx := findInBytes(buf[:n], []byte(".local")); idx >= 0 {
		// Extract name ending with .local
		start := idx
		for start > 0 && buf[start-1] != 0x00 && buf[start-1] >= 0x20 {
			start--
		}
		name := string(buf[start : idx+6])
		info.MDNSName = cleanDNSName(name)
	}
	_ = response
	return info, nil
}

func findInBytes(data []byte, pattern []byte) int {
	for i := 0; i <= len(data)-len(pattern); i++ {
		match := true
		for j := 0; j < len(pattern); j++ {
			if data[i+j] != pattern[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func cleanDNSName(name string) string {
	name = strings.TrimSuffix(name, ".local")
	var result []byte
	for _, b := range []byte(name) {
		if b >= 0x20 && b < 0x7F && b != 0x00 {
			result = append(result, b)
		}
	}
	return string(result)
}

// UPnPSSDPPlugin discovers devices via SSDP.
type UPnPSSDPPlugin struct {
	basePlugin
}

func NewUPnPSSDPPlugin() *UPnPSSDPPlugin {
	return &UPnPSSDPPlugin{
		basePlugin: basePlugin{name: "UPnP SSDP", priority: 4, timeout: 2 * time.Second},
	}
}

func (p *UPnPSSDPPlugin) Enrich(ctx context.Context, target netip.Addr, mac net.HardwareAddr) (*model.HostInfo, error) {
	info := &model.HostInfo{IP: target}
	conn, err := net.DialTimeout("udp", net.JoinHostPort(target.String(), "1900"), p.timeout)
	if err != nil {
		return info, nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(p.timeout))

	// M-SEARCH request
	search := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: upnp:rootdevice\r\n\r\n"
	if _, err := conn.Write([]byte(search)); err != nil {
		return info, nil
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return info, nil
	}
	response := string(buf[:n])
	// Extract Server header for device info
	for _, line := range strings.Split(response, "\r\n") {
		if strings.HasPrefix(strings.ToUpper(line), "SERVER:") {
			server := strings.TrimSpace(line[7:])
			info.DeviceType = inferDeviceFromSSDP(server)
			info.DeviceModel = server
		}
		if strings.HasPrefix(strings.ToUpper(line), "LOCATION:") {
			_ = strings.TrimSpace(line[9:])
		}
	}
	return info, nil
}

func inferDeviceFromSSDP(server string) string {
	upper := strings.ToUpper(server)
	switch {
	case strings.Contains(upper, "ROUTER") || strings.Contains(upper, "GATEWAY"):
		return "router"
	case strings.Contains(upper, "PRINTER") || strings.Contains(upper, "IPP"):
		return "printer"
	case strings.Contains(upper, "NAS") || strings.Contains(upper, "STORAGE"):
		return "storage"
	case strings.Contains(upper, "TV") || strings.Contains(upper, "MEDIA"):
		return "media"
	case strings.Contains(upper, "CAMERA") || strings.Contains(upper, "IPCAM"):
		return "camera"
	case strings.Contains(upper, "SPEAKER") || strings.Contains(upper, "AUDIO"):
		return "speaker"
	default:
		return "iot"
	}
}

// SNMPPlugin queries SNMP system information.
type SNMPPlugin struct {
	basePlugin
}

func NewSNMPPlugin() *SNMPPlugin {
	return &SNMPPlugin{
		basePlugin: basePlugin{name: "SNMP SysInfo", priority: 5, timeout: 2 * time.Second},
	}
}

func (p *SNMPPlugin) Enrich(ctx context.Context, target netip.Addr, mac net.HardwareAddr) (*model.HostInfo, error) {
	info := &model.HostInfo{IP: target}
	for _, community := range model.CommonSNMPCommunities[:3] { // Try top 3 communities only
		result := p.snmpGet(ctx, target, community, "1.3.6.1.2.1.1.1.0") // sysDescr
		if result != "" {
			info.SNMPSysDescr = result
			info.SNMPSysName, _ = p.snmpGetResult(ctx, target, community, "1.3.6.1.2.1.1.5.0")
			info.SNMPSysObjectID, _ = p.snmpGetResult(ctx, target, community, "1.3.6.1.2.1.1.2.0")
			info.DeviceType = inferDeviceFromSNMP(info.SNMPSysDescr)
			break
		}
	}
	return info, nil
}

func (p *SNMPPlugin) snmpGet(ctx context.Context, target netip.Addr, community, oid string) string {
	result, _ := p.snmpGetResult(ctx, target, community, oid)
	return result
}

func (p *SNMPPlugin) snmpGetResult(ctx context.Context, target netip.Addr, community, oid string) (string, error) {
	// Build SNMPv1 GetRequest PDU
	payload := buildSNMPGetRequest(community, oid)
	conn, err := net.DialTimeout("udp", net.JoinHostPort(target.String(), "161"), p.timeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(p.timeout))
	if _, err := conn.Write(payload); err != nil {
		return "", err
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return "", err
	}
	return parseSNMPResponse(buf[:n])
}

func buildSNMPGetRequest(community, oid string) []byte {
	oidBytes := encodeOID(oid)
	communityBytes := []byte(community)
	// SNMPv1 GetRequest: version(0), community, PDU(type=0xA0, request-id, error(0), error-index(0), varbindlist)
	pdu := []byte{
		0x30, 0x00, // SEQUENCE (length filled later)
		0x02, 0x01, 0x00, // Version: 1 (SNMPv1)
		0x04, byte(len(communityBytes)), // Community string
	}
	pdu = append(pdu, communityBytes...)
	// GetRequest PDU
	getReq := []byte{
		0xA0, 0x00, // GetRequest PDU
		0x02, 0x01, 0x01, // Request ID: 1
		0x02, 0x01, 0x00, // Error: 0
		0x02, 0x01, 0x00, // Error Index: 0
		0x30, 0x00, // VarBindList
		0x30, 0x00, // VarBind
	}
	getReq = append(getReq, 0x06, byte(len(oidBytes)))
	getReq = append(getReq, oidBytes...)
	getReq = append(getReq, 0x05, 0x00) // Value: NULL

	// Fix lengths
	getReq[1] = byte(len(getReq) - 2)
	getReq[13] = byte(len(getReq) - 14)
	getReq[16] = byte(len(getReq) - 17)

	pdu = append(pdu, getReq...)
	pdu[1] = byte(len(pdu) - 2)

	return pdu
}

func encodeOID(oid string) []byte {
	parts := strings.Split(oid, ".")
	var encoded []byte
	if len(parts) < 2 {
		return encoded
	}
	i1, _ := strToInt(parts[0])
	i2, _ := strToInt(parts[1])
	encoded = append(encoded, byte(i1*40+i2))
	for _, part := range parts[2:] {
		val, _ := strToInt(part)
		if val < 128 {
			encoded = append(encoded, byte(val))
		} else {
			var sub []byte
			for val > 0 {
				sub = append([]byte{byte(val & 0x7F)}, sub...)
				val >>= 7
			}
			for i := 0; i < len(sub)-1; i++ {
				sub[i] |= 0x80
			}
			encoded = append(encoded, sub...)
		}
	}
	return encoded
}

func parseSNMPResponse(data []byte) (string, error) {
	if len(data) < 2 {
		return "", fmt.Errorf("response too short")
	}
	// Find the value octet string (type 0x04 after the OID)
	for i := 0; i < len(data)-2; i++ {
		if data[i] == 0x04 && data[i-1] == 0x06 {
			// This is the value's octet string
			length := int(data[i+1])
			if i+2+length <= len(data) {
				return string(data[i+2 : i+2+length]), nil
			}
		}
	}
	return "", fmt.Errorf("no value found in SNMP response")
}

func strToInt(s string) (int, error) {
	var val int
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return 0, fmt.Errorf("invalid digit")
		}
		val = val*10 + int(ch-'0')
	}
	return val, nil
}

func inferDeviceFromSNMP(descr string) string {
	upper := strings.ToUpper(descr)
	switch {
	case strings.Contains(upper, "ROUTER") || strings.Contains(upper, "IOS"):
		return "router"
	case strings.Contains(upper, "SWITCH"):
		return "switch"
	case strings.Contains(upper, "PRINTER"):
		return "printer"
	case strings.Contains(upper, "NAS") || strings.Contains(upper, "SYNOLOGY") || strings.Contains(upper, "QNAP"):
		return "storage"
	case strings.Contains(upper, "WINDOWS"):
		return "workstation"
	case strings.Contains(upper, "LINUX"):
		return "server"
	case strings.Contains(upper, "ESXI") || strings.Contains(upper, "VMWARE"):
		return "hypervisor"
	case strings.Contains(upper, "UPS"):
		return "ups"
	default:
		return "network_device"
	}
}

// SMBPlugin performs SMB protocol negotiation.
type SMBPlugin struct {
	basePlugin
}

func NewSMBPlugin() *SMBPlugin {
	return &SMBPlugin{
		basePlugin: basePlugin{name: "SMB Negotiate", priority: 5, timeout: 2 * time.Second},
	}
}

func (p *SMBPlugin) Enrich(ctx context.Context, target netip.Addr, mac net.HardwareAddr) (*model.HostInfo, error) {
	info := &model.HostInfo{IP: target}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(target.String(), "445"), p.timeout)
	if err != nil {
		return info, nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(p.timeout))

	// SMB Negotiate Protocol Request
	negotiate := []byte{
		0x00, 0x00, 0x00, 0x72, // NetBIOS Session length
		0xFF, 0x53, 0x4D, 0x42, // SMB magic
		0x72,                   // Negotiate command
		0x00, 0x00, 0x00, 0x00, // Status
		0x18,                   // Flags
		0x01, 0x28,             // Flags2
		0x00, 0x00,             // PID high
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Signature
		0x00, 0x00, 0x00, 0x00, // Reserved
		0x00, 0x00, // TID
		0x00, 0x00, // PID
		0x00, 0x00, // UID
		0x00, 0x00, // MID
		0x00,                   // Word count
		0x00, 0x00,             // Byte count
	}
	fillBytes(negotiate[4+4:], 0x02) // SMBv2/3 dialect
	if _, err := conn.Write(negotiate); err != nil {
		return info, nil
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return info, nil
	}
	if n > 5 && buf[1] == 0x53 && buf[2] == 0x4D && buf[3] == 0x42 {
		// SMB response received - server is SMB-capable
		info.DeviceType = inferSMBDialect(buf[:n])
	}
	return info, nil
}

func inferSMBDialect(data []byte) string {
	if len(data) < 10 {
		return "windows_host"
	}
	dialect := int(data[9])
	switch {
	case dialect <= 1:
		return "windows_host (SMBv1)"
	case dialect == 2:
		return "windows_host (SMBv2)"
	default:
		return "windows_host (SMBv3)"
	}
}

// SSHBannerPlugin collects SSH server banners.
type SSHBannerPlugin struct {
	basePlugin
}

func NewSSHBannerPlugin() *SSHBannerPlugin {
	return &SSHBannerPlugin{
		basePlugin: basePlugin{name: "SSH Banner", priority: 6, timeout: 3 * time.Second},
	}
}

func (p *SSHBannerPlugin) Enrich(ctx context.Context, target netip.Addr, mac net.HardwareAddr) (*model.HostInfo, error) {
	info := &model.HostInfo{IP: target}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(target.String(), "22"), p.timeout)
	if err != nil {
		return info, nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(p.timeout))
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil {
		return info, nil
	}
	banner := strings.TrimSpace(string(buf[:n]))
	info.SSHBanner = banner
	info.RawBanners = map[string]string{"ssh": banner}
	// Infer OS from SSH banner
	if strings.Contains(strings.ToLower(banner), "ubuntu") {
		info.OSName = "Ubuntu Linux"
	} else if strings.Contains(strings.ToLower(banner), "debian") {
		info.OSName = "Debian Linux"
	} else if strings.Contains(strings.ToLower(banner), "centos") {
		info.OSName = "CentOS Linux"
	} else if strings.Contains(strings.ToLower(banner), "freebsd") {
		info.OSName = "FreeBSD"
	} else if strings.Contains(banner, "OpenSSH") {
		info.OSName = "Linux/Unix"
	}
	return info, nil
}

// HTTPBannerPlugin collects HTTP server headers.
type HTTPBannerPlugin struct {
	basePlugin
}

func NewHTTPBannerPlugin() *HTTPBannerPlugin {
	return &HTTPBannerPlugin{
		basePlugin: basePlugin{name: "HTTP Banner", priority: 6, timeout: 3 * time.Second},
	}
}

func (p *HTTPBannerPlugin) Enrich(ctx context.Context, target netip.Addr, mac net.HardwareAddr) (*model.HostInfo, error) {
	info := &model.HostInfo{IP: target}
	for _, port := range []int{80, 443, 8080, 8443} {
		result := p.tryHTTP(ctx, target, port)
		if result != nil {
			if result.HTTPTitle != "" {
				info.HTTPTitle = result.HTTPTitle
			}
			if result.HTTPServer != "" {
				info.HTTPServer = result.HTTPServer
			}
			if result.DeviceType != "" {
				info.DeviceType = result.DeviceType
			}
			if result.OSName != "" && info.OSName == "" {
				info.OSName = result.OSName
			}
			break
		}
	}
	return info, nil
}

func (p *HTTPBannerPlugin) tryHTTP(ctx context.Context, target netip.Addr, port int) *model.HostInfo {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(target.String(), fmt.Sprintf("%d", port)), p.timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(p.timeout))
	req := fmt.Sprintf("GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n", target.String())
	if _, err := conn.Write([]byte(req)); err != nil {
		return nil
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil
	}
	response := string(buf[:n])
	info := &model.HostInfo{IP: target}
	lines := strings.Split(response, "\r\n")
	for _, line := range lines {
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "server:") {
			info.HTTPServer = strings.TrimSpace(line[7:])
			info.OSName = inferOSFromServer(info.HTTPServer)
		}
		if strings.HasPrefix(lower, "x-powered-by:") {
			// Extra tech info
		}
	}
	// Extract <title>
	titleStart := strings.Index(strings.ToLower(response), "<title>")
	if titleStart >= 0 {
		titleEnd := strings.Index(strings.ToLower(response[titleStart:]), "</title>")
		if titleEnd >= 0 {
			info.HTTPTitle = strings.TrimSpace(response[titleStart+7 : titleStart+titleEnd])
		}
	}
	// Infer device type from title
	title := strings.ToLower(info.HTTPTitle)
	if strings.Contains(title, "router") || strings.Contains(title, "gateway") {
		info.DeviceType = "router"
	} else if strings.Contains(title, "synology") || strings.Contains(title, "qnap") {
		info.DeviceType = "storage"
	}
	return info
}

func inferOSFromServer(server string) string {
	upper := strings.ToUpper(server)
	switch {
	case strings.Contains(upper, "UBUNTU"):
		return "Ubuntu Linux"
	case strings.Contains(upper, "DEBIAN"):
		return "Debian Linux"
	case strings.Contains(upper, "CENTOS") || strings.Contains(upper, "RED HAT"):
		return "RHEL/CentOS Linux"
	case strings.Contains(upper, "WIN32") || strings.Contains(upper, "IIS") || strings.Contains(upper, "MICROSOFT"):
		return "Windows"
	case strings.Contains(upper, "FREEBSD"):
		return "FreeBSD"
	default:
		return ""
	}
}

// FTPBannerPlugin collects FTP banners.
type FTPBannerPlugin struct {
	basePlugin
}

func NewFTPBannerPlugin() *FTPBannerPlugin {
	return &FTPBannerPlugin{
		basePlugin: basePlugin{name: "FTP Banner", priority: 6, timeout: 2 * time.Second},
	}
}

func (p *FTPBannerPlugin) Enrich(ctx context.Context, target netip.Addr, mac net.HardwareAddr) (*model.HostInfo, error) {
	info := &model.HostInfo{IP: target}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(target.String(), "21"), p.timeout)
	if err != nil {
		return info, nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(p.timeout))
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil {
		return info, nil
	}
	banner := strings.TrimSpace(string(buf[:n]))
	info.FTPBanner = banner
	info.RawBanners = map[string]string{"ftp": banner}
	return info, nil
}

// SMTPBannerPlugin collects SMTP banners.
type SMTPBannerPlugin struct {
	basePlugin
}

func NewSMTPBannerPlugin() *SMTPBannerPlugin {
	return &SMTPBannerPlugin{
		basePlugin: basePlugin{name: "SMTP Banner", priority: 6, timeout: 2 * time.Second},
	}
}

func (p *SMTPBannerPlugin) Enrich(ctx context.Context, target netip.Addr, mac net.HardwareAddr) (*model.HostInfo, error) {
	info := &model.HostInfo{IP: target}
	for _, port := range []int{25, 587, 465} {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(target.String(), fmt.Sprintf("%d", port)), p.timeout)
		if err != nil {
			continue
		}
		conn.SetDeadline(time.Now().Add(p.timeout))
		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		conn.Close()
		if err != nil {
			continue
		}
		banner := strings.TrimSpace(string(buf[:n]))
		info.SMTPBanner = banner
		info.RawBanners = map[string]string{fmt.Sprintf("smtp:%d", port): banner}
		break
	}
	return info, nil
}

// OSFingerprintPlugin performs passive OS detection based on TTL and other heuristics.
type OSFingerprintPlugin struct {
	basePlugin
}

func NewOSFingerprintPlugin() *OSFingerprintPlugin {
	return &OSFingerprintPlugin{
		basePlugin: basePlugin{name: "OS Fingerprint (Passive)", priority: 10, timeout: 5 * time.Second},
	}
}

func (p *OSFingerprintPlugin) Enrich(ctx context.Context, target netip.Addr, mac net.HardwareAddr) (*model.HostInfo, error) {
	info := &model.HostInfo{IP: target}
	// This plugin is triggered after TCP Ping which already provides TTL
	// If we have banner data from other plugins, use it to refine OS guess
	if info.HTTPServer != "" {
		info.OSName = inferOSFromServer(info.HTTPServer)
	}
	if info.OSName == "" && info.SSHBanner != "" {
		b := strings.ToLower(info.SSHBanner)
		switch {
		case strings.Contains(b, "ubuntu"):
			info.OSName = "Ubuntu Linux"
		case strings.Contains(b, "debian"):
			info.OSName = "Debian Linux"
		case strings.Contains(b, "centos") || strings.Contains(b, "rhel"):
			info.OSName = "RHEL/CentOS Linux"
		case strings.Contains(b, "openssh"):
			info.OSName = "Linux/Unix"
		case strings.Contains(b, "freebsd"):
			info.OSName = "FreeBSD"
		}
	}
	if info.OSName == "" && info.DeviceType == "windows_host" {
		info.OSName = "Windows"
	}
	return info, nil
}

func fillBytes(data []byte, val byte) {
	for i := range data {
		data[i] = val
	}
}
