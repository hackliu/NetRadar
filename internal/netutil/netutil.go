// Package netutil provides network utility functions including IP address parsing,
// CIDR expansion, rate limiting, network interface discovery, and packet construction helpers.
package netutil

import (
	"bufio"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"golang.org/x/time/rate"
)

// TargetIterator efficiently iterates over a set of IP addresses defined by
// mixed-format target specifications. Large ranges are streamed lazily to
// avoid excessive memory consumption.
type TargetIterator struct {
	targets   []string
	exclude   map[netip.Addr]bool
	excludeNets []netip.Prefix
	current   []netip.Addr
	pos       int
	filePaths []string
	doneFiles bool
}

// NewTargetIterator creates an iterator that yields IP addresses from the
// given target specifications. Targets may include single IPs, CIDR ranges,
// hyphenated ranges, and file paths (prefixed with @).
func NewTargetIterator(targets []string, excludeTargets []string) (*TargetIterator, error) {
	ti := &TargetIterator{
		targets: make([]string, 0, len(targets)),
		exclude: make(map[netip.Addr]bool),
	}

	for _, t := range targets {
		if strings.HasPrefix(t, "@") {
			ti.filePaths = append(ti.filePaths, strings.TrimPrefix(t, "@"))
		} else {
			ti.targets = append(ti.targets, t)
		}
	}

	for _, ex := range excludeTargets {
		addr, err := netip.ParseAddr(ex)
		if err == nil {
			ti.exclude[addr] = true
			continue
		}
		prefix, err := netip.ParsePrefix(ex)
		if err == nil {
			ti.excludeNets = append(ti.excludeNets, prefix)
			continue
		}
		// Try CIDR range
		ips, err := ParseTarget(ex)
		if err == nil {
			for _, ip := range ips {
				ti.exclude[ip] = true
			}
		}
	}
	return ti, nil
}

// Next returns the next IP address in the iteration, or false when exhausted.
func (ti *TargetIterator) Next() (netip.Addr, bool) {
	for {
		if ti.pos < len(ti.current) {
			addr := ti.current[ti.pos]
			ti.pos++
			if ti.isExcluded(addr) {
				continue
			}
			return addr, true
		}
		if len(ti.targets) > 0 {
			target := ti.targets[0]
			ti.targets = ti.targets[1:]
			ips, err := ParseTarget(target)
			if err != nil {
				continue
			}
			ti.current = ips
			ti.pos = 0
			continue
		}
		if !ti.doneFiles && len(ti.filePaths) > 0 {
			ti.loadFromFiles()
			ti.doneFiles = true
			continue
		}
		return netip.Addr{}, false
	}
}

// TotalCount estimates the total number of IPs in this iterator.
func (ti *TargetIterator) TotalCount() int {
	count := 0
	for _, t := range ti.targets {
		ips, err := ParseTarget(t)
		if err == nil {
			count += len(ips)
		}
	}
	for _, fp := range ti.filePaths {
		f, err := os.Open(fp)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			ips, err := ParseTarget(line)
			if err == nil {
				count += len(ips)
			}
		}
		f.Close()
	}
	return count
}

// Chan returns a channel that yields all IPs from the iterator.
func (ti *TargetIterator) Chan() <-chan netip.Addr {
	ch := make(chan netip.Addr, 256)
	go func() {
		defer close(ch)
		for {
			addr, ok := ti.Next()
			if !ok {
				return
			}
			ch <- addr
		}
	}()
	return ch
}

func (ti *TargetIterator) isExcluded(addr netip.Addr) bool {
	if ti.exclude[addr] {
		return true
	}
	for _, pfx := range ti.excludeNets {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func (ti *TargetIterator) loadFromFiles() {
	for _, fp := range ti.filePaths {
		f, err := os.Open(fp)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			ti.targets = append(ti.targets, line)
		}
		f.Close()
	}
}

// ParseTarget parses a single target specification into a slice of IP addresses.
// Supports: single IP, CIDR notation, and hyphenated ranges.
func ParseTarget(target string) ([]netip.Addr, error) {
	target = strings.TrimSpace(target)

	// Single IP
	addr, err := netip.ParseAddr(target)
	if err == nil {
		return []netip.Addr{addr}, nil
	}

	// CIDR
	prefix, err := netip.ParsePrefix(target)
	if err == nil {
		return expandPrefix(prefix), nil
	}

	// IP range with dash
	if strings.Contains(target, "-") {
		parts := strings.SplitN(target, "-", 2)
		if len(parts) == 2 {
			start, err1 := netip.ParseAddr(strings.TrimSpace(parts[0]))
			end, err2 := netip.ParseAddr(strings.TrimSpace(parts[1]))
			if err1 == nil && err2 == nil {
				return expandRange(start, end)
			}
		}
	}

	return nil, fmt.Errorf("unable to parse target: %s", target)
}

// expandPrefix returns all IP addresses in a CIDR prefix.
func expandPrefix(prefix netip.Prefix) []netip.Addr {
	if prefix.Bits() == 0 {
		return nil
	}
	count := 1 << (prefix.Addr().BitLen() - prefix.Bits())
	if count > 1<<20 {
		return nil // Too large to expand in memory; caller should iterate
	}
	addrs := make([]netip.Addr, 0, count)
	addr := prefix.Addr()
	for i := 0; i < count; i++ {
		addrs = append(addrs, addr)
		addr = addr.Next()
		if !addr.IsValid() {
			break
		}
	}
	return addrs
}

// expandRange returns all IP addresses between start and end inclusive.
func expandRange(start, end netip.Addr) ([]netip.Addr, error) {
	if !start.IsValid() || !end.IsValid() {
		return nil, fmt.Errorf("invalid start or end IP")
	}
	if start.BitLen() != end.BitLen() {
		return nil, fmt.Errorf("start and end must be same IP version")
	}

	startInt := ipToBigInt(start)
	endInt := ipToBigInt(end)
	diff := new(big.Int).Sub(endInt, startInt)
	if diff.Sign() < 0 {
		return nil, fmt.Errorf("start IP is greater than end IP")
	}
	count := diff.Int64() + 1
	if count > 1<<20 || count < 0 {
		return nil, fmt.Errorf("range too large")
	}

	addrs := make([]netip.Addr, 0, count)
	current := startInt
	for i := int64(0); i < count; i++ {
		ip := bigIntToIP(current, start.BitLen())
		if !ip.IsValid() {
			break
		}
		addrs = append(addrs, ip)
		current.Add(current, big.NewInt(1))
	}
	return addrs, nil
}

func ipToBigInt(addr netip.Addr) *big.Int {
	b := addr.AsSlice()
	bi := new(big.Int)
	bi.SetBytes(b)
	return bi
}

func bigIntToIP(bi *big.Int, bitLen int) netip.Addr {
	b := bi.Bytes()
	expectedLen := (bitLen + 7) / 8
	padded := make([]byte, expectedLen)
	copy(padded[expectedLen-len(b):], b)
	if bitLen == 32 {
		if len(padded) < 4 {
			padded2 := make([]byte, 4)
			copy(padded2[4-len(padded):], padded)
			padded = padded2
		}
		a, _ := netip.AddrFromSlice(padded)
		return a
	}
	a, _ := netip.AddrFromSlice(padded)
	return a
}

// PortRange parses a port specification string like "80,443,8000-8080,9000"
// into a sorted, deduplicated slice of port numbers.
func PortRange(spec string) ([]int, error) {
	if spec == "" {
		return nil, nil
	}
	portSet := make(map[int]bool)
	parts := strings.Split(spec, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			rangeParts := strings.SplitN(part, "-", 2)
			start, err1 := parsePort(rangeParts[0])
			end, err2 := parsePort(rangeParts[1])
			if err1 != nil || err2 != nil {
				return nil, fmt.Errorf("invalid port range: %s", part)
			}
			if start > end {
				start, end = end, start
			}
			for p := start; p <= end; p++ {
				portSet[p] = true
			}
		} else {
			p, err := parsePort(part)
			if err != nil {
				return nil, fmt.Errorf("invalid port: %s", part)
			}
			portSet[p] = true
		}
	}
	var ports []int
	for p := range portSet {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, nil
}

func parsePort(s string) (int, error) {
	var p int
	_, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &p)
	if err != nil {
		return 0, err
	}
	if p < 1 || p > 65535 {
		return 0, fmt.Errorf("port out of range: %d", p)
	}
	return p, nil
}

// ResolvePorts resolves a port group name or custom specification into a port list.
func ResolvePorts(group string, custom string, filePath string) ([]int, error) {
	var allPorts []int

	if group != "" {
		for _, pg := range modelGroups() {
			if pg.Name == group {
				allPorts = append(allPorts, pg.Ports...)
				break
			}
		}
	}
	if custom != "" {
		ports, err := PortRange(custom)
		if err != nil {
			return nil, err
		}
		allPorts = append(allPorts, ports...)
	}
	if filePath != "" {
		f, err := os.Open(filePath)
		if err != nil {
			return nil, fmt.Errorf("open port file: %w", err)
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			p, err := parsePort(line)
			if err != nil {
				continue
			}
			allPorts = append(allPorts, p)
		}
	}

	seen := make(map[int]bool)
	var deduped []int
	for _, p := range allPorts {
		if !seen[p] {
			seen[p] = true
			deduped = append(deduped, p)
		}
	}
	sort.Ints(deduped)
	if len(deduped) == 0 {
		deduped = top1000PortsList()
	}
	return deduped, nil
}

func modelGroups() []struct {
	Name  string
	Ports []int
} {
	return []struct {
		Name  string
		Ports []int
	}{
		{"top20", top20PortsList()},
		{"top100", top100PortsList()},
		{"top1000", top1000PortsList()},
		{"web", []int{80, 443, 8080, 8443, 8000, 8888, 9090, 3000, 5000, 4000}},
		{"database", []int{1433, 1521, 3306, 5432, 6379, 27017, 9200}},
		{"remote", []int{22, 3389, 5900, 5901, 5902, 5903, 5904, 5905, 23, 5631}},
		{"mail", []int{25, 110, 143, 465, 587, 993, 995}},
		{"windows", []int{135, 139, 445, 3389, 5985, 5986}},
		{"ot", []int{502, 102, 20000, 44818, 47808}},
	}
}

func top20PortsList() []int {
	return []int{21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080}
}

func top100PortsList() []int {
	return []int{
		7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 82, 83, 84, 85, 88, 106, 110,
		111, 113, 119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513,
		514, 515, 543, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027,
		1028, 1029, 1030, 1031, 1032, 1033, 1034, 1035, 1036, 1037, 1038, 1039, 1040,
		1041, 1042, 1043, 1044, 1045, 1046, 1047, 1048, 1049, 1050, 1080, 1099, 1100,
		1194, 1352, 1433, 1434, 1521, 1720, 1723, 1755, 1812, 1900, 2000, 2001, 2049,
		2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101,
		5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6379, 6646, 7070, 8000,
		8008, 8080, 8081, 8443, 8888, 9100, 9200, 9999, 10000, 27017, 32768, 49152,
	}
}

func top1000PortsList() []int {
	ports := top100PortsList()
	for i := 1; i <= 1000; i++ {
		found := false
		for _, p := range ports {
			if p == i {
				found = true
				break
			}
		}
		if !found {
			ports = append(ports, i)
		}
	}
	sort.Ints(ports)
	return ports
}

// RateLimiter provides rate-limited operation using a token bucket algorithm.
type RateLimiter struct {
	limiter *rate.Limiter
}

// NewRateLimiter creates a rate limiter allowing the given number of events per second.
func NewRateLimiter(perSecond int) *RateLimiter {
	if perSecond <= 0 {
		return &RateLimiter{limiter: rate.NewLimiter(rate.Inf, 1)}
	}
	return &RateLimiter{limiter: rate.NewLimiter(rate.Limit(perSecond), perSecond)}
}

// Wait blocks until one event is allowed by the rate limiter.
func (rl *RateLimiter) Wait() error {
	return rl.limiter.Wait(nil)
}

// Allow returns true if an event is currently allowed.
func (rl *RateLimiter) Allow() bool {
	return rl.limiter.Allow()
}

// SetRate updates the rate limiter's events-per-second limit.
func (rl *RateLimiter) SetRate(perSecond int) {
	if perSecond <= 0 {
		rl.limiter.SetLimit(rate.Inf)
		rl.limiter.SetBurst(1)
	} else {
		rl.limiter.SetLimit(rate.Limit(perSecond))
		rl.limiter.SetBurst(perSecond)
	}
}

// GetLocalSubnets discovers the local network interfaces and returns
// CIDR strings for all active non-loopback interfaces.
func GetLocalSubnets() ([]string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	var subnets []string
	seen := make(map[string]bool)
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
			ones, _ := ipnet.Mask.Size()
			cidr := fmt.Sprintf("%s/%d", ipnet.IP.Mask(ipnet.Mask), ones)
			if !seen[cidr] {
				seen[cidr] = true
				subnets = append(subnets, cidr)
			}
		}
	}
	return subnets, nil
}

// NetworkInterface represents a local network interface with its addresses.
type NetworkInterface struct {
	Name      string   `json:"name"`
	Index     int      `json:"index"`
	MAC       string   `json:"mac"`
	IPs       []string `json:"ips"`
	Subnets   []string `json:"subnets"`
	Gateway   string   `json:"gateway,omitempty"`
	DNSServers []string `json:"dns_servers,omitempty"`
	Flags     string   `json:"flags"`
}

// GetNetworkInfo collects detailed information about all local network interfaces.
func GetNetworkInfo() ([]NetworkInterface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	var result []NetworkInterface
	for _, iface := range ifaces {
		ni := NetworkInterface{
			Name:  iface.Name,
			Index: iface.Index,
			MAC:   iface.HardwareAddr.String(),
			Flags: iface.Flags.String(),
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ni.IPs = append(ni.IPs, addr.String())
			if ipnet, ok := addr.(*net.IPNet); ok {
				ones, _ := ipnet.Mask.Size()
				ni.Subnets = append(ni.Subnets, fmt.Sprintf("%s/%d", ipnet.IP.Mask(ipnet.Mask), ones))
			}
		}
		result = append(result, ni)
	}
	return result, nil
}

// IsRoot checks whether the process is running with administrative privileges.
func IsRoot() bool {
	return isRootCheck()
}

// CheckNpcap verifies whether Npcap is installed on Windows systems.
func CheckNpcap() bool {
	return checkNpcapFunc()
}

// HaveRawSocketPermission reports whether the process can create raw sockets.
func HaveRawSocketPermission() bool {
	return haveRawSocketPermission()
}

// AdaptiveRate manages a self-adjusting packet rate.
type AdaptiveRate struct {
	currentPPS  int
	minPPS      int
	maxPPS      int
	lostPackets int64
	totalPackets int64
	enabled     bool
}

// NewAdaptiveRate creates a new adaptive rate controller.
func NewAdaptiveRate(minPPS, maxPPS, initialPPS int, enabled bool) *AdaptiveRate {
	return &AdaptiveRate{
		currentPPS: initialPPS,
		minPPS:     minPPS,
		maxPPS:     maxPPS,
		enabled:    enabled,
	}
}

// CurrentPPS returns the current packet-per-second rate.
func (ar *AdaptiveRate) CurrentPPS() int { return ar.currentPPS }

// RecordResult records a packet send result for adaptive adjustment.
func (ar *AdaptiveRate) RecordResult(lost bool) {
	ar.totalPackets++
	if lost {
		ar.lostPackets++
	}
	if !ar.enabled || ar.totalPackets < 100 {
		return
	}
	lossRate := float64(ar.lostPackets) / float64(ar.totalPackets)
	if lossRate > 0.05 {
		ar.currentPPS = max(ar.minPPS, int(float64(ar.currentPPS)*0.7))
	} else if lossRate < 0.01 && ar.currentPPS < ar.maxPPS {
		ar.currentPPS = min(ar.maxPPS, int(float64(ar.currentPPS)*1.1)+1)
	}
	ar.lostPackets = 0
	ar.totalPackets = 0
}

// SetEnabled toggles adaptive rate control.
func (ar *AdaptiveRate) SetEnabled(enabled bool) { ar.enabled = enabled }

// IsIPv4 reports whether the address is an IPv4 address.
func IsIPv4(addr netip.Addr) bool { return addr.Is4() || addr.Is4In6() }

// IsIPv6 reports whether the address is an IPv6 address (not IPv4-mapped).
func IsIPv6(addr netip.Addr) bool { return addr.Is6() && !addr.Is4In6() }

// TTLToOS guesses the operating system based on the initial TTL value.
func TTLToOS(ttl uint8) string {
	switch {
	case ttl <= 64:
		return "Linux/Unix"
	case ttl <= 128:
		return "Windows"
	case ttl <= 255:
		return "Solaris/AIX"
	default:
		return "Unknown"
	}
}

// HopLimitToOS guesses the OS from IPv6 Hop Limit values.
func HopLimitToOS(hl uint8) string {
	switch {
	case hl <= 64:
		return "Linux/Unix/macOS"
	case hl <= 128:
		return "Windows"
	default:
		return "Unknown"
	}
}

// SendUDPProbe sends a UDP payload to the specified address and port.
func SendUDPProbe(target netip.Addr, port int, payload []byte, timeout time.Duration) ([]byte, error) {
	return sendUDPProbeFunc(target, port, payload, timeout)
}

// SendTCPProbe establishes a TCP connection and optionally sends/receives data.
func SendTCPProbe(target netip.Addr, port int, payload []byte, timeout time.Duration) ([]byte, error) {
	return sendTCPProbeFunc(target, port, payload, timeout)
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
