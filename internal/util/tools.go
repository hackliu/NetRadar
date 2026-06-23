// Package util provides common utility tools for IP calculation, DNS queries,
// encoding/decoding operations, and WHOIS lookups used throughout the scantool application.
package util

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// IPCalcResult holds IP calculation results derived from a CIDR notation input.
type IPCalcResult struct {
	CIDR       string // e.g., "192.168.1.0/24"
	Netmask    string // e.g., "255.255.255.0"
	Network    string // e.g., "192.168.1.0"
	Broadcast  string // e.g., "192.168.1.255"
	FirstHost  string // e.g., "192.168.1.1"
	LastHost   string // e.g., "192.168.1.254"
	TotalHosts int64  // e.g., 254
	Wildcard   string // e.g., "0.0.0.255"
}

// CalculateCIDR computes all subnet information from a CIDR string such as "192.168.1.0/24".
// It returns the network address, netmask, broadcast address, first and last usable hosts,
// total usable host count, and the wildcard mask.
func CalculateCIDR(cidr string) (*IPCalcResult, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR notation %q: %w", cidr, err)
	}

	addr := prefix.Addr()
	bits := prefix.Bits()

	if !addr.Is4() {
		return nil, fmt.Errorf("only IPv4 CIDR is supported, got %s", cidr)
	}

	ip4 := addr.As4()
	ones := bits

	// Compute netmask
	var maskBytes [4]byte
	for i := 0; i < 4; i++ {
		if ones >= 8 {
			maskBytes[i] = 0xFF
			ones -= 8
		} else if ones > 0 {
			maskBytes[i] = byte(0xFF << (8 - ones))
			ones = 0
		} else {
			maskBytes[i] = 0x00
		}
	}
	netmask := net.IP(maskBytes[:]).String()

	// Compute network address
	var networkBytes [4]byte
	for i := 0; i < 4; i++ {
		networkBytes[i] = ip4[i] & maskBytes[i]
	}
	network := net.IP(networkBytes[:]).String()

	// Compute broadcast address
	var broadcastBytes [4]byte
	for i := 0; i < 4; i++ {
		broadcastBytes[i] = networkBytes[i] | ^maskBytes[i]
	}
	broadcast := net.IP(broadcastBytes[:]).String()

	// Compute wildcard mask
	var wildcardBytes [4]byte
	for i := 0; i < 4; i++ {
		wildcardBytes[i] = ^maskBytes[i]
	}
	wildcard := net.IP(wildcardBytes[:]).String()

	// Compute total hosts
	hostBits := 32 - bits
	var totalHosts int64
	if hostBits < 31 {
		totalHosts = int64(math.Pow(2, float64(hostBits))) - 2
	} else if hostBits == 31 {
		totalHosts = 2
	} else {
		totalHosts = 1
	}
	if totalHosts < 0 {
		totalHosts = 0
	}

	// Compute first and last host
	var firstHost, lastHost string
	if hostBits <= 1 {
		firstHost = network
		lastHost = broadcast
	} else {
		var fh, lh [4]byte
		copy(fh[:], networkBytes[:])
		copy(lh[:], broadcastBytes[:])
		fh[3]++
		if fh[3] == 0 {
			fh[2]++
			if fh[2] == 0 {
				fh[1]++
				if fh[1] == 0 {
					fh[0]++
				}
			}
		}
		lh[3]--
		firstHost = net.IP(fh[:]).String()
		lastHost = net.IP(lh[:]).String()
	}

	return &IPCalcResult{
		CIDR:       cidr,
		Netmask:    netmask,
		Network:    network,
		Broadcast:  broadcast,
		FirstHost:  firstHost,
		LastHost:   lastHost,
		TotalHosts: totalHosts,
		Wildcard:   wildcard,
	}, nil
}

// SubnetSuggest suggests subnet division options for dividing a given network into
// at least the specified number of subnets. The result is a list of IPCalcResult,
// one per suggested subnet, derived from a prefix length that yields at least the
// requested number of subnets.
func SubnetSuggest(cidr string, subnets int) ([]IPCalcResult, error) {
	if subnets < 1 {
		return nil, fmt.Errorf("number of subnets must be at least 1, got %d", subnets)
	}

	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR notation %q: %w", cidr, err)
	}

	addr := prefix.Addr()
	if !addr.Is4() {
		return nil, fmt.Errorf("only IPv4 CIDR is supported, got %s", cidr)
	}

	originalBits := prefix.Bits()

	additionalBits := int(math.Ceil(math.Log2(float64(subnets))))
	newBits := originalBits + additionalBits
	if newBits > 30 {
		newBits = 30
	}

	subnetCount := 1 << (newBits - originalBits)
	if subnetCount > subnets {
		subnetCount = subnets
	}

	networkPrefix, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", addr.String(), originalBits))
	if err != nil {
		return nil, fmt.Errorf("parse network prefix: %w", err)
	}
	networkAddr := networkPrefix.Addr().As4()

	subnetSize := 1 << (32 - newBits)
	results := make([]IPCalcResult, 0, subnetCount)

	for i := 0; i < subnetCount; i++ {
		offset := uint32(i * subnetSize)
		var sb [4]byte
		carry := offset
		for j := 3; j >= 0; j-- {
			sb[j] = networkAddr[j] + byte(carry)
			carry >>= 8
		}

		subnetIP := net.IP(sb[:]).String()
		subCIDR := fmt.Sprintf("%s/%d", subnetIP, newBits)

		result, err := CalculateCIDR(subCIDR)
		if err != nil {
			continue
		}
		results = append(results, *result)
	}

	return results, nil
}

// DNSResult holds DNS query results for a single record type.
type DNSResult struct {
	Domain  string   `json:"domain"`
	Type    string   `json:"type"`   // A, AAAA, MX, NS, TXT, SOA, CNAME, PTR
	Records []string `json:"records"`
	Server  string   `json:"server"` // DNS server used
	TTL     uint32   `json:"ttl"`
	Error   string   `json:"error,omitempty"`
}

// dnsDialer creates a custom Dial function for the net.Resolver that directs
// queries to a specific DNS server.
func dnsDialer(server string) func(ctx context.Context, network, address string) (net.Conn, error) {
	if !strings.Contains(server, ":") {
		server = net.JoinHostPort(server, "53")
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		d := net.Dialer{Timeout: 10 * time.Second}
		return d.DialContext(ctx, "udp", server)
	}
}

// DNSQuery performs a DNS query for the given domain and record type.
// If server is not empty, it is used as the DNS server address (e.g., "8.8.8.8:53").
// Otherwise the system's default resolver is used.
func DNSQuery(domain string, recordType string, server string) (*DNSResult, error) {
	if domain == "" {
		return nil, fmt.Errorf("domain must not be empty")
	}

	recordType = strings.ToUpper(recordType)
	result := &DNSResult{
		Domain: domain,
		Type:   recordType,
	}

	var resolver *net.Resolver
	if server != "" {
		resolver = &net.Resolver{
			PreferGo: true,
			Dial:     dnsDialer(server),
		}
	} else {
		resolver = net.DefaultResolver
	}
	result.Server = server
	if result.Server == "" {
		result.Server = "system"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	switch recordType {
	case "A":
		ips, err := resolver.LookupIP(ctx, "ip4", domain)
		if err != nil {
			result.Error = err.Error()
			return result, nil
		}
		for _, ip := range ips {
			if ip.To4() != nil {
				result.Records = append(result.Records, ip.String())
			}
		}
	case "AAAA":
		ips, err := resolver.LookupIP(ctx, "ip6", domain)
		if err != nil {
			result.Error = err.Error()
			return result, nil
		}
		for _, ip := range ips {
			if ip.To16() != nil && ip.To4() == nil {
				result.Records = append(result.Records, ip.String())
			}
		}
	case "MX":
		mxs, err := resolver.LookupMX(ctx, domain)
		if err != nil {
			result.Error = err.Error()
			return result, nil
		}
		for _, mx := range mxs {
			result.Records = append(result.Records,
				fmt.Sprintf("%s (pref=%d)", mx.Host, mx.Pref))
		}
	case "NS":
		nss, err := resolver.LookupNS(ctx, domain)
		if err != nil {
			result.Error = err.Error()
			return result, nil
		}
		for _, ns := range nss {
			result.Records = append(result.Records, ns.Host)
		}
	case "TXT":
		txts, err := resolver.LookupTXT(ctx, domain)
		if err != nil {
			result.Error = err.Error()
			return result, nil
		}
		result.Records = append(result.Records, txts...)
	case "CNAME":
		cname, err := resolver.LookupCNAME(ctx, domain)
		if err != nil {
			result.Error = err.Error()
			return result, nil
		}
		result.Records = append(result.Records, cname)
	case "PTR":
		names, err := resolver.LookupAddr(ctx, domain)
		if err != nil {
			result.Error = err.Error()
			return result, nil
		}
		result.Records = append(result.Records, names...)
	case "SOA":
		_, err := resolver.LookupNS(ctx, domain)
		if err != nil {
			result.Error = "SOA record lookup requires a custom DNS client; system resolver does not support SOA: " + err.Error()
			return result, nil
		}
		result.Records = append(result.Records, "SOA record not directly available via standard resolver")
	default:
		return nil, fmt.Errorf("unsupported record type: %s", recordType)
	}

	return result, nil
}

// DNSQueryAll performs common DNS record types (A, AAAA, MX, NS, TXT) for a domain,
// returning all results as a slice. Errors for individual query types are captured
// in the returned DNSResult.Error field rather than stopping the entire batch.
func DNSQueryAll(domain string) ([]DNSResult, error) {
	if domain == "" {
		return nil, fmt.Errorf("domain must not be empty")
	}

	recordTypes := []string{"A", "AAAA", "MX", "NS", "TXT"}
	results := make([]DNSResult, 0, len(recordTypes))

	for _, rt := range recordTypes {
		result, err := DNSQuery(domain, rt, "")
		if err != nil {
			results = append(results, DNSResult{
				Domain: domain,
				Type:   rt,
				Server: "system",
				Error:  err.Error(),
			})
			continue
		}
		results = append(results, *result)
	}

	return results, nil
}

// --- Encoding / Decoding ---

// EncodeBase64 encodes a string to standard Base64 encoding.
func EncodeBase64(input string) string {
	return base64.StdEncoding.EncodeToString([]byte(input))
}

// DecodeBase64 decodes a standard Base64 string back to its original form.
func DecodeBase64(input string) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(input)
	if err != nil {
		return "", fmt.Errorf("decode base64: %w", err)
	}
	return string(decoded), nil
}

// EncodeHex encodes a byte slice to a hexadecimal string.
func EncodeHex(input []byte) string {
	return hex.EncodeToString(input)
}

// DecodeHex decodes a hexadecimal string to bytes.
func DecodeHex(input string) ([]byte, error) {
	decoded, err := hex.DecodeString(input)
	if err != nil {
		return nil, fmt.Errorf("decode hex: %w", err)
	}
	return decoded, nil
}

// EncodeURL encodes a string for safe inclusion in a URL query string or path.
func EncodeURL(input string) string {
	return url.QueryEscape(input)
}

// DecodeURL decodes a URL-encoded (percent-encoded) string.
func DecodeURL(input string) (string, error) {
	decoded, err := url.QueryUnescape(input)
	if err != nil {
		return "", fmt.Errorf("decode URL: %w", err)
	}
	return decoded, nil
}

// HashMD5 computes the MD5 hash of a string and returns it as a hex-encoded string.
func HashMD5(input string) string {
	h := md5.Sum([]byte(input))
	return hex.EncodeToString(h[:])
}

// HashSHA1 computes the SHA1 hash of a string and returns it as a hex-encoded string.
func HashSHA1(input string) string {
	h := sha1.Sum([]byte(input))
	return hex.EncodeToString(h[:])
}

// HashSHA256 computes the SHA256 hash of a string and returns it as a hex-encoded string.
func HashSHA256(input string) string {
	h := sha256.Sum256([]byte(input))
	return hex.EncodeToString(h[:])
}

// TimestampToTime converts a Unix timestamp (seconds since epoch) to a
// human-readable time string in the format "2006-01-02 15:04:05".
func TimestampToTime(ts int64) string {
	t := time.Unix(ts, 0)
	return t.Format("2006-01-02 15:04:05")
}

// TimeToTimestamp converts a human-readable time string to a Unix timestamp.
// The input is parsed using multiple common formats.
func TimeToTimestamp(timeStr string) (int64, error) {
	formats := []string{
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05Z",
		"2006-01-02T15:04:05",
		"2006-01-02",
		time.RFC3339,
		time.DateTime,
	}
	for _, f := range formats {
		t, err := time.Parse(f, timeStr)
		if err == nil {
			return t.Unix(), nil
		}
	}
	return 0, fmt.Errorf("cannot parse time string %q: unknown format", timeStr)
}

// --- WHOIS Query ---

// WhoisResult holds WHOIS query results for an IP address, obtained from the
// RIPE NCC Stat API or local WHOIS data.
type WhoisResult struct {
	IP          string `json:"ip"`
	ASN         string `json:"asn"`
	ASNName     string `json:"asn_name"`
	Country     string `json:"country"`
	ISP         string `json:"isp"`
	Org         string `json:"org"`
	NetRange    string `json:"net_range"`
	RawResponse string `json:"raw_response"`
	Error       string `json:"error,omitempty"`
}

// WhoisQuery performs a WHOIS lookup for an IP address using the RIPE NCC Stat API
// at https://stat.ripe.net/data/whois/data.json. It parses the JSON response and
// extracts ASN, country, ISP, and organization information.
func WhoisQuery(ip string) (*WhoisResult, error) {
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return nil, fmt.Errorf("invalid IP address: %s", ip)
	}

	result := &WhoisResult{IP: ip}

	apiURL := fmt.Sprintf("https://stat.ripe.net/data/whois/data.json?resource=%s", ip)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create WHOIS request: %w", err)
	}
	req.Header.Set("User-Agent", "scantool-whois/1.0")
	req.Header.Set("Accept", "application/json")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("WHOIS query failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("read WHOIS response: %w", err)
	}

	result.RawResponse = string(body)

	if resp.StatusCode != http.StatusOK {
		result.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return result, nil
	}

	var rawJSON struct {
		Data struct {
			Records []struct {
				Key   string `json:"key"`
				Value string `json:"value"`
			} `json:"records"`
			IRRRecords []struct {
				Key   string `json:"key"`
				Value string `json:"value"`
			} `json:"irr_records"`
		} `json:"data"`
	}

	if err := json.Unmarshal(body, &rawJSON); err != nil {
		result.Error = fmt.Sprintf("parse WHOIS response: %v", err)
		return result, nil
	}

	recordMap := make(map[string]string)
	for _, r := range rawJSON.Data.Records {
		recordMap[r.Key] = r.Value
	}
	for _, r := range rawJSON.Data.IRRRecords {
		recordMap[r.Key] = r.Value
	}

	if v, ok := recordMap["origin"]; ok {
		result.ASN = v
	}
	if v, ok := recordMap["descr"]; ok {
		result.ISP = v
	}
	if v, ok := recordMap["country"]; ok {
		result.Country = v
	}
	if v, ok := recordMap["org-name"]; ok {
		result.Org = v
	} else if v, ok := recordMap["mnt-by"]; ok {
		result.Org = v
	}
	if v, ok := recordMap["inetnum"]; ok {
		result.NetRange = v
	} else if v, ok := recordMap["NetRange"]; ok {
		result.NetRange = v
	}
	if v, ok := recordMap["as-name"]; ok {
		result.ASNName = v
	}

	return result, nil
}
