package fingerprint

import (
	"regexp"
	"sort"
	"strings"
	"sync"
)

// MatchResult holds the result of successfully matching a service response
// against a probe's match pattern.
type MatchResult struct {
	// Service is the canonical service name (e.g. "http", "ssh", "mysql").
	Service string

	// Product is the identified software product (e.g. "Apache httpd", "OpenSSH").
	Product string

	// Version is the software version string (e.g. "2.4.57", "8.9p1").
	Version string

	// ExtraInfo is additional information extracted from the banner.
	ExtraInfo string

	// Hostname is the hostname extracted from the response, if any.
	Hostname string

	// OSType is the operating system type extracted from the response, if any.
	OSType string

	// DeviceType is the device type extracted from the response, if any.
	DeviceType string

	// ProbeName is the name of the probe that produced this match.
	ProbeName string

	// IsSoft indicates whether the result came from a softmatch.
	IsSoft bool

	// Confidence is a 0-100 score indicating match confidence.
	Confidence int
}

// compiledMatch holds a pre-compiled regex and its source Match metadata.
type compiledMatch struct {
	Match
	re *regexp.Regexp
}

// compiledProbe holds a probe with all its matches pre-compiled into regexps.
type compiledProbe struct {
	Probe
	compiledMatches     []compiledMatch
	compiledSoftMatches []compiledMatch
}

// regexCache caches compiled regular expressions to avoid recompilation.
type regexCache struct {
	mu    sync.RWMutex
	cache map[string]*regexp.Regexp
}

// newRegexCache creates a new empty regex cache.
func newRegexCache() *regexCache {
	return &regexCache{
		cache: make(map[string]*regexp.Regexp),
	}
}

// get returns a compiled regex for the given pattern, caching it for reuse.
// Returns an error if the pattern is invalid.
func (rc *regexCache) get(pattern string) (*regexp.Regexp, error) {
	rc.mu.RLock()
	re, ok := rc.cache[pattern]
	rc.mu.RUnlock()
	if ok {
		return re, nil
	}

	rc.mu.Lock()
	defer rc.mu.Unlock()

	// Double-check after acquiring write lock.
	if re, ok = rc.cache[pattern]; ok {
		return re, nil
	}

	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	rc.cache[pattern] = re
	return re, nil
}

// compileProbes converts a slice of Probe values into compiledProbe values with
// pre-compiled regex patterns. Invalid patterns are skipped with a warning.
func compileProbes(probes []Probe, cache *regexCache) []compiledProbe {
	compiled := make([]compiledProbe, 0, len(probes))
	for _, p := range probes {
		cp := compiledProbe{Probe: p}
		for _, m := range p.Matches {
			re, err := cache.get(m.Pattern)
			if err != nil {
				logWarning("probe %q: invalid match pattern %q: %v", p.Name, m.Pattern, err)
				continue
			}
			cp.compiledMatches = append(cp.compiledMatches, compiledMatch{Match: m, re: re})
		}
		for _, m := range p.SoftMatches {
			re, err := cache.get(m.Pattern)
			if err != nil {
				logWarning("probe %q: invalid softmatch pattern %q: %v", p.Name, m.Pattern, err)
				continue
			}
			cp.compiledSoftMatches = append(cp.compiledSoftMatches, compiledMatch{Match: m, re: re})
		}
		compiled = append(compiled, cp)
	}
	return compiled
}

// matchResponse attempts to match a service response against the given probes.
// It filters probes by port and protocol, sorts by rarity, and tries exact
// matches first, then softmatches, then fallback probes.
//
// Parameters:
//   - compiled: the pre-compiled probes to match against
//   - port: the port number the response came from
//   - protocol: the transport protocol ("tcp" or "udp")
//   - response: the raw response bytes from the service
//   - isTLS: whether the connection used TLS
//
// Returns nil if no match was found.
func matchResponse(compiled []compiledProbe, port int, protocol string, response []byte, isTLS bool) *MatchResult {
	responseStr := string(response)

	// Filter probes that apply to this port and protocol.
	var candidates []compiledProbe
	for _, cp := range compiled {
		if !probeApplies(cp.Probe, port, protocol, isTLS) {
			continue
		}
		candidates = append(candidates, cp)
	}

	// Sort by rarity (lowest first), then by whether the probe has explicit
	// port matches (more specific probes first).
	sort.SliceStable(candidates, func(i, j int) bool {
		ri := candidates[i].Rarity
		rj := candidates[j].Rarity
		if ri == 0 {
			ri = 5 // default rarity
		}
		if rj == 0 {
			rj = 5
		}
		if ri != rj {
			return ri < rj
		}
		// Probes with explicit port lists are preferred.
		iHasPorts := len(candidates[i].Ports) > 0 || len(candidates[i].SSLPorts) > 0
		jHasPorts := len(candidates[j].Ports) > 0 || len(candidates[j].SSLPorts) > 0
		if iHasPorts != jHasPorts {
			return iHasPorts
		}
		return false
	})

	// Phase 1: Try exact matches.
	for _, cp := range candidates {
		result := tryMatches(cp, responseStr, false)
		if result != nil {
			return result
		}
	}

	// Phase 2: Try softmatches.
	for _, cp := range candidates {
		result := tryMatches(cp, responseStr, true)
		if result != nil {
			return result
		}
	}

	// Phase 3: Try fallback probes.
	probeMap := make(map[string]compiledProbe, len(compiled))
	for _, cp := range compiled {
		probeMap[cp.Name] = cp
	}
	for _, cp := range candidates {
		if cp.Fallback == "" {
			continue
		}
		if fb, ok := probeMap[cp.Fallback]; ok {
			result := tryMatches(fb, responseStr, false)
			if result != nil {
				return result
			}
			result = tryMatches(fb, responseStr, true)
			if result != nil {
				return result
			}
		}
	}

	return nil
}

// probeApplies checks whether a probe should be tried for the given port,
// protocol, and TLS state.
func probeApplies(p Probe, port int, protocol string, isTLS bool) bool {
	if p.Protocol != protocol {
		return false
	}

	// Check exclusion.
	for _, ep := range p.ExcludePorts {
		if ep == port {
			return false
		}
	}

	// If the probe has SSLPorts, it only applies on those ports when TLS is used.
	// Actually: sslports means the probe should be tried wrapped in TLS on these
	// ports. ports means the probe should be tried normally on these ports.
	hasPorts := len(p.Ports) > 0
	hasSSLPorts := len(p.SSLPorts) > 0

	if hasPorts || hasSSLPorts {
		portInList := false
		for _, pp := range p.Ports {
			if pp == port {
				portInList = true
				break
			}
		}
		portInSSLList := false
		for _, sp := range p.SSLPorts {
			if sp == port {
				portInSSLList = true
				break
			}
		}

		if isTLS {
			// On TLS connections, the probe applies if the port is in sslports.
			if hasSSLPorts && portInSSLList {
				return true
			}
			// If no sslports but the probe has ports, it might also work over TLS
			// if the port is in its ports list (e.g., HTTP probes on 443).
			if !hasSSLPorts && hasPorts && portInList {
				return true
			}
			return false
		}

		// Non-TLS: probe applies if port is in the ports list.
		// If only sslports is set, the probe does NOT apply on non-TLS.
		if hasPorts && portInList {
			return true
		}
		if hasPorts && !portInList {
			return false
		}
		if !hasPorts && hasSSLPorts {
			return false
		}
	}

	// If no port restrictions, probe applies universally.
	return true
}

// tryMatches attempts all compiled matches (either exact or soft) for a probe
// against the response string. Returns the first successful match result.
func tryMatches(cp compiledProbe, response string, useSoft bool) *MatchResult {
	matches := cp.compiledMatches
	if useSoft {
		matches = cp.compiledSoftMatches
	}

	for _, cm := range matches {
		result := applyMatch(cm, cp.Name, response)
		if result != nil {
			return result
		}
	}
	return nil
}

// applyMatch tries a single compiled match against the response and, if it
// succeeds, extracts the version and metadata according to the match templates.
func applyMatch(cm compiledMatch, probeName string, response string) *MatchResult {
	match := cm.re.FindStringSubmatch(response)
	if match == nil {
		return nil
	}

	// Build submatches map for template expansion.
	submatches := make(map[string]string)
	for i, name := range cm.re.SubexpNames() {
		if i == 0 {
			continue
		}
		if i < len(match) {
			submatches[name] = match[i]
		}
	}

	result := &MatchResult{
		Service:   cm.Service,
		ProbeName: probeName,
		IsSoft:    cm.IsSoft,
	}

	// Expand version template.
	if cm.VersionTemplate != "" {
		version := expandTemplate(cm.VersionTemplate, match, submatches)
		result.Version = version
		// Try to split product and version.
		if idx := strings.Index(version, " "); idx >= 0 {
			result.Product = version[:idx]
			result.Version = strings.TrimSpace(version[idx+1:])
		}
	}

	// Expand extra info template.
	if cm.ExtraTemplate != "" {
		result.ExtraInfo = expandTemplate(cm.ExtraTemplate, match, submatches)
	}

	// Expand hostname template.
	if cm.HostnameTemplate != "" {
		result.Hostname = expandTemplate(cm.HostnameTemplate, match, submatches)
	}

	// Expand OS type template.
	if cm.OSTypeTemplate != "" {
		result.OSType = expandTemplate(cm.OSTypeTemplate, match, submatches)
	}

	// Expand device type template.
	if cm.DeviceTypeTemplate != "" {
		result.DeviceType = expandTemplate(cm.DeviceTypeTemplate, match, submatches)
	}

	// Set confidence based on match type.
	if cm.IsSoft {
		result.Confidence = 60
	} else {
		result.Confidence = 90
	}

	return result
}

// expandTemplate replaces $N references and $P(...) style markers with values
// from the regex match groups.
//
// Supported markers:
//   - $1, $2, ... $N: backreference to the Nth capture group (1-indexed)
//   - ${name}: named capture group reference
func expandTemplate(tmpl string, match []string, named map[string]string) string {
	result := tmpl

	// Replace named groups: ${name}.
	for name, val := range named {
		result = strings.ReplaceAll(result, "${"+name+"}", val)
	}

	// Replace numbered groups: $1 through $N.
	// Process from highest to lowest to avoid replacing $12 before $1.
	for i := len(match) - 1; i >= 1; i-- {
		placeholder := "$" + itoa(i)
		result = strings.ReplaceAll(result, placeholder, match[i])
	}

	return strings.TrimSpace(result)
}

// itoa converts an integer to a string without importing strconv for this
// small use case.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	if neg {
		digits = append([]byte{'-'}, digits...)
	}
	return string(digits)
}
