// Package fingerprint provides a service fingerprint matching engine that
// identifies network services by sending probes and matching responses against
// a database of known service signatures, similar to Nmap's service detection.
//
// The package supports the nmap-service-probes file format, custom JSON probe
// definitions, TLS certificate analysis, and HTTP service fingerprinting.
package fingerprint

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Probe represents a single service detection probe parsed from an
// nmap-service-probes file or a custom JSON definition.
type Probe struct {
	// Protocol is the transport protocol: "tcp" or "udp".
	Protocol string

	// Name is the human-readable probe identifier, e.g. "GetRequest".
	Name string

	// Payload is the raw byte payload to send, with escape sequences resolved.
	Payload []byte

	// PayloadHex is the hex representation of the payload (used for custom probes).
	PayloadHex string

	// Ports is the list of port numbers this probe applies to. If empty, the
	// probe applies to all ports unless sslports is set.
	Ports []int

	// SSLPorts is the list of ports that use TLS. The probe is only tried on
	// these ports when the connection is wrapped with TLS.
	SSLPorts []int

	// TotalWaitMS is the maximum time in milliseconds to wait for a complete
	// response. Zero means use the engine default.
	TotalWaitMS int

	// TCPWrappedMS is the time in milliseconds to wait after a connection
	// succeeds before sending the probe payload. Used for services that first
	// send a banner (e.g. SMTP, SSH).
	TCPWrappedMS int

	// Rarity is an integer from 1 to 9 indicating how uncommon the service is.
	// Lower values mean more common services. Zero means unspecified.
	Rarity int

	// Matches is the list of exact-match patterns for this probe.
	Matches []Match

	// SoftMatches is the list of soft-match patterns, used as fallback when
	// no exact match succeeds.
	SoftMatches []Match

	// Fallback is the name of a probe to try if this probe's port matches
	// but none of its match patterns succeed.
	Fallback string

	// ExcludePorts lists ports that should never be probed with this probe.
	ExcludePorts []int
}

// Match represents a single match pattern parsed from a match or softmatch
// directive in the nmap-service-probes file.
type Match struct {
	// Pattern is the compiled regular expression used to match the response.
	Pattern string

	// Service is the canonical service name (e.g. "http", "ssh", "mysql").
	Service string

	// VersionTemplate is the version extraction template. It may contain
	// $1, $P(...), $I(...), $SUBST(...) markers expanded during matching.
	VersionTemplate string

	// ExtraTemplate is the extracted extra information template.
	ExtraTemplate string

	// HostnameTemplate is the hostname extraction template.
	HostnameTemplate string

	// OSTypeTemplate is the OS type extraction template.
	OSTypeTemplate string

	// DeviceTypeTemplate is the device type extraction template.
	DeviceTypeTemplate string

	// IsSoft indicates whether this is a softmatch (true) or exact match (false).
	IsSoft bool
}

// ExcludeDirective represents an Exclude directive from the probes file.
type ExcludeDirective struct {
	Ports []int
}

// parseState represents the current state of the nmap-service-probes parser.
type parseState int

const (
	stateTopLevel       parseState = iota // expecting a directive or Probe
	stateProbeData                        // reading multiline probe payload
)

// ParseProbes reads an nmap-service-probes formatted file from r and returns
// the parsed list of Probe definitions. On malformed input it logs a warning
// and continues parsing. It returns an error only when the input cannot be
// read at all.
func ParseProbes(r io.Reader) ([]Probe, error) {
	scanner := bufio.NewScanner(r)
	// Allow long lines for probe data.
	scanner.Buffer(nil, 1<<20)

	var (
		probes      []Probe
		exclude     []int
		state       = stateTopLevel
		current     *Probe
		payloadBuf  []byte
		globalRare  int
		globalWait  int
		globalTCPWrap int
		lineNo      int
	)

	flushProbe := func() {
		if current == nil {
			return
		}
		if len(payloadBuf) > 0 {
			// Trim trailing newline sometimes present.
			if payloadBuf[len(payloadBuf)-1] == '\n' {
				payloadBuf = payloadBuf[:len(payloadBuf)-1]
			}
			current.Payload = make([]byte, len(payloadBuf))
			copy(current.Payload, payloadBuf)
		}
		if current.Rarity == 0 {
			current.Rarity = globalRare
		}
		if current.TotalWaitMS == 0 {
			current.TotalWaitMS = globalWait
		}
		if current.TCPWrappedMS == 0 {
			current.TCPWrappedMS = globalTCPWrap
		}
		current.ExcludePorts = append([]int(nil), exclude...)
		probes = append(probes, *current)
		current = nil
		payloadBuf = nil
	}

	for scanner.Scan() {
		lineNo++
		line := scanner.Text()

		// Strip comments.
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		switch state {
		case stateTopLevel:
			switch {
			case strings.HasPrefix(line, "Exclude "):
				ports, err := parsePortList(strings.TrimPrefix(line, "Exclude "))
				if err != nil {
					logWarning("line %d: bad Exclude port list: %v", lineNo, err)
					continue
				}
				exclude = ports

			case strings.HasPrefix(line, "Probe "):
				flushProbe()
				rest := strings.TrimPrefix(line, "Probe ")
				probe, err := parseProbeHeader(rest)
				if err != nil {
					logWarning("line %d: bad Probe header: %v", lineNo, err)
					state = stateProbeData
					current = nil
					payloadBuf = nil
					continue
				}
				current = &probe
				payloadBuf = nil
				state = stateProbeData

			case strings.HasPrefix(line, "totalwaitms "):
				ms, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "totalwaitms ")))
				if err != nil {
					logWarning("line %d: bad totalwaitms: %v", lineNo, err)
					continue
				}
				globalWait = ms

			case strings.HasPrefix(line, "tcpwrappedms "):
				ms, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "tcpwrappedms ")))
				if err != nil {
					logWarning("line %d: bad tcpwrappedms: %v", lineNo, err)
					continue
				}
				globalTCPWrap = ms

			case strings.HasPrefix(line, "rarity "):
				r, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "rarity ")))
				if err != nil {
					logWarning("line %d: bad rarity: %v", lineNo, err)
					continue
				}
				globalRare = r

			default:
				logWarning("line %d: unexpected top-level directive: %s", lineNo, line[:min(len(line), 60)])
			}

		case stateProbeData:
			switch {
			case strings.HasPrefix(line, "Probe "):
				// A new Probe starts; flush the current one.
				flushProbe()
				rest := strings.TrimPrefix(line, "Probe ")
				probe, err := parseProbeHeader(rest)
				if err != nil {
					logWarning("line %d: bad Probe header: %v", lineNo, err)
					current = nil
					payloadBuf = nil
					continue
				}
				current = &probe
				payloadBuf = nil

			case strings.HasPrefix(line, "match "):
				if current == nil {
					logWarning("line %d: match outside Probe", lineNo)
					continue
				}
				m, err := parseMatchLine(strings.TrimPrefix(line, "match "), false)
				if err != nil {
					logWarning("line %d: bad match: %v", lineNo, err)
					continue
				}
				current.Matches = append(current.Matches, m)

			case strings.HasPrefix(line, "softmatch "):
				if current == nil {
					logWarning("line %d: softmatch outside Probe", lineNo)
					continue
				}
				m, err := parseMatchLine(strings.TrimPrefix(line, "softmatch "), true)
				if err != nil {
					logWarning("line %d: bad softmatch: %v", lineNo, err)
					continue
				}
				current.SoftMatches = append(current.SoftMatches, m)

			case strings.HasPrefix(line, "ports "):
				if current == nil {
					logWarning("line %d: ports outside Probe", lineNo)
					continue
				}
				ports, err := parsePortList(strings.TrimSpace(strings.TrimPrefix(line, "ports ")))
				if err != nil {
					logWarning("line %d: bad ports: %v", lineNo, err)
					continue
				}
				current.Ports = ports

			case strings.HasPrefix(line, "sslports "):
				if current == nil {
					logWarning("line %d: sslports outside Probe", lineNo)
					continue
				}
				ports, err := parsePortList(strings.TrimSpace(strings.TrimPrefix(line, "sslports ")))
				if err != nil {
					logWarning("line %d: bad sslports: %v", lineNo, err)
					continue
				}
				current.SSLPorts = ports

			case strings.HasPrefix(line, "totalwaitms "):
				if current == nil {
					continue
				}
				ms, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "totalwaitms ")))
				if err != nil {
					logWarning("line %d: bad totalwaitms: %v", lineNo, err)
					continue
				}
				current.TotalWaitMS = ms

			case strings.HasPrefix(line, "tcpwrappedms "):
				if current == nil {
					continue
				}
				ms, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "tcpwrappedms ")))
				if err != nil {
					logWarning("line %d: bad tcpwrappedms: %v", lineNo, err)
					continue
				}
				current.TCPWrappedMS = ms

			case strings.HasPrefix(line, "rarity "):
				if current == nil {
					continue
				}
				r, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "rarity ")))
				if err != nil {
					logWarning("line %d: bad rarity: %v", lineNo, err)
					continue
				}
				current.Rarity = r

			case strings.HasPrefix(line, "fallback "):
				if current == nil {
					logWarning("line %d: fallback outside Probe", lineNo)
					continue
				}
				current.Fallback = strings.TrimSpace(strings.TrimPrefix(line, "fallback "))

			default:
				// This line is probe payload data. Escape sequences are already
				// resolved by the nmap probes file format (backslash-escaped),
				// but for simplicity we capture the raw text.
				payloadBuf = append(payloadBuf, unescapeProbeData(line)...)
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read probes: %w", err)
	}

	// Flush the last probe.
	flushProbe()

	return probes, nil
}

// parseProbeHeader parses the remainder of a "Probe" directive line.
// Format: <protocol> <probename> <probestring>
// Example: TCP GetRequest q|GET / HTTP/1.0\r\n\r\n|
func parseProbeHeader(line string) (Probe, error) {
	line = strings.TrimSpace(line)
	parts := splitProbeHeader(line)
	if len(parts) < 3 {
		return Probe{}, fmt.Errorf("expected 'Protocol Name Payload', got %q", line)
	}

	protocol := strings.ToLower(parts[0])
	if protocol != "tcp" && protocol != "udp" {
		return Probe{}, fmt.Errorf("unknown protocol %q, expected tcp or udp", parts[0])
	}

	name := parts[1]
	payloadStr := strings.Join(parts[2:], " ")

	payload, err := decodeProbeString(payloadStr)
	if err != nil {
		return Probe{}, fmt.Errorf("decode probe payload: %w", err)
	}

	return Probe{
		Protocol: protocol,
		Name:     name,
		Payload:  payload,
	}, nil
}

// parseMatchLine parses a match or softmatch directive line.
// Format: <pattern> <service> [<versioninfo>]
func parseMatchLine(line string, isSoft bool) (Match, error) {
	line = strings.TrimSpace(line)

	// The pattern is delimited by a single character (like m|...|).
	// The delimiter is the character immediately after "match " or "softmatch ".
	// But here "match " prefix is already stripped.
	if len(line) == 0 {
		return Match{}, fmt.Errorf("empty match line")
	}

	delim := line[0]
	line = line[1:] // skip opening delimiter

	// Find closing delimiter.
	endIdx := findClosingDelim(line, delim)
	if endIdx < 0 {
		return Match{}, fmt.Errorf("unterminated match pattern")
	}

	pattern := line[:endIdx]
	line = strings.TrimSpace(line[endIdx+1:])

	// Now parse service name and version info.
	// Split into up to 2 parts: service and version-info.
	service, versionInfo := splitServiceAndVersion(line)

	m := Match{
		Pattern:  pattern,
		Service:  service,
		IsSoft:   isSoft,
	}

	if versionInfo != "" {
		parseVersionInfo(&m, versionInfo)
	}

	return m, nil
}

// findClosingDelim finds the index of the closing delimiter, handling escaped
// delimiters.
func findClosingDelim(s string, delim byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++ // skip escaped char
			continue
		}
		if s[i] == delim {
			return i
		}
	}
	return -1
}

// splitServiceAndVersion splits "service versioninfo" into two parts.
// The service name is the first word; everything else is version info.
func splitServiceAndVersion(s string) (string, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	parts := strings.SplitN(s, " ", 2)
	if len(parts) == 1 {
		return parts[0], ""
	}
	return parts[0], parts[1]
}

// parseVersionInfo extracts version and extra information templates from the
// match version info string. Recognized directives: p/<template>/, v/<template>/,
// i/<template>/, h/<template>/, o/<template>/, d/<template>/.
func parseVersionInfo(m *Match, info string) {
	info = strings.TrimSpace(info)
	for info != "" {
		// Look for a directive: one of p/, v/, i/, h/, o/, d/
		if len(info) < 2 || info[1] != '/' {
			// Not a recognized directive; treat remaining as version template.
			m.VersionTemplate = info
			return
		}

		switch info[0] {
		case 'p':
			tmpl, rest := extractDelimited(info[2:])
			m.VersionTemplate = tmpl
			info = rest
		case 'v':
			tmpl, rest := extractDelimited(info[2:])
			m.VersionTemplate = tmpl
			info = rest
		case 'i':
			tmpl, rest := extractDelimited(info[2:])
			m.ExtraTemplate = tmpl
			info = rest
		case 'h':
			tmpl, rest := extractDelimited(info[2:])
			m.HostnameTemplate = tmpl
			info = rest
		case 'o':
			tmpl, rest := extractDelimited(info[2:])
			m.OSTypeTemplate = tmpl
			info = rest
		case 'd':
			tmpl, rest := extractDelimited(info[2:])
			m.DeviceTypeTemplate = tmpl
			info = rest
		default:
			// Unknown directive; treat rest as version.
			m.VersionTemplate = info
			return
		}
	}
}

// extractDelimited extracts a /<content>/ delimited template from s.
// Returns the content and the remainder of the string after the closing /.
func extractDelimited(s string) (string, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}

	// Opening slash.
	if s[0] != '/' {
		return s, ""
	}
	s = s[1:]

	// Find closing slash.
	var result strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			result.WriteByte(s[i])
			result.WriteByte(s[i+1])
			i++
			continue
		}
		if s[i] == '/' {
			return result.String(), strings.TrimSpace(s[i+1:])
		}
		result.WriteByte(s[i])
	}
	// No closing slash; treat full remaining as content.
	return result.String(), ""
}

// splitProbeHeader splits a probe header line into whitespace-separated parts,
// respecting quoted delimiters used for the probe payload string.
func splitProbeHeader(line string) []string {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil
	}

	var parts []string

	// First two fields are protocol and name, split by whitespace.
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return fields
	}

	parts = append(parts, fields[0], fields[1])

	// The rest is the probe payload string, which may contain spaces.
	// Reconstruct it from the original line.
	// Find where the name ends.
	protoName := fields[0] + " " + fields[1]
	idx := strings.Index(line, protoName)
	if idx < 0 {
		return fields
	}
	rest := strings.TrimSpace(line[idx+len(protoName):])
	parts = append(parts, rest)

	return parts
}

// decodeProbeString converts an nmap probe string (with escape sequences and
// delimiters) into raw bytes.
// The string format is: <delim><data><delim>, where <delim> is a single character.
func decodeProbeString(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s) < 2 {
		return nil, fmt.Errorf("probe string too short: %q", s)
	}

	delim := s[0]
	s = s[1:]

	// Find the closing delimiter at the end.
	if s[len(s)-1] == delim {
		s = s[:len(s)-1]
	} else {
		// The closing delimiter may not be at the very end; search for it.
		// But in practice, the probe string is everything after the first delim.
		// We'll scan for the closing delim not preceded by backslash.
		endIdx := -1
		for i := len(s) - 1; i >= 0; i-- {
			if s[i] == delim && (i == 0 || s[i-1] != '\\') {
				endIdx = i
				break
			}
		}
		if endIdx >= 0 {
			s = s[:endIdx]
		}
	}

	return unescapeProbeData(s), nil
}

// unescapeProbeData converts escape sequences in a probe data string to raw
// bytes. Supported escapes: \\, \0, \a, \b, \t, \n, \v, \f, \r, \xXX, and
// octal \OOO.
func unescapeProbeData(s string) []byte {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case '\\':
				out = append(out, '\\')
			case '0':
				out = append(out, 0)
			case 'a':
				out = append(out, '\a')
			case 'b':
				out = append(out, '\b')
			case 't':
				out = append(out, '\t')
			case 'n':
				out = append(out, '\n')
			case 'v':
				out = append(out, '\v')
			case 'f':
				out = append(out, '\f')
			case 'r':
				out = append(out, '\r')
			case 'x', 'X':
				// Hex escape: \xHH
				if i+2 < len(s) {
					hex := s[i+1 : i+3]
					if val, err := strconv.ParseUint(hex, 16, 8); err == nil {
						out = append(out, byte(val))
						i += 2
					} else {
						out = append(out, 'x')
					}
				} else {
					out = append(out, 'x')
				}
			case '1', '2', '3', '4', '5', '6', '7', '8', '9':
				// Octal escape: up to 3 digits.
				oct := string(s[i])
				j := i + 1
				for j < len(s) && j-i < 3 && s[j] >= '0' && s[j] <= '7' {
					oct += string(s[j])
					j++
				}
				if val, err := strconv.ParseUint(oct, 8, 8); err == nil {
					out = append(out, byte(val))
					i = j - 1
				} else {
					out = append(out, s[i])
				}
			default:
				out = append(out, s[i])
			}
		} else {
			out = append(out, s[i])
		}
	}
	return out
}

// parsePortList parses a comma-separated port list string (e.g. "80,443,8000-8080").
func parsePortList(s string) ([]int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}

	var ports []int
	parts := strings.Split(s, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			rangeParts := strings.SplitN(part, "-", 2)
			start, err := strconv.Atoi(strings.TrimSpace(rangeParts[0]))
			if err != nil {
				return nil, fmt.Errorf("bad port range start %q: %w", rangeParts[0], err)
			}
			end, err := strconv.Atoi(strings.TrimSpace(rangeParts[1]))
			if err != nil {
				return nil, fmt.Errorf("bad port range end %q: %w", rangeParts[1], err)
			}
			if start > end {
				start, end = end, start
			}
			for p := start; p <= end; p++ {
				if p >= 1 && p <= 65535 {
					ports = append(ports, p)
				}
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf("bad port %q: %w", part, err)
			}
			if p >= 1 && p <= 65535 {
				ports = append(ports, p)
			}
		}
	}
	return ports, nil
}

// logWarning logs a parse warning. This delegates to the standard log package
// or the application logger if one is configured.
var logWarning = func(format string, args ...interface{}) {
	// Default no-op; callers can override by setting this var.
	// The package prefers to be silent during parsing unless hooked.
	_ = fmt.Sprintf(format, args...)
}

// SetParseLogger sets the function used to log parse warnings. Pass nil to
// suppress warnings.
func SetParseLogger(fn func(format string, args ...interface{})) {
	if fn == nil {
		logWarning = func(format string, args ...interface{}) {}
	} else {
		logWarning = fn
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
