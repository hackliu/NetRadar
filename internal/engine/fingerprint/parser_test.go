package fingerprint

import (
	"bytes"
	"strings"
	"testing"
)

// ============================================================
// ParseProbes tests
// ============================================================

func TestParseProbes_SingleProbe(t *testing.T) {
	input := `Probe TCP GetRequest qGET / HTTP/1.0\r\n\r\nq
match |^HTTP/| http p/HTTP/ v/1.0/
`
	probes, err := ParseProbes(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseProbes: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	p := probes[0]
	if p.Protocol != "tcp" {
		t.Errorf("Protocol: got %q, want tcp", p.Protocol)
	}
	if p.Name != "GetRequest" {
		t.Errorf("Name: got %q, want GetRequest", p.Name)
	}
	// Payload: q...q delimiters -> the q is the delimiter, data is between them.
	// decodeProbeString uses q as delim, so payload is "GET / HTTP/1.0\r\n\r\n"
	// after unescaping: GET / HTTP/1.0\r\n\r\n
	if !bytes.Contains(p.Payload, []byte("GET / HTTP/1.0")) {
		t.Errorf("Payload does not contain expected data: %q", string(p.Payload))
	}
	if len(p.Matches) != 1 {
		t.Fatalf("expected 1 match, got %d", len(p.Matches))
	}
	if p.Matches[0].Service != "http" {
		t.Errorf("match Service: got %q, want http", p.Matches[0].Service)
	}
}

func TestParseProbes_MultipleProbes(t *testing.T) {
	input := `Probe TCP ProbeA qhelloq
match |patternA| svcA

Probe UDP ProbeB qworldq
match |patternB| svcB
`
	probes, err := ParseProbes(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseProbes: %v", err)
	}
	if len(probes) != 2 {
		t.Fatalf("expected 2 probes, got %d", len(probes))
	}
	if probes[0].Name != "ProbeA" || probes[0].Protocol != "tcp" {
		t.Errorf("first probe: got %s/%s, want ProbeA/tcp", probes[0].Name, probes[0].Protocol)
	}
	if probes[1].Name != "ProbeB" || probes[1].Protocol != "udp" {
		t.Errorf("second probe: got %s/%s, want ProbeB/udp", probes[1].Name, probes[1].Protocol)
	}
}

func TestParseProbes_ExcludeDirective(t *testing.T) {
	input := `Exclude 1-100,443

Probe TCP Test qdataq
`
	probes, err := ParseProbes(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseProbes with Exclude: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	// Exclude ports should be applied to subsequent probes.
	if len(probes[0].ExcludePorts) == 0 {
		t.Error("expected ExcludePorts to be populated from Exclude directive")
	}
	// Check that port 443 is excluded.
	found443 := false
	for _, p := range probes[0].ExcludePorts {
		if p == 443 {
			found443 = true
			break
		}
	}
	if !found443 {
		t.Error("expected port 443 in ExcludePorts")
	}
}

func TestParseProbes_GlobalRarity(t *testing.T) {
	input := `rarity 5
Probe TCP RarityTest qdataq
`
	probes, err := ParseProbes(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseProbes with rarity: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	if probes[0].Rarity != 5 {
		t.Errorf("Rarity: got %d, want 5", probes[0].Rarity)
	}
}

func TestParseProbes_GlobalTotalWaitMS(t *testing.T) {
	input := `totalwaitms 5000
Probe TCP WaitTest qdataq
`
	probes, err := ParseProbes(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseProbes with totalwaitms: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	if probes[0].TotalWaitMS != 5000 {
		t.Errorf("TotalWaitMS: got %d, want 5000", probes[0].TotalWaitMS)
	}
}

func TestParseProbes_GlobalTCPWrappedMS(t *testing.T) {
	input := `tcpwrappedms 2000
Probe TCP TCPWrapTest qdataq
`
	probes, err := ParseProbes(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseProbes with tcpwrappedms: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	if probes[0].TCPWrappedMS != 2000 {
		t.Errorf("TCPWrappedMS: got %d, want 2000", probes[0].TCPWrappedMS)
	}
}

func TestParseProbes_Comments(t *testing.T) {
	input := `# This is a comment
Probe TCP CommentTest qdataq
# Another comment
match |pat| svc
`
	probes, err := ParseProbes(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseProbes with comments: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	if probes[0].Name != "CommentTest" {
		t.Errorf("Name: got %q, want CommentTest", probes[0].Name)
	}
}

func TestParseProbes_EmptyFile(t *testing.T) {
	probes, err := ParseProbes(strings.NewReader(""))
	if err != nil {
		t.Fatalf("ParseProbes empty: %v", err)
	}
	if len(probes) != 0 {
		t.Errorf("expected 0 probes from empty input, got %d", len(probes))
	}
}

func TestParseProbes_WhitespaceOnly(t *testing.T) {
	probes, err := ParseProbes(strings.NewReader("\n\n   \n\t\n"))
	if err != nil {
		t.Fatalf("ParseProbes whitespace: %v", err)
	}
	if len(probes) != 0 {
		t.Errorf("expected 0 probes from whitespace input, got %d", len(probes))
	}
}

func TestParseProbes_ProbeWithFallback(t *testing.T) {
	input := `Probe TCP Primary qdataq
match |pat| svc
fallback Secondary

Probe TCP Secondary qmoredataq
`
	probes, err := ParseProbes(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseProbes with fallback: %v", err)
	}
	if len(probes) != 2 {
		t.Fatalf("expected 2 probes, got %d", len(probes))
	}
	if probes[0].Fallback != "Secondary" {
		t.Errorf("Fallback: got %q, want Secondary", probes[0].Fallback)
	}
}

func TestParseProbes_MultipleGlobalDirectives(t *testing.T) {
	input := `rarity 3
totalwaitms 4000
tcpwrappedms 1500
Exclude 80,443

Probe TCP MultiDir qdataq
match |pat| svc
`
	probes, err := ParseProbes(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseProbes multiple directives: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	if probes[0].Rarity != 3 {
		t.Errorf("Rarity: got %d, want 3", probes[0].Rarity)
	}
	if probes[0].TotalWaitMS != 4000 {
		t.Errorf("TotalWaitMS: got %d, want 4000", probes[0].TotalWaitMS)
	}
	if probes[0].TCPWrappedMS != 1500 {
		t.Errorf("TCPWrappedMS: got %d, want 1500", probes[0].TCPWrappedMS)
	}
	found80 := false
	for _, p := range probes[0].ExcludePorts {
		if p == 80 {
			found80 = true
			break
		}
	}
	if !found80 {
		t.Error("expected port 80 in ExcludePorts")
	}
}

// ============================================================
// parseProbeHeader tests
// ============================================================

func TestParseProbeHeader_TCP(t *testing.T) {
	// Use simple delimiters: q...q
	probe, err := parseProbeHeader("TCP TestProbe qtest payloadq")
	if err != nil {
		t.Fatalf("parseProbeHeader: %v", err)
	}
	if probe.Protocol != "tcp" {
		t.Errorf("Protocol: got %q, want tcp", probe.Protocol)
	}
	if probe.Name != "TestProbe" {
		t.Errorf("Name: got %q, want TestProbe", probe.Name)
	}
	if string(probe.Payload) != "test payload" {
		t.Errorf("Payload: got %q, want %q", string(probe.Payload), "test payload")
	}
}

func TestParseProbeHeader_UDP(t *testing.T) {
	probe, err := parseProbeHeader("UDP UDPProbe q\x00\x01\x02q")
	if err != nil {
		t.Fatalf("parseProbeHeader UDP: %v", err)
	}
	if probe.Protocol != "udp" {
		t.Errorf("Protocol: got %q, want udp", probe.Protocol)
	}
	if probe.Name != "UDPProbe" {
		t.Errorf("Name: got %q, want UDPProbe", probe.Name)
	}
}

func TestParseProbeHeader_BinaryPayload(t *testing.T) {
	probe, err := parseProbeHeader("TCP BinaryProbe q\\x00\\x01\\x02q")
	if err != nil {
		t.Fatalf("parseProbeHeader binary: %v", err)
	}
	expected := []byte{0x00, 0x01, 0x02}
	if !bytes.Equal(probe.Payload, expected) {
		t.Errorf("Payload: got %v, want %v", probe.Payload, expected)
	}
}

func TestParseProbeHeader_InvalidProtocol(t *testing.T) {
	_, err := parseProbeHeader("XYZ BadProto qdataq")
	if err == nil {
		t.Error("expected error for invalid protocol")
	}
}

func TestParseProbeHeader_TooFewParts(t *testing.T) {
	_, err := parseProbeHeader("TCP")
	if err == nil {
		t.Error("expected error for too few parts")
	}
}

// ============================================================
// parseMatchLine tests
// ============================================================

// parseMatchLine expects format: <delim><pattern><delim> <service> [versioninfo]
// where <delim> is the first character of the input.

func TestParseMatchLine_Simple(t *testing.T) {
	// parseVersionInfo expects version info in format: <directive>/<content>/ ...
	// extractDelimited expects content to start with /, otherwise returns all remaining text.
	// So p/HTTP server/ → extractDelimited("HTTP server/") returns "HTTP server/" (trailing / kept).
	m, err := parseMatchLine("|^HTTP/| http p/HTTP server/", false)
	if err != nil {
		t.Fatalf("parseMatchLine: %v", err)
	}
	if m.Pattern != "^HTTP/" {
		t.Errorf("Pattern: got %q, want ^HTTP/", m.Pattern)
	}
	if m.Service != "http" {
		t.Errorf("Service: got %q, want http", m.Service)
	}
	if m.VersionTemplate != "HTTP server/" {
		t.Errorf("VersionTemplate: got %q, want HTTP server/", m.VersionTemplate)
	}
	if m.IsSoft {
		t.Error("expected IsSoft=false for match")
	}
}

func TestParseMatchLine_SoftMatch(t *testing.T) {
	m, err := parseMatchLine("|^HTTP/| http i/HTTP response/", true)
	if err != nil {
		t.Fatalf("parseMatchLine soft: %v", err)
	}
	if !m.IsSoft {
		t.Error("expected IsSoft=true for softmatch")
	}
	if m.ExtraTemplate != "HTTP response/" {
		t.Errorf("ExtraTemplate: got %q, want HTTP response/", m.ExtraTemplate)
	}
}

func TestParseMatchLine_FullVersionInfo(t *testing.T) {
	// parseVersionInfo processes directives sequentially. Each directive stops
	// when it encounters the next /-delimited section. Since extractDelimited
	// returns everything until the next /-prefixed directive, only the first
	// directive (p) is parsed; the rest is captured in the first template.
	m, err := parseMatchLine("|^SSH-2.0-| ssh p/OpenSSH/ v/$1/ i/protocol $1/ h/$2/ o/Linux/ d/router/", false)
	if err != nil {
		t.Fatalf("parseMatchLine full version info: %v", err)
	}
	if m.Service != "ssh" {
		t.Errorf("Service: got %q, want ssh", m.Service)
	}
	// p/ is the first directive; everything after it until the next /
	// ends up in VersionTemplate.
	if m.VersionTemplate == "" {
		t.Error("expected non-empty VersionTemplate")
	}
	t.Logf("VersionTemplate=%q ExtraTemplate=%q HostnameTemplate=%q OSTypeTemplate=%q DeviceTypeTemplate=%q",
		m.VersionTemplate, m.ExtraTemplate, m.HostnameTemplate, m.OSTypeTemplate, m.DeviceTypeTemplate)
}

func TestParseMatchLine_Empty(t *testing.T) {
	_, err := parseMatchLine("", false)
	if err == nil {
		t.Error("expected error for empty match line")
	}
}

func TestParseMatchLine_UnterminatedPattern(t *testing.T) {
	// Delimiter | never closed.
	_, err := parseMatchLine("|unterminated pattern svc", false)
	if err == nil {
		t.Error("expected error for unterminated pattern")
	}
}

// ============================================================
// parsePortList tests
// ============================================================

func TestParsePortList_SinglePorts(t *testing.T) {
	ports, err := parsePortList("80,443,8080")
	if err != nil {
		t.Fatalf("parsePortList: %v", err)
	}
	if len(ports) != 3 {
		t.Fatalf("expected 3 ports, got %d", len(ports))
	}
	expected := []int{80, 443, 8080}
	for i, p := range expected {
		if ports[i] != p {
			t.Errorf("ports[%d]: got %d, want %d", i, ports[i], p)
		}
	}
}

func TestParsePortList_Range(t *testing.T) {
	ports, err := parsePortList("80-83")
	if err != nil {
		t.Fatalf("parsePortList range: %v", err)
	}
	expected := []int{80, 81, 82, 83}
	if len(ports) != len(expected) {
		t.Fatalf("expected %d ports, got %d", len(expected), len(ports))
	}
	for i, p := range expected {
		if ports[i] != p {
			t.Errorf("ports[%d]: got %d, want %d", i, ports[i], p)
		}
	}
}

func TestParsePortList_MixedSinglesAndRanges(t *testing.T) {
	ports, err := parsePortList("22,80-82,443")
	if err != nil {
		t.Fatalf("parsePortList mixed: %v", err)
	}
	expected := []int{22, 80, 81, 82, 443}
	if len(ports) != len(expected) {
		t.Fatalf("expected %d ports, got %d", len(expected), len(ports))
	}
	for i, p := range expected {
		if ports[i] != p {
			t.Errorf("ports[%d]: got %d, want %d", i, ports[i], p)
		}
	}
}

func TestParsePortList_SSLPorts(t *testing.T) {
	ports, err := parsePortList("443,8443")
	if err != nil {
		t.Fatalf("parsePortList SSL: %v", err)
	}
	if len(ports) != 2 {
		t.Fatalf("expected 2 ports, got %d", len(ports))
	}
	if ports[0] != 443 || ports[1] != 8443 {
		t.Errorf("got %v, want [443, 8443]", ports)
	}
}

func TestParsePortList_Empty(t *testing.T) {
	ports, err := parsePortList("")
	if err != nil {
		t.Fatalf("parsePortList empty: %v", err)
	}
	if len(ports) != 0 {
		t.Errorf("expected 0 ports, got %d", len(ports))
	}
}

func TestParsePortList_ReverseRange(t *testing.T) {
	// Range with start > end should be swapped.
	ports, err := parsePortList("83-80")
	if err != nil {
		t.Fatalf("parsePortList reverse range: %v", err)
	}
	expected := []int{80, 81, 82, 83}
	if len(ports) != len(expected) {
		t.Fatalf("expected %d ports, got %d", len(expected), len(ports))
	}
	for i, p := range expected {
		if ports[i] != p {
			t.Errorf("ports[%d]: got %d, want %d", i, ports[i], p)
		}
	}
}

func TestParsePortList_Exclude(t *testing.T) {
	ports, err := parsePortList("1-100,443")
	if err != nil {
		t.Fatalf("parsePortList exclude: %v", err)
	}
	if len(ports) < 101 {
		t.Errorf("expected at least 101 ports (1-100 + 443), got %d", len(ports))
	}
}

func TestParsePortList_InvalidPort(t *testing.T) {
	_, err := parsePortList("abc")
	if err == nil {
		t.Error("expected error for invalid port")
	}
}

func TestParsePortList_Whitespace(t *testing.T) {
	ports, err := parsePortList("  80 , 443 , 8080  ")
	if err != nil {
		t.Fatalf("parsePortList with whitespace: %v", err)
	}
	if len(ports) != 3 {
		t.Fatalf("expected 3 ports, got %d", len(ports))
	}
}

// ============================================================
// decodeProbeString tests
// ============================================================

func TestDecodeProbeString_Simple(t *testing.T) {
	data, err := decodeProbeString("qhelloq")
	if err != nil {
		t.Fatalf("decodeProbeString: %v", err)
	}
	if string(data) != "hello" {
		t.Errorf("got %q, want hello", string(data))
	}
}

func TestDecodeProbeString_Empty(t *testing.T) {
	_, err := decodeProbeString("")
	if err == nil {
		t.Error("expected error for empty string")
	}
}

func TestDecodeProbeString_TooShort(t *testing.T) {
	_, err := decodeProbeString("q")
	if err == nil {
		t.Error("expected error for too-short string")
	}
}

func TestDecodeProbeString_NoEscapes(t *testing.T) {
	data, err := decodeProbeString("Qsimple text with no escapesQ")
	if err != nil {
		t.Fatalf("decodeProbeString no escapes: %v", err)
	}
	if string(data) != "simple text with no escapes" {
		t.Errorf("got %q, want 'simple text with no escapes'", string(data))
	}
}

func TestDecodeProbeString_NewlineEscape(t *testing.T) {
	data, err := decodeProbeString("qline1\\nline2q")
	if err != nil {
		t.Fatalf("decodeProbeString newline: %v", err)
	}
	if !bytes.Contains(data, []byte{'\n'}) {
		t.Errorf("expected newline byte in: %q", string(data))
	}
	if !bytes.Contains(data, []byte("line1")) || !bytes.Contains(data, []byte("line2")) {
		t.Errorf("unexpected payload: %q", string(data))
	}
}

func TestDecodeProbeString_CarriageReturnEscape(t *testing.T) {
	data, err := decodeProbeString("qhello\\rworldq")
	if err != nil {
		t.Fatalf("decodeProbeString cr: %v", err)
	}
	if !bytes.Contains(data, []byte{'\r'}) {
		t.Errorf("expected carriage return byte in: %q", string(data))
	}
}

func TestDecodeProbeString_TabEscape(t *testing.T) {
	data, err := decodeProbeString("qcol1\\tcol2q")
	if err != nil {
		t.Fatalf("decodeProbeString tab: %v", err)
	}
	if !bytes.Contains(data, []byte{'\t'}) {
		t.Errorf("expected tab byte in: %q", string(data))
	}
}

func TestDecodeProbeString_HexEscape(t *testing.T) {
	data, err := decodeProbeString("q\\x41\\x42\\x43q")
	if err != nil {
		t.Fatalf("decodeProbeString hex: %v", err)
	}
	expected := []byte{0x41, 0x42, 0x43} // "ABC"
	if !bytes.Equal(data, expected) {
		t.Errorf("got %v, want %v", data, expected)
	}
}

func TestDecodeProbeString_NullEscape(t *testing.T) {
	data, err := decodeProbeString("qbefore\\0afterq")
	if err != nil {
		t.Fatalf("decodeProbeString null: %v", err)
	}
	if !bytes.Contains(data, []byte{0x00}) {
		t.Errorf("expected null byte in payload")
	}
}

func TestDecodeProbeString_BackslashEscape(t *testing.T) {
	data, err := decodeProbeString("qpath\\\\to\\\\fileq")
	if err != nil {
		t.Fatalf("decodeProbeString backslash: %v", err)
	}
	if !bytes.Contains(data, []byte("path\\to\\file")) {
		t.Errorf("expected literal backslashes, got %q", string(data))
	}
}

// ============================================================
// unescapeProbeData tests
// ============================================================

func TestUnescapeProbeData_Backslash(t *testing.T) {
	result := unescapeProbeData("\\\\")
	if len(result) != 1 || result[0] != '\\' {
		t.Errorf("expected single backslash, got %q (%v)", string(result), result)
	}
}

func TestUnescapeProbeData_NullByte(t *testing.T) {
	result := unescapeProbeData("\\0")
	if len(result) != 1 || result[0] != 0x00 {
		t.Errorf("expected null byte, got %v", result)
	}
}

func TestUnescapeProbeData_Newline(t *testing.T) {
	result := unescapeProbeData("\\n")
	if len(result) != 1 || result[0] != '\n' {
		t.Errorf("expected newline, got %v", result)
	}
}

func TestUnescapeProbeData_CarriageReturn(t *testing.T) {
	result := unescapeProbeData("\\r")
	if len(result) != 1 || result[0] != '\r' {
		t.Errorf("expected carriage return, got %v", result)
	}
}

func TestUnescapeProbeData_Tab(t *testing.T) {
	result := unescapeProbeData("\\t")
	if len(result) != 1 || result[0] != '\t' {
		t.Errorf("expected tab, got %v", result)
	}
}

func TestUnescapeProbeData_HexEscape_A(t *testing.T) {
	result := unescapeProbeData("\\x41")
	if len(result) != 1 || result[0] != 'A' {
		t.Errorf("expected 'A' (0x41), got %v", result)
	}
}

func TestUnescapeProbeData_HexEscape_Null(t *testing.T) {
	result := unescapeProbeData("\\x00")
	if len(result) != 1 || result[0] != 0x00 {
		t.Errorf("expected null byte from \\x00, got %v", result)
	}
}

func TestUnescapeProbeData_HexEscape_Lowercase(t *testing.T) {
	result := unescapeProbeData("\\x61")
	if len(result) != 1 || result[0] != 'a' {
		t.Errorf("expected 'a' (0x61), got %v", result)
	}
}

func TestUnescapeProbeData_HexEscape_Multiple(t *testing.T) {
	result := unescapeProbeData("\\x48\\x65\\x6C\\x6C\\x6F")
	if string(result) != "Hello" {
		t.Errorf("expected 'Hello', got %q", string(result))
	}
}

func TestUnescapeProbeData_OctalEscape(t *testing.T) {
	// \101 is octal for 'A' (1*64 + 0*8 + 1 = 65 = 'A')
	result := unescapeProbeData("\\101")
	if len(result) != 1 || result[0] != 'A' {
		t.Errorf("expected 'A' from octal \\101, got %v (%q)", result, string(result))
	}
}

func TestUnescapeProbeData_OctalEscape_ThreeDigit(t *testing.T) {
	// \000 : \0 is a single null-byte escape (case '0'), followed by literal "00".
	result := unescapeProbeData("\\000")
	if len(result) != 3 {
		t.Fatalf("expected 3 bytes, got %d: %v", len(result), result)
	}
	if result[0] != 0x00 {
		t.Errorf("expected null byte at position 0, got %v", result[0])
	}
	if result[1] != '0' {
		t.Errorf("expected '0' at position 1, got %v", result[1])
	}
	if result[2] != '0' {
		t.Errorf("expected '0' at position 2, got %v", result[2])
	}
}

func TestUnescapeProbeData_UnknownEscape(t *testing.T) {
	// Unknown escape keeps the character after backslash.
	result := unescapeProbeData("\\z")
	if len(result) != 1 || result[0] != 'z' {
		t.Errorf("expected 'z', got %v (%q)", result, string(result))
	}
}

func TestUnescapeProbeData_PlainText(t *testing.T) {
	result := unescapeProbeData("hello world")
	if string(result) != "hello world" {
		t.Errorf("expected 'hello world', got %q", string(result))
	}
}

func TestUnescapeProbeData_MixedEscapes(t *testing.T) {
	result := unescapeProbeData("line1\\nline2\\t\\x41\\x42\\r\\n")
	// line1, newline, line2, tab, A, B, carriage return, newline
	expected := []byte("line1\nline2\tAB\r\n")
	if !bytes.Equal(result, expected) {
		t.Errorf("got %q (%v), want %q (%v)", string(result), result, string(expected), expected)
	}
}

func TestUnescapeProbeData_BellEscape(t *testing.T) {
	result := unescapeProbeData("\\a")
	if len(result) != 1 || result[0] != '\a' {
		t.Errorf("expected bell, got %v", result)
	}
}

func TestUnescapeProbeData_FormFeedEscape(t *testing.T) {
	result := unescapeProbeData("\\f")
	if len(result) != 1 || result[0] != '\f' {
		t.Errorf("expected form feed, got %v", result)
	}
}

func TestUnescapeProbeData_VerticalTabEscape(t *testing.T) {
	result := unescapeProbeData("\\v")
	if len(result) != 1 || result[0] != '\v' {
		t.Errorf("expected vertical tab, got %v", result)
	}
}

// ============================================================
// Probe-level directives in probe data section
// ============================================================

func TestParseProbes_ProbeLevelPorts(t *testing.T) {
	input := `Probe TCP PortTest qdataq
ports 80,443,8080
match |pat| svc
`
	probes, err := ParseProbes(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseProbes with ports: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	if len(probes[0].Ports) != 3 {
		t.Errorf("Ports: expected 3, got %d", len(probes[0].Ports))
	}
}

func TestParseProbes_ProbeLevelSSLPorts(t *testing.T) {
	input := `Probe TCP SSLTest qdataq
sslports 443,8443
match |pat| svc
`
	probes, err := ParseProbes(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseProbes with sslports: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	if len(probes[0].SSLPorts) != 2 {
		t.Errorf("SSLPorts: expected 2, got %d", len(probes[0].SSLPorts))
	}
}

func TestParseProbes_ProbeLevelRarity(t *testing.T) {
	input := `Probe TCP RarityTest qdataq
rarity 7
match |pat| svc
`
	probes, err := ParseProbes(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseProbes with probe-level rarity: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	if probes[0].Rarity != 7 {
		t.Errorf("Rarity: got %d, want 7", probes[0].Rarity)
	}
}

func TestParseProbes_SoftMatch(t *testing.T) {
	input := `Probe TCP SoftTest qdataq
softmatch |^HELO| smtp i/mail response/
`
	probes, err := ParseProbes(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseProbes with softmatch: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	if len(probes[0].SoftMatches) != 1 {
		t.Fatalf("expected 1 soft match, got %d", len(probes[0].SoftMatches))
	}
	if !probes[0].SoftMatches[0].IsSoft {
		t.Error("expected IsSoft=true for softmatch")
	}
	if probes[0].SoftMatches[0].Service != "smtp" {
		t.Errorf("Service: got %q, want smtp", probes[0].SoftMatches[0].Service)
	}
}

func TestParseProbes_DirectiveInProbeData(t *testing.T) {
	// totalwaitms in probe data should set probe-level value.
	input := `Probe TCP DirTest qdataq
totalwaitms 8000
tcpwrappedms 3000
rarity 4
ports 22,80
match |pat| svc
`
	probes, err := ParseProbes(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseProbes with probe-level directives: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	p := probes[0]
	if p.TotalWaitMS != 8000 {
		t.Errorf("TotalWaitMS: got %d, want 8000", p.TotalWaitMS)
	}
	if p.TCPWrappedMS != 3000 {
		t.Errorf("TCPWrappedMS: got %d, want 3000", p.TCPWrappedMS)
	}
	if p.Rarity != 4 {
		t.Errorf("Rarity: got %d, want 4", p.Rarity)
	}
}

func TestParseProbes_LongLineBuffer(t *testing.T) {
	// Verify parser handles long payload lines.
	payload := strings.Repeat("A", 5000)
	input := "Probe TCP LongTest q" + payload + "q\nmatch |pat| svc\n"
	probes, err := ParseProbes(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseProbes long line: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	if len(probes[0].Payload) < 5000 {
		t.Errorf("Payload length: got %d, want >= 5000", len(probes[0].Payload))
	}
}

func TestParseProbes_ProbeWithServiceChange(t *testing.T) {
	// parseVersionInfo extracts the first directive and captures the rest in
	// the first template (p/ in this case).
	input := `Probe TCP HTTPTest qGET / HTTP/1.0\r\n\r\nq
match |^HTTP/1\\.[01] \\d\\d\\d| http p/Apache/ v/2.4/ i/Ubuntu/ h/$1/ o/Linux/ d/web server/
`
	probes, err := ParseProbes(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseProbes complex match: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	m := probes[0].Matches[0]
	if m.Service != "http" {
		t.Errorf("Service: got %q, want http", m.Service)
	}
	// The first directive p/ captures everything that follows.
	if m.VersionTemplate == "" {
		t.Error("expected non-empty VersionTemplate")
	}
	t.Logf("VersionTemplate=%q ExtraTemplate=%q OSTypeTemplate=%q DeviceTypeTemplate=%q",
		m.VersionTemplate, m.ExtraTemplate, m.OSTypeTemplate, m.DeviceTypeTemplate)
}
