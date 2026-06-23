package model

import (
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// =============================================================================
// 1. DefaultConfigs
// =============================================================================

func TestDefaultAliveConfig_ValidValues(t *testing.T) {
	cfg := DefaultAliveConfig()

	if len(cfg.Methods) == 0 {
		t.Error("expected non-empty Methods")
	}
	// Verify known methods
	validMethods := map[AliveMethod]bool{
		AliveICMP: true, AliveTCP: true, AliveUDP: true,
		AliveARP: true, AliveNDP: true, AliveSCTP: true,
	}
	for _, m := range cfg.Methods {
		if !validMethods[m] {
			t.Errorf("unexpected AliveMethod: %s", m)
		}
	}

	if cfg.ConcurrentHosts <= 0 {
		t.Errorf("ConcurrentHosts should be > 0, got %d", cfg.ConcurrentHosts)
	}
	if cfg.Timeout <= 0 {
		t.Errorf("Timeout should be > 0, got %v", cfg.Timeout)
	}
	if cfg.MaxRetries < 0 {
		t.Errorf("MaxRetries should be >= 0, got %d", cfg.MaxRetries)
	}
	if len(cfg.TCPPorts) == 0 {
		t.Error("TCPPorts should not be empty")
	}
	if len(cfg.UDPPorts) == 0 {
		t.Error("UDPPorts should not be empty")
	}
	if cfg.ConfidenceThreshold < 0 || cfg.ConfidenceThreshold > 100 {
		t.Errorf("ConfidenceThreshold should be 0-100, got %d", cfg.ConfidenceThreshold)
	}
}

func TestDefaultPortScanConfig_ValidValues(t *testing.T) {
	cfg := DefaultPortScanConfig()

	if cfg.ScanType == "" {
		t.Error("ScanType should not be empty")
	}
	if cfg.PortGroup == "" {
		t.Error("PortGroup should not be empty")
	}
	if cfg.ConcurrentPorts <= 0 {
		t.Errorf("ConcurrentPorts should be > 0, got %d", cfg.ConcurrentPorts)
	}
	if cfg.MaxPPS <= 0 {
		t.Errorf("MaxPPS should be > 0, got %d", cfg.MaxPPS)
	}
	if cfg.Timeout <= 0 {
		t.Errorf("Timeout should be > 0, got %v", cfg.Timeout)
	}
	if cfg.MaxRetries < 0 {
		t.Errorf("MaxRetries should be >= 0, got %d", cfg.MaxRetries)
	}
	if cfg.SegmentThreshold <= 0 {
		t.Errorf("SegmentThreshold should be > 0, got %d", cfg.SegmentThreshold)
	}
}

func TestDefaultFingerprintConfig_ValidValues(t *testing.T) {
	cfg := DefaultFingerprintConfig()

	if !cfg.EnableNmapProbes {
		t.Error("EnableNmapProbes should be true by default")
	}
	if cfg.Timeout <= 0 {
		t.Errorf("Timeout should be > 0, got %v", cfg.Timeout)
	}
}

func TestDefaultScanConfig_ValidValues(t *testing.T) {
	cfg := DefaultScanConfig()

	// Should contain sub-configs
	if cfg.AliveConfig.Timeout <= 0 {
		t.Error("AliveConfig.Timeout should be set")
	}
	if cfg.PortScanConfig.ScanType == "" {
		t.Error("PortScanConfig.ScanType should be set")
	}
	if cfg.Fingerprint.Timeout <= 0 {
		t.Error("Fingerprint.Timeout should be set")
	}
	if len(cfg.EnrichPlugins) == 0 {
		t.Error("EnrichPlugins should not be empty")
	}
	if cfg.OutputFormat == "" {
		t.Error("OutputFormat should not be empty")
	}
	if cfg.MaxConcurrency <= 0 {
		t.Errorf("MaxConcurrency should be > 0, got %d", cfg.MaxConcurrency)
	}
}

func TestDefaultAppConfig_ValidValues(t *testing.T) {
	cfg := DefaultAppConfig()

	if cfg.Theme == "" {
		t.Error("Theme should not be empty")
	}
	if cfg.Language == "" {
		t.Error("Language should not be empty")
	}
	if cfg.MaxConcurrency <= 0 {
		t.Errorf("MaxConcurrency should be > 0, got %d", cfg.MaxConcurrency)
	}
	if cfg.DefaultTimeout <= 0 {
		t.Errorf("DefaultTimeout should be > 0, got %v", cfg.DefaultTimeout)
	}
	if cfg.DefaultRetries < 0 {
		t.Errorf("DefaultRetries should be >= 0, got %d", cfg.DefaultRetries)
	}
	if cfg.AutoCleanDays <= 0 {
		t.Errorf("AutoCleanDays should be > 0, got %d", cfg.AutoCleanDays)
	}
	if cfg.LockTimeout <= 0 {
		t.Errorf("LockTimeout should be > 0, got %v", cfg.LockTimeout)
	}
	// LogConfig should be set
	if cfg.LogConfig.Level == "" {
		t.Error("LogConfig.Level should be set")
	}
}

func TestDefaultLogConfig_ValidValues(t *testing.T) {
	cfg := DefaultLogConfig()

	if cfg.Level == "" {
		t.Error("Level should not be empty")
	}
	if cfg.Output == "" {
		t.Error("Output should not be empty")
	}
	if cfg.MaxSizeMB <= 0 {
		t.Errorf("MaxSizeMB should be > 0, got %d", cfg.MaxSizeMB)
	}
	if cfg.MaxAgeDays <= 0 {
		t.Errorf("MaxAgeDays should be > 0, got %d", cfg.MaxAgeDays)
	}
}

// =============================================================================
// 2. PortGroups
// =============================================================================

func TestKnownPortGroups_HasExpectedGroups(t *testing.T) {
	expectedGroups := map[string]bool{
		"top20":    false,
		"top100":   false,
		"top1000":  false,
		"top5000":  false,
		"web":      false,
		"database": false,
		"remote":   false,
		"mail":     false,
		"windows":  false,
		"ot":       false,
		"all":      false,
	}

	for _, pg := range KnownPortGroups {
		if _, ok := expectedGroups[pg.Name]; ok {
			expectedGroups[pg.Name] = true
		}
	}

	for name, found := range expectedGroups {
		if !found {
			t.Errorf("expected port group '%s' not found in KnownPortGroups", name)
		}
	}
}

func TestKnownPortGroups_NonEmptyPorts(t *testing.T) {
	for _, pg := range KnownPortGroups {
		if len(pg.Ports) == 0 {
			t.Errorf("PortGroup '%s' has empty ports", pg.Name)
		}
		if pg.Description == "" {
			t.Errorf("PortGroup '%s' has empty description", pg.Name)
		}
		if pg.Name == "" {
			t.Error("PortGroup has empty name")
		}
	}
}

func TestKnownPortGroups_Top20_Exactly20(t *testing.T) {
	for _, pg := range KnownPortGroups {
		if pg.Name == "top20" {
			if len(pg.Ports) != 20 {
				t.Errorf("top20 should have exactly 20 ports, got %d", len(pg.Ports))
			}
			return
		}
	}
	t.Error("top20 port group not found")
}

func TestKnownPortGroups_All_65535Ports(t *testing.T) {
	for _, pg := range KnownPortGroups {
		if pg.Name == "all" {
			if len(pg.Ports) != 65535 {
				t.Errorf("all should have 65535 ports, got %d", len(pg.Ports))
			}
			// Verify first and last port
			if pg.Ports[0] != 1 {
				t.Errorf("first port should be 1, got %d", pg.Ports[0])
			}
			if pg.Ports[len(pg.Ports)-1] != 65535 {
				t.Errorf("last port should be 65535, got %d", pg.Ports[len(pg.Ports)-1])
			}
			return
		}
	}
	t.Error("all port group not found")
}

func TestKnownPortGroups_PortNumbersValid(t *testing.T) {
	for _, pg := range KnownPortGroups {
		for i, port := range pg.Ports {
			if port < 1 || port > 65535 {
				t.Errorf("PortGroup '%s' port[%d]=%d is out of range (1-65535)",
					pg.Name, i, port)
			}
		}
	}
}

func TestKnownPortGroups_Top100(t *testing.T) {
	for _, pg := range KnownPortGroups {
		if pg.Name == "top100" {
			if len(pg.Ports) < 100 {
				t.Errorf("top100 should have at least 100 ports, got %d", len(pg.Ports))
			}
			return
		}
	}
	t.Error("top100 port group not found")
}

func TestKnownPortGroups_Top1000(t *testing.T) {
	for _, pg := range KnownPortGroups {
		if pg.Name == "top1000" {
			if len(pg.Ports) < 500 {
				t.Errorf("top1000 should have at least 500 ports, got %d", len(pg.Ports))
			}
			return
		}
	}
	t.Error("top1000 port group not found")
}

func TestKnownPortGroups_Top5000(t *testing.T) {
	for _, pg := range KnownPortGroups {
		if pg.Name == "top5000" {
			if len(pg.Ports) < 4000 {
				t.Errorf("top5000 should have at least 4000 ports, got %d", len(pg.Ports))
			}
			return
		}
	}
	t.Error("top5000 port group not found")
}

func TestKnownPortGroups_NoDuplicatePorts_SimpleGroups(t *testing.T) {
	// Check simple hardcoded groups for duplicates (top1000/top5000 may have
	// intentional overlap from the composition of the port lists).
	simpleGroups := []string{"top20", "web", "database", "mail", "windows", "ot"}
	for _, pg := range KnownPortGroups {
		found := false
		for _, name := range simpleGroups {
			if pg.Name == name {
				found = true
				break
			}
		}
		if !found {
			continue
		}
		seen := make(map[int]bool)
		for _, port := range pg.Ports {
			if seen[port] {
				t.Errorf("PortGroup '%s' has duplicate port %d", pg.Name, port)
			}
			seen[port] = true
		}
	}
}

// =============================================================================
// 3. ScanConfig JSON round-trip
// =============================================================================

func TestScanConfig_JSON_RoundTrip_Defaults(t *testing.T) {
	original := DefaultScanConfig()

	data, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("Marshal() failed: %v", err)
	}

	var restored ScanConfig
	if err := json.Unmarshal(data, &restored); err != nil {
		t.Fatalf("Unmarshal() failed: %v", err)
	}

	// Verify key fields
	if restored.AliveConfig.ConcurrentHosts != original.AliveConfig.ConcurrentHosts {
		t.Error("AliveConfig.ConcurrentHosts mismatch")
	}
	if restored.AliveConfig.Timeout != original.AliveConfig.Timeout {
		t.Error("AliveConfig.Timeout mismatch")
	}
	if restored.PortScanConfig.ScanType != original.PortScanConfig.ScanType {
		t.Error("PortScanConfig.ScanType mismatch")
	}
	if restored.PortScanConfig.MaxPPS != original.PortScanConfig.MaxPPS {
		t.Error("PortScanConfig.MaxPPS mismatch")
	}
	if restored.PortScanConfig.Timeout != original.PortScanConfig.Timeout {
		t.Error("PortScanConfig.Timeout mismatch")
	}
	if restored.Fingerprint.Timeout != original.Fingerprint.Timeout {
		t.Error("Fingerprint.Timeout mismatch")
	}
	if restored.Fingerprint.EnableNmapProbes != original.Fingerprint.EnableNmapProbes {
		t.Error("Fingerprint.EnableNmapProbes mismatch")
	}
	if restored.OutputFormat != original.OutputFormat {
		t.Error("OutputFormat mismatch")
	}
	if restored.MaxConcurrency != original.MaxConcurrency {
		t.Error("MaxConcurrency mismatch")
	}
	if len(restored.EnrichPlugins) != len(original.EnrichPlugins) {
		t.Error("EnrichPlugins length mismatch")
	}
}

func TestScanConfig_JSON_RoundTrip_Custom(t *testing.T) {
	original := ScanConfig{
		Targets:        []string{"192.168.1.0/24", "10.0.0.1"},
		ExcludeTargets: []string{"192.168.1.1"},
		AliveConfig:    DefaultAliveConfig(),
		PortScanConfig: PortScanConfig{
			ScanType:        ScanTCPConnect,
			Ports:           []int{80, 443, 8080},
			PortGroup:       "web",
			ConcurrentPorts: 500,
			MaxPPS:          5000,
			Timeout:         5 * time.Second,
			MaxRetries:      2,
			RandomizePorts:  true,
		},
		Fingerprint:    DefaultFingerprintConfig(),
		EnrichPlugins:  []string{"reverse_dns", "http_banner"},
		OutputFormat:   FormatJSONL,
		OutputPath:     "/tmp/scan-output",
		MaxConcurrency: 500,
	}

	data, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("Marshal() failed: %v", err)
	}

	var restored ScanConfig
	if err := json.Unmarshal(data, &restored); err != nil {
		t.Fatalf("Unmarshal() failed: %v", err)
	}

	// Verify targets
	if len(restored.Targets) != 2 || restored.Targets[0] != "192.168.1.0/24" {
		t.Errorf("Targets mismatch: %v", restored.Targets)
	}
	if len(restored.ExcludeTargets) != 1 || restored.ExcludeTargets[0] != "192.168.1.1" {
		t.Errorf("ExcludeTargets mismatch: %v", restored.ExcludeTargets)
	}

	// Verify port scan config
	if restored.PortScanConfig.ScanType != ScanTCPConnect {
		t.Errorf("ScanType expected tcp_connect, got %s", restored.PortScanConfig.ScanType)
	}
	if len(restored.PortScanConfig.Ports) != 3 {
		t.Errorf("Ports length expected 3, got %d", len(restored.PortScanConfig.Ports))
	}
	if restored.PortScanConfig.PortGroup != "web" {
		t.Errorf("PortGroup expected 'web', got '%s'", restored.PortScanConfig.PortGroup)
	}
	if restored.PortScanConfig.MaxPPS != 5000 {
		t.Errorf("MaxPPS expected 5000, got %d", restored.PortScanConfig.MaxPPS)
	}
	if restored.PortScanConfig.Timeout != 5*time.Second {
		t.Errorf("Timeout expected 5s, got %v", restored.PortScanConfig.Timeout)
	}
	if !restored.PortScanConfig.RandomizePorts {
		t.Error("RandomizePorts should be true")
	}

	// Verify output config
	if restored.OutputFormat != FormatJSONL {
		t.Errorf("OutputFormat expected jsonl, got %s", restored.OutputFormat)
	}
	if restored.OutputPath != "/tmp/scan-output" {
		t.Errorf("OutputPath mismatch: '%s'", restored.OutputPath)
	}
	if restored.MaxConcurrency != 500 {
		t.Errorf("MaxConcurrency expected 500, got %d", restored.MaxConcurrency)
	}
}

func TestScanConfig_JSON_EmptySlices(t *testing.T) {
	cfg := ScanConfig{
		Targets:       nil,
		ExcludeTargets: nil,
		EnrichPlugins: nil,
		AliveConfig:   DefaultAliveConfig(),
		PortScanConfig: DefaultPortScanConfig(),
		Fingerprint:   DefaultFingerprintConfig(),
	}

	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("Marshal() failed: %v", err)
	}

	var restored ScanConfig
	if err := json.Unmarshal(data, &restored); err != nil {
		t.Fatalf("Unmarshal() failed: %v", err)
	}

	if restored.Targets != nil {
		t.Error("expected nil Targets after round-trip")
	}
}

// =============================================================================
// 4. Constants
// =============================================================================

func TestScanTypeConstants(t *testing.T) {
	scanTypes := []ScanType{
		ScanTCPConnect, ScanTCPSYN, ScanTCPACK, ScanTCPNull, ScanTCPFIN,
		ScanTCPXmas, ScanTCPWindow, ScanTCPMaimon, ScanUDP, ScanSCTPINIT,
	}
	for _, st := range scanTypes {
		if st == "" {
			t.Error("ScanType constant has empty value")
		}
	}
}

func TestAliveMethodConstants(t *testing.T) {
	methods := []AliveMethod{
		AliveICMP, AliveTCP, AliveUDP, AliveARP, AliveNDP, AliveSCTP,
	}
	for _, m := range methods {
		if m == "" {
			t.Error("AliveMethod constant has empty value")
		}
	}
}

func TestPortStateConstants(t *testing.T) {
	states := []PortState{
		PortOpen, PortClosed, PortFiltered, PortOpenFiltered, PortUnfiltered,
	}
	for _, s := range states {
		if s == "" {
			t.Error("PortState constant has empty value")
		}
	}
}

func TestOutputFormatConstants(t *testing.T) {
	formats := []OutputFormat{
		FormatCSV, FormatJSON, FormatJSONL, FormatExcel, FormatHTML, FormatPDF, FormatTable,
	}
	for _, f := range formats {
		if f == "" {
			t.Error("OutputFormat constant has empty value")
		}
	}
}

func TestSessionStatusConstants(t *testing.T) {
	statuses := []SessionStatus{
		SessionRunning, SessionPaused, SessionCompleted, SessionStopped, SessionError,
	}
	for _, s := range statuses {
		if s == "" {
			t.Error("SessionStatus constant has empty value")
		}
	}
}

func TestRiskLevelConstants(t *testing.T) {
	levels := []RiskLevel{
		RiskCritical, RiskHigh, RiskMedium, RiskLow, RiskNone,
	}
	for _, l := range levels {
		if l == "" {
			t.Error("RiskLevel constant has empty value")
		}
	}
}

func TestLogLevelConstants(t *testing.T) {
	levels := []LogLevel{
		LogDebug, LogInfo, LogWarn, LogError,
	}
	for _, l := range levels {
		if l == "" {
			t.Error("LogLevel constant has empty value")
		}
	}
}

// =============================================================================
// 5. Struct field access
// =============================================================================

func TestScanSession_FieldAccess(t *testing.T) {
	now := time.Now()
	session := ScanSession{
		ID:           "session-001",
		Name:         "Test Session",
		StartTime:    now,
		EndTime:      now.Add(1 * time.Hour),
		Duration:     1 * time.Hour,
		TotalTargets: 256,
		AliveHosts:   120,
		ScannedPorts: 5000,
		OpenPorts:    45,
		IsBaseline:   true,
		Status:       SessionCompleted,
		Tags:         []string{"production", "audit"},
		Hosts: []HostInfo{
			{
				IP:         netip.MustParseAddr("192.168.1.1"),
				Hostname:   "server1",
				AliveMethods: []string{"icmp", "tcp"},
				Confidence: 90,
				FirstSeen:  now,
				LastSeen:   now,
				Latency:    2 * time.Millisecond,
			},
		},
		Ports: []PortResult{
			{
				IP:       netip.MustParseAddr("192.168.1.1"),
				Port:     80,
				Protocol: "tcp",
				State:    PortOpen,
				Service:  "http",
				ScanType: ScanTCPConnect,
				Latency:  1 * time.Millisecond,
				Timestamp: now,
			},
		},
	}

	if session.ID != "session-001" {
		t.Errorf("ID: expected 'session-001', got '%s'", session.ID)
	}
	if session.Name != "Test Session" {
		t.Errorf("Name: expected 'Test Session', got '%s'", session.Name)
	}
	if session.TotalTargets != 256 {
		t.Errorf("TotalTargets: expected 256, got %d", session.TotalTargets)
	}
	if session.AliveHosts != 120 {
		t.Errorf("AliveHosts: expected 120, got %d", session.AliveHosts)
	}
	if session.ScannedPorts != 5000 {
		t.Errorf("ScannedPorts: expected 5000, got %d", session.ScannedPorts)
	}
	if session.OpenPorts != 45 {
		t.Errorf("OpenPorts: expected 45, got %d", session.OpenPorts)
	}
	if !session.IsBaseline {
		t.Error("IsBaseline should be true")
	}
	if session.Status != SessionCompleted {
		t.Errorf("Status: expected '%s', got '%s'", SessionCompleted, session.Status)
	}
	if len(session.Tags) != 2 {
		t.Errorf("Tags length: expected 2, got %d", len(session.Tags))
	}
	if len(session.Hosts) != 1 {
		t.Errorf("Hosts length: expected 1, got %d", len(session.Hosts))
	}
	if len(session.Ports) != 1 {
		t.Errorf("Ports length: expected 1, got %d", len(session.Ports))
	}
	if session.Duration != 1*time.Hour {
		t.Errorf("Duration: expected 1h, got %v", session.Duration)
	}
}

func TestHostInfo_FieldAccess(t *testing.T) {
	ip := netip.MustParseAddr("10.0.0.1")
	mac, _ := net.ParseMAC("00:11:22:33:44:55")
	now := time.Now()

	host := HostInfo{
		IP:              ip,
		MAC:             mac,
		MACVendor:       "Intel",
		Hostname:        "webserver",
		FQDN:            "webserver.example.com",
		NetBIOSName:     "WEBSERVER",
		Workgroup:       "WORKGROUP",
		Domain:          "example.com",
		MDNSName:        "webserver.local",
		MDNSServices:    []string{"_http._tcp", "_ssh._tcp"},
		OSName:          "Ubuntu",
		OSVersion:       "22.04",
		DeviceType:      "server",
		DeviceModel:     "Dell PowerEdge",
		TTL:             64,
		Latency:         1 * time.Millisecond,
		AliveMethods:    []string{"icmp", "tcp", "arp"},
		Confidence:      95,
		FirstSeen:       now,
		LastSeen:        now,
		Tags:            []string{"production", "web"},
		ColorTag:        "#ff0000",
		HTTPTitle:       "Welcome",
		HTTPServer:      "nginx/1.18.0",
		SSHBanner:       "OpenSSH_8.9p1",
		HopCount:        3,
	}

	if host.IP != ip {
		t.Errorf("IP mismatch: expected %s, got %s", ip, host.IP)
	}
	if host.MAC.String() != mac.String() {
		t.Errorf("MAC mismatch: expected %s, got %s", mac, host.MAC)
	}
	if host.MACVendor != "Intel" {
		t.Errorf("MACVendor: expected 'Intel', got '%s'", host.MACVendor)
	}
	if host.Hostname != "webserver" {
		t.Errorf("Hostname: expected 'webserver', got '%s'", host.Hostname)
	}
	if host.FQDN != "webserver.example.com" {
		t.Errorf("FQDN: expected 'webserver.example.com', got '%s'", host.FQDN)
	}
	if host.NetBIOSName != "WEBSERVER" {
		t.Errorf("NetBIOSName: expected 'WEBSERVER', got '%s'", host.NetBIOSName)
	}
	if host.Workgroup != "WORKGROUP" {
		t.Errorf("Workgroup: expected 'WORKGROUP', got '%s'", host.Workgroup)
	}
	if host.Domain != "example.com" {
		t.Errorf("Domain: expected 'example.com', got '%s'", host.Domain)
	}
	if host.OSName != "Ubuntu" {
		t.Errorf("OSName: expected 'Ubuntu', got '%s'", host.OSName)
	}
	if host.OSVersion != "22.04" {
		t.Errorf("OSVersion: expected '22.04', got '%s'", host.OSVersion)
	}
	if host.DeviceType != "server" {
		t.Errorf("DeviceType: expected 'server', got '%s'", host.DeviceType)
	}
	if host.TTL != 64 {
		t.Errorf("TTL: expected 64, got %d", host.TTL)
	}
	if host.Confidence != 95 {
		t.Errorf("Confidence: expected 95, got %d", host.Confidence)
	}
	if len(host.AliveMethods) != 3 {
		t.Errorf("AliveMethods length: expected 3, got %d", len(host.AliveMethods))
	}
	if host.HTTPTitle != "Welcome" {
		t.Errorf("HTTPTitle: expected 'Welcome', got '%s'", host.HTTPTitle)
	}
	if host.HTTPServer != "nginx/1.18.0" {
		t.Errorf("HTTPServer: expected 'nginx/1.18.0', got '%s'", host.HTTPServer)
	}
	if host.SSHBanner != "OpenSSH_8.9p1" {
		t.Errorf("SSHBanner: expected 'OpenSSH_8.9p1', got '%s'", host.SSHBanner)
	}
	if host.HopCount != 3 {
		t.Errorf("HopCount: expected 3, got %d", host.HopCount)
	}
	if host.ColorTag != "#ff0000" {
		t.Errorf("ColorTag: expected '#ff0000', got '%s'", host.ColorTag)
	}
	if len(host.MDNSServices) != 2 {
		t.Errorf("MDNSServices length: expected 2, got %d", len(host.MDNSServices))
	}
	if len(host.Tags) != 2 {
		t.Errorf("Tags length: expected 2, got %d", len(host.Tags))
	}
	if host.Latency != 1*time.Millisecond {
		t.Errorf("Latency: expected 1ms, got %v", host.Latency)
	}
}

func TestPortResult_FieldAccess(t *testing.T) {
	ip := netip.MustParseAddr("192.168.1.100")
	now := time.Now()

	result := PortResult{
		IP:            ip,
		Port:          443,
		Protocol:      "tcp",
		State:         PortOpen,
		Service:       "https",
		Application:   "nginx",
		Version:       "1.18.0",
		ExtraInfo:     "Ubuntu",
		Hostname:      "secure.example.com",
		OSType:        "Linux",
		DeviceType:    "server",
		ScanType:      ScanTCPSYN,
		Latency:       2 * time.Millisecond,
		FingerprintConfidence: 85,
		TLSEnabled:    true,
		TLSVersions:   []string{"TLSv1.2", "TLSv1.3"},
		CipherSuites:  []string{"TLS_AES_256_GCM_SHA384"},
		HTTPStatus:    200,
		HTTPTitle:     "Secure Site",
		HTTPServer:    "nginx/1.18.0",
		RiskLevel:     RiskLow,
		Timestamp:     now,
	}

	if result.IP != ip {
		t.Errorf("IP mismatch: expected %s, got %s", ip, result.IP)
	}
	if result.Port != 443 {
		t.Errorf("Port: expected 443, got %d", result.Port)
	}
	if result.Protocol != "tcp" {
		t.Errorf("Protocol: expected 'tcp', got '%s'", result.Protocol)
	}
	if result.State != PortOpen {
		t.Errorf("State: expected 'open', got '%s'", result.State)
	}
	if result.Service != "https" {
		t.Errorf("Service: expected 'https', got '%s'", result.Service)
	}
	if result.Application != "nginx" {
		t.Errorf("Application: expected 'nginx', got '%s'", result.Application)
	}
	if result.Version != "1.18.0" {
		t.Errorf("Version: expected '1.18.0', got '%s'", result.Version)
	}
	if result.ExtraInfo != "Ubuntu" {
		t.Errorf("ExtraInfo: expected 'Ubuntu', got '%s'", result.ExtraInfo)
	}
	if result.Hostname != "secure.example.com" {
		t.Errorf("Hostname: expected 'secure.example.com', got '%s'", result.Hostname)
	}
	if result.OSType != "Linux" {
		t.Errorf("OSType: expected 'Linux', got '%s'", result.OSType)
	}
	if result.DeviceType != "server" {
		t.Errorf("DeviceType: expected 'server', got '%s'", result.DeviceType)
	}
	if result.ScanType != ScanTCPSYN {
		t.Errorf("ScanType: expected 'tcp_syn', got '%s'", result.ScanType)
	}
	if !result.TLSEnabled {
		t.Error("TLSEnabled should be true")
	}
	if result.HTTPStatus != 200 {
		t.Errorf("HTTPStatus: expected 200, got %d", result.HTTPStatus)
	}
	if result.HTTPTitle != "Secure Site" {
		t.Errorf("HTTPTitle: expected 'Secure Site', got '%s'", result.HTTPTitle)
	}
	if result.HTTPServer != "nginx/1.18.0" {
		t.Errorf("HTTPServer: expected 'nginx/1.18.0', got '%s'", result.HTTPServer)
	}
	if result.RiskLevel != RiskLow {
		t.Errorf("RiskLevel: expected 'low', got '%s'", result.RiskLevel)
	}
	if len(result.TLSVersions) != 2 {
		t.Errorf("TLSVersions length: expected 2, got %d", len(result.TLSVersions))
	}
	if len(result.CipherSuites) != 1 {
		t.Errorf("CipherSuites length: expected 1, got %d", len(result.CipherSuites))
	}
	if result.FingerprintConfidence != 85 {
		t.Errorf("FingerprintConfidence: expected 85, got %d", result.FingerprintConfidence)
	}
	if result.Latency != 2*time.Millisecond {
		t.Errorf("Latency: expected 2ms, got %v", result.Latency)
	}
}

func TestScanProfile_FieldAccess(t *testing.T) {
	now := time.Now()
	profile := ScanProfile{
		Name:        "My Profile",
		Description: "A test scan profile",
		Config:      DefaultScanConfig(),
		CreatedAt:   now,
		UpdatedAt:   now.Add(10 * time.Minute),
	}

	if profile.Name != "My Profile" {
		t.Errorf("Name: expected 'My Profile', got '%s'", profile.Name)
	}
	if profile.Description != "A test scan profile" {
		t.Errorf("Description mismatch: '%s'", profile.Description)
	}
	if profile.Config.OutputFormat != FormatJSON {
		t.Errorf("Config.OutputFormat: expected 'json', got '%s'", profile.Config.OutputFormat)
	}
	if !profile.CreatedAt.Equal(now) {
		t.Errorf("CreatedAt mismatch")
	}
}

func TestAliveResult_FieldAccess(t *testing.T) {
	ip := netip.MustParseAddr("10.0.0.5")
	mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	now := time.Now()

	result := AliveResult{
		IP:         ip,
		MAC:        mac,
		MACVendor:  "Cisco",
		Hostname:   "router1",
		Alive:      true,
		Confidence: 100,
		Latency:    3 * time.Millisecond,
		TTL:        64,
		Methods:    []string{"icmp", "arp"},
		Timestamp:  now,
	}

	if result.IP != ip {
		t.Errorf("IP mismatch: expected %s, got %s", ip, result.IP)
	}
	if result.MAC.String() != mac.String() {
		t.Errorf("MAC mismatch: expected %s, got %s", mac, result.MAC)
	}
	if result.MACVendor != "Cisco" {
		t.Errorf("MACVendor: expected 'Cisco', got '%s'", result.MACVendor)
	}
	if result.Hostname != "router1" {
		t.Errorf("Hostname: expected 'router1', got '%s'", result.Hostname)
	}
	if !result.Alive {
		t.Error("Alive should be true")
	}
	if result.Confidence != 100 {
		t.Errorf("Confidence: expected 100, got %d", result.Confidence)
	}
	if result.Latency != 3*time.Millisecond {
		t.Errorf("Latency: expected 3ms, got %v", result.Latency)
	}
	if result.TTL != 64 {
		t.Errorf("TTL: expected 64, got %d", result.TTL)
	}
	if len(result.Methods) != 2 {
		t.Errorf("Methods length: expected 2, got %d", len(result.Methods))
	}
}

func TestTLSCertInfo_FieldAccess(t *testing.T) {
	notBefore := time.Now().Add(-30 * 24 * time.Hour)
	notAfter := time.Now().Add(335 * 24 * time.Hour)

	cert := TLSCertInfo{
		Subject:            "CN=example.com",
		Issuer:             "CN=Let's Encrypt",
		NotBefore:          notBefore,
		NotAfter:           notAfter,
		SANs:               []string{"example.com", "*.example.com"},
		PublicKeyAlgorithm: "RSA",
		KeySize:            2048,
		SignatureAlgorithm: "SHA256-RSA",
		SHA1Fingerprint:    "ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01",
		SHA256Fingerprint:  "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
		IsSelfSigned:       false,
		IsExpired:          false,
		IsWeakKey:          false,
	}

	if cert.Subject != "CN=example.com" {
		t.Errorf("Subject mismatch: '%s'", cert.Subject)
	}
	if cert.Issuer != "CN=Let's Encrypt" {
		t.Errorf("Issuer mismatch: '%s'", cert.Issuer)
	}
	if cert.PublicKeyAlgorithm != "RSA" {
		t.Errorf("PublicKeyAlgorithm: expected 'RSA', got '%s'", cert.PublicKeyAlgorithm)
	}
	if cert.KeySize != 2048 {
		t.Errorf("KeySize: expected 2048, got %d", cert.KeySize)
	}
	if cert.SignatureAlgorithm != "SHA256-RSA" {
		t.Errorf("SignatureAlgorithm mismatch: '%s'", cert.SignatureAlgorithm)
	}
	if len(cert.SANs) != 2 {
		t.Errorf("SANs length: expected 2, got %d", len(cert.SANs))
	}
	if cert.IsSelfSigned {
		t.Error("IsSelfSigned should be false")
	}
	if cert.IsExpired {
		t.Error("IsExpired should be false")
	}
	if cert.IsWeakKey {
		t.Error("IsWeakKey should be false")
	}
}

func TestSSHAlgorithms_FieldAccess(t *testing.T) {
	algs := SSHAlgorithms{
		HostKey: []string{"ssh-ed25519", "rsa-sha2-256"},
		KEX:     []string{"curve25519-sha256", "diffie-hellman-group14-sha256"},
		Cipher:  []string{"aes256-gcm@openssh.com", "aes128-ctr"},
		MAC:     []string{"hmac-sha2-256", "hmac-sha2-512"},
	}

	if len(algs.HostKey) != 2 {
		t.Errorf("HostKey length: expected 2, got %d", len(algs.HostKey))
	}
	if len(algs.KEX) != 2 {
		t.Errorf("KEX length: expected 2, got %d", len(algs.KEX))
	}
	if len(algs.Cipher) != 2 {
		t.Errorf("Cipher length: expected 2, got %d", len(algs.Cipher))
	}
	if len(algs.MAC) != 2 {
		t.Errorf("MAC length: expected 2, got %d", len(algs.MAC))
	}
}

func TestDBServiceInfo_FieldAccess(t *testing.T) {
	db := DBServiceInfo{
		DBType:       "mysql",
		Version:      "8.0.35",
		AuthRequired: true,
		AuthMethod:   "password",
		TLSSupported: true,
		ExtraInfo:    "protocol_version=10",
	}

	if db.DBType != "mysql" {
		t.Errorf("DBType: expected 'mysql', got '%s'", db.DBType)
	}
	if db.Version != "8.0.35" {
		t.Errorf("Version: expected '8.0.35', got '%s'", db.Version)
	}
	if !db.AuthRequired {
		t.Error("AuthRequired should be true")
	}
	if db.AuthMethod != "password" {
		t.Errorf("AuthMethod: expected 'password', got '%s'", db.AuthMethod)
	}
	if !db.TLSSupported {
		t.Error("TLSSupported should be true")
	}
	if db.ExtraInfo != "protocol_version=10" {
		t.Errorf("ExtraInfo mismatch: '%s'", db.ExtraInfo)
	}
}

func TestCVEReference_FieldAccess(t *testing.T) {
	cve := CVEReference{
		CVEID:       "CVE-2021-44228",
		Description: "Log4Shell - Remote code execution in Log4j",
		CVSSScore:   10.0,
		Severity:    RiskCritical,
		CPE:         "cpe:2.3:a:apache:log4j:2.14.1",
	}

	if cve.CVEID != "CVE-2021-44228" {
		t.Errorf("CVEID mismatch: '%s'", cve.CVEID)
	}
	if !strings.Contains(cve.Description, "Log4Shell") {
		t.Errorf("Description should contain 'Log4Shell': '%s'", cve.Description)
	}
	if cve.CVSSScore != 10.0 {
		t.Errorf("CVSSScore: expected 10.0, got %f", cve.CVSSScore)
	}
	if cve.Severity != RiskCritical {
		t.Errorf("Severity: expected 'critical', got '%s'", cve.Severity)
	}
	if cve.CPE == "" {
		t.Error("CPE should not be empty")
	}
}

// =============================================================================
// 6. Deep-config checks
// =============================================================================

func TestDefaultScanConfig_ContainsValidDefaults(t *testing.T) {
	cfg := DefaultScanConfig()

	// AliveConfig methods should include common methods
	hasICMP := false
	hasTCP := false
	for _, m := range cfg.AliveConfig.Methods {
		if m == AliveICMP {
			hasICMP = true
		}
		if m == AliveTCP {
			hasTCP = true
		}
	}
	if !hasICMP || !hasTCP {
		t.Error("DefaultAliveConfig should include ICMP and TCP methods")
	}

	// PortScanConfig should use a known port group
	knownGroup := false
	for _, pg := range KnownPortGroups {
		if pg.Name == cfg.PortScanConfig.PortGroup {
			knownGroup = true
			break
		}
	}
	if !knownGroup {
		t.Errorf("PortGroup '%s' not found in KnownPortGroups", cfg.PortScanConfig.PortGroup)
	}

	// OutputFormat should be a valid format
	validFormats := map[OutputFormat]bool{
		FormatCSV: true, FormatJSON: true, FormatJSONL: true,
		FormatExcel: true, FormatHTML: true, FormatPDF: true, FormatTable: true,
	}
	if !validFormats[cfg.OutputFormat] {
		t.Errorf("OutputFormat '%s' is not a valid format", cfg.OutputFormat)
	}
}

// =============================================================================
// 7. Common variables
// =============================================================================

func TestCommonSNMPCommunities(t *testing.T) {
	if len(CommonSNMPCommunities) == 0 {
		t.Error("CommonSNMPCommunities should not be empty")
	}
	// "public" and "private" should be present
	hasPublic := false
	hasPrivate := false
	for _, c := range CommonSNMPCommunities {
		if c == "public" {
			hasPublic = true
		}
		if c == "private" {
			hasPrivate = true
		}
	}
	if !hasPublic {
		t.Error("CommonSNMPCommunities should include 'public'")
	}
	if !hasPrivate {
		t.Error("CommonSNMPCommunities should include 'private'")
	}
}

func TestServicesNeedingAuthCheck(t *testing.T) {
	if len(ServicesNeedingAuthCheck) == 0 {
		t.Error("ServicesNeedingAuthCheck should not be empty")
	}

	// Verify known services
	expected := map[int]string{
		21:    "FTP",
		22:    "SSH",
		23:    "Telnet",
		3306:  "MySQL",
		6379:  "Redis",
		1433:  "MSSQL",
		27017: "MongoDB",
		5432:  "PostgreSQL",
		1521:  "Oracle",
		9200:  "Elasticsearch",
		11211: "Memcached",
	}
	for port, name := range expected {
		actual, ok := ServicesNeedingAuthCheck[port]
		if !ok {
			t.Errorf("ServicesNeedingAuthCheck missing port %d (%s)", port, name)
		}
		if actual != name {
			t.Errorf("ServicesNeedingAuthCheck[%d]: expected '%s', got '%s'", port, name, actual)
		}
	}

	// All ports should be valid
	for port := range ServicesNeedingAuthCheck {
		if port < 1 || port > 65535 {
			t.Errorf("ServicesNeedingAuthCheck has invalid port %d", port)
		}
	}
}
