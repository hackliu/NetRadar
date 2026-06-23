// Package model defines all shared data types used across the scantool application.
// These types represent scan configurations, results, sessions, and host information
// collected during network discovery and port scanning operations.
package model

import (
	"net"
	"net/netip"
	"time"
)

// ScanType enumerates the available port scanning techniques.
type ScanType string

const (
	ScanTCPConnect ScanType = "tcp_connect"
	ScanTCPSYN     ScanType = "tcp_syn"
	ScanTCPACK     ScanType = "tcp_ack"
	ScanTCPNull    ScanType = "tcp_null"
	ScanTCPFIN     ScanType = "tcp_fin"
	ScanTCPXmas    ScanType = "tcp_xmas"
	ScanTCPWindow  ScanType = "tcp_window"
	ScanTCPMaimon  ScanType = "tcp_maimon"
	ScanUDP        ScanType = "udp"
	ScanSCTPINIT   ScanType = "sctp_init"
)

// AliveMethod enumerates host discovery techniques.
type AliveMethod string

const (
	AliveICMP AliveMethod = "icmp"
	AliveTCP  AliveMethod = "tcp"
	AliveUDP  AliveMethod = "udp"
	AliveARP  AliveMethod = "arp"
	AliveNDP  AliveMethod = "ndp"
	AliveSCTP AliveMethod = "sctp"
)

// PortState represents the state of a scanned port.
type PortState string

const (
	PortOpen         PortState = "open"
	PortClosed       PortState = "closed"
	PortFiltered     PortState = "filtered"
	PortOpenFiltered PortState = "open|filtered"
	PortUnfiltered   PortState = "unfiltered"
)

// OutputFormat enumerates export formats.
type OutputFormat string

const (
	FormatCSV  OutputFormat = "csv"
	FormatJSON OutputFormat = "json"
	FormatJSONL OutputFormat = "jsonl"
	FormatExcel OutputFormat = "excel"
	FormatHTML OutputFormat = "html"
	FormatPDF  OutputFormat = "pdf"
	FormatTable OutputFormat = "table"
)

// RiskLevel represents the severity of a vulnerability finding.
type RiskLevel string

const (
	RiskCritical RiskLevel = "critical"
	RiskHigh     RiskLevel = "high"
	RiskMedium   RiskLevel = "medium"
	RiskLow      RiskLevel = "low"
	RiskNone     RiskLevel = "none"
)

// AliveConfig holds parameters for host alive detection.
type AliveConfig struct {
	Methods        []AliveMethod `json:"methods"`
	ConcurrentHosts int          `json:"concurrent_hosts"`
	Timeout        time.Duration `json:"timeout"`
	MaxRetries     int           `json:"max_retries"`
	TCPPorts       []int         `json:"tcp_ports"`
	UDPPorts       []int         `json:"udp_ports"`
	EnableTTLAnalysis bool       `json:"enable_ttl_analysis"`
	PacketInterval time.Duration `json:"packet_interval"`
	SourceInterface string       `json:"source_interface"`
	SourceIP       string        `json:"source_ip"`
	ConfidenceThreshold int      `json:"confidence_threshold"`
	HybridMode     bool          `json:"hybrid_mode"`
}

// DefaultAliveConfig returns a sensible default configuration for alive detection.
func DefaultAliveConfig() AliveConfig {
	return AliveConfig{
		Methods:        []AliveMethod{AliveICMP, AliveTCP, AliveARP},
		ConcurrentHosts: 100,
		Timeout:        2 * time.Second,
		MaxRetries:     2,
		TCPPorts:       []int{80, 443, 445, 22, 3389, 8080, 135},
		UDPPorts:       []int{53, 161, 123, 137},
		EnableTTLAnalysis: true,
		PacketInterval: 0,
		SourceInterface: "",
		SourceIP:       "",
		ConfidenceThreshold: 50,
		HybridMode:     true,
	}
}

// PortScanConfig holds parameters for port scanning.
type PortScanConfig struct {
	ScanType          ScanType      `json:"scan_type"`
	Ports             []int         `json:"ports"`
	PortGroup         string        `json:"port_group"`
	ConcurrentPorts   int           `json:"concurrent_ports"`
	MaxPPS            int           `json:"max_pps"`
	Timeout           time.Duration `json:"timeout"`
	MaxRetries        int           `json:"max_retries"`
	AdaptiveBackoff   bool          `json:"adaptive_backoff"`
	SourceInterface   string        `json:"source_interface"`
	SourceIP          string        `json:"source_ip"`
	RandomizePorts    bool          `json:"randomize_ports"`
	FragmentPackets   bool          `json:"fragment_packets"`
	EnableWarmup      bool          `json:"enable_warmup"`
	SegmentThreshold  int           `json:"segment_threshold"`
}

// DefaultPortScanConfig returns a sensible default configuration for port scanning.
func DefaultPortScanConfig() PortScanConfig {
	return PortScanConfig{
		ScanType:        ScanTCPSYN,
		PortGroup:       "top1000",
		ConcurrentPorts: 1000,
		MaxPPS:          10000,
		Timeout:         3 * time.Second,
		MaxRetries:      1,
		AdaptiveBackoff: true,
		SourceInterface: "",
		SourceIP:        "",
		RandomizePorts:  false,
		FragmentPackets: false,
		EnableWarmup:    true,
		SegmentThreshold: 1000,
	}
}

// FingerprintConfig holds parameters for service fingerprinting.
type FingerprintConfig struct {
	EnableNmapProbes    bool     `json:"enable_nmap_probes"`
	EnableRecog         bool     `json:"enable_recog"`
	CustomProbeFiles    []string `json:"custom_probe_files"`
	DebugMode           bool     `json:"debug_mode"`
	TLSAnalysis         bool     `json:"tls_analysis"`
	EnumerateCipherSuites bool   `json:"enumerate_cipher_suites"`
	Timeout             time.Duration `json:"timeout"`
}

// DefaultFingerprintConfig returns a sensible default configuration for fingerprinting.
func DefaultFingerprintConfig() FingerprintConfig {
	return FingerprintConfig{
		EnableNmapProbes:     true,
		EnableRecog:          false,
		CustomProbeFiles:     nil,
		DebugMode:            false,
		TLSAnalysis:          true,
		EnumerateCipherSuites: false,
		Timeout:              5 * time.Second,
	}
}

// ScanConfig is the top-level configuration for a complete scan operation.
type ScanConfig struct {
	Targets        []string          `json:"targets"`
	ExcludeTargets []string          `json:"exclude_targets"`
	AliveConfig    AliveConfig       `json:"alive_config"`
	PortScanConfig PortScanConfig    `json:"port_scan_config"`
	Fingerprint    FingerprintConfig `json:"fingerprint"`
	EnrichPlugins  []string          `json:"enrich_plugins"`
	OutputFormat   OutputFormat      `json:"output_format"`
	OutputPath     string            `json:"output_path"`
	MaxConcurrency int               `json:"max_concurrency"`
}

// DefaultScanConfig returns a complete default scan configuration.
func DefaultScanConfig() ScanConfig {
	return ScanConfig{
		AliveConfig:    DefaultAliveConfig(),
		PortScanConfig: DefaultPortScanConfig(),
		Fingerprint:    DefaultFingerprintConfig(),
		EnrichPlugins:  []string{"arp_lookup", "reverse_dns", "netbios", "mdns", "http_banner", "ssh_banner"},
		OutputFormat:   FormatJSON,
		OutputPath:     "",
		MaxConcurrency: 1000,
	}
}

// ScanProfile represents a named saved scan configuration.
type ScanProfile struct {
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Config      ScanConfig `json:"config"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// AliveResult holds the result of a single host alive probe.
type AliveResult struct {
	IP         netip.Addr       `json:"ip"`
	MAC        net.HardwareAddr `json:"mac,omitempty"`
	MACVendor  string           `json:"mac_vendor,omitempty"`
	Hostname   string           `json:"hostname,omitempty"`
	Alive      bool             `json:"alive"`
	Confidence int              `json:"confidence"`
	Latency    time.Duration    `json:"latency"`
	TTL        uint8            `json:"ttl"`
	HopLimit   uint8            `json:"hop_limit,omitempty"`
	Methods    []string         `json:"methods"`
	Timestamp  time.Time        `json:"timestamp"`
}

// HostInfo contains enriched information about a discovered host.
type HostInfo struct {
	IP              netip.Addr       `json:"ip"`
	MAC             net.HardwareAddr `json:"mac,omitempty"`
	MACVendor       string           `json:"mac_vendor,omitempty"`
	Hostname        string           `json:"hostname,omitempty"`
	FQDN            string           `json:"fqdn,omitempty"`
	NetBIOSName     string           `json:"netbios_name,omitempty"`
	Workgroup       string           `json:"workgroup,omitempty"`
	Domain          string           `json:"domain,omitempty"`
	MDNSName        string           `json:"mdns_name,omitempty"`
	MDNSServices    []string         `json:"mdns_services,omitempty"`
	OSName          string           `json:"os_name,omitempty"`
	OSVersion       string           `json:"os_version,omitempty"`
	DeviceType      string           `json:"device_type,omitempty"`
	DeviceModel     string           `json:"device_model,omitempty"`
	TTL             uint8            `json:"ttl,omitempty"`
	HopLimit        uint8            `json:"hop_limit,omitempty"`
	Latency         time.Duration    `json:"latency"`
	AliveMethods    []string         `json:"alive_methods"`
	Confidence      int              `json:"confidence"`
	FirstSeen       time.Time        `json:"first_seen"`
	LastSeen        time.Time        `json:"last_seen"`
	Tags            []string         `json:"tags,omitempty"`
	ColorTag        string           `json:"color_tag,omitempty"`
	RawBanners      map[string]string `json:"raw_banners,omitempty"`
	SNMPSysDescr    string           `json:"snmp_sysdescr,omitempty"`
	SNMPSysName     string           `json:"snmp_sysname,omitempty"`
	SNMPSysObjectID string           `json:"snmp_sysobjectid,omitempty"`
	HTTPTitle       string           `json:"http_title,omitempty"`
	HTTPServer      string           `json:"http_server,omitempty"`
	FaviconHash     string           `json:"favicon_hash,omitempty"`
	SSHBanner       string           `json:"ssh_banner,omitempty"`
	FTPBanner       string           `json:"ftp_banner,omitempty"`
	SMTPBanner      string           `json:"smtp_banner,omitempty"`
	HopCount        int              `json:"hop_count,omitempty"`
}

// PortResult holds the result of a single port scan.
type PortResult struct {
	IP            netip.Addr    `json:"ip"`
	Port          int           `json:"port"`
	Protocol      string        `json:"protocol"`
	State         PortState     `json:"state"`
	Service       string        `json:"service,omitempty"`
	Application   string        `json:"application,omitempty"`
	Version       string        `json:"version,omitempty"`
	ExtraInfo     string        `json:"extra_info,omitempty"`
	Hostname      string        `json:"hostname,omitempty"`
	OSType        string        `json:"os_type,omitempty"`
	DeviceType    string        `json:"device_type,omitempty"`
	ScanType      ScanType      `json:"scan_type"`
	Latency       time.Duration `json:"latency"`
	FingerprintConfidence int   `json:"fingerprint_confidence"`
	TLSEnabled    bool          `json:"tls_enabled"`
	TLSCert       *TLSCertInfo  `json:"tls_cert,omitempty"`
	TLSVersions   []string      `json:"tls_versions,omitempty"`
	CipherSuites  []string      `json:"cipher_suites,omitempty"`
	HTTPStatus    int           `json:"http_status,omitempty"`
	HTTPTitle     string        `json:"http_title,omitempty"`
	HTTPServer    string        `json:"http_server,omitempty"`
	HTTPTechStack []string      `json:"http_tech_stack,omitempty"`
	FaviconHash   string        `json:"favicon_hash,omitempty"`
	SSHServer     string        `json:"ssh_server,omitempty"`
	SSHAlgorithms *SSHAlgorithms `json:"ssh_algorithms,omitempty"`
	DBInfo        *DBServiceInfo `json:"db_info,omitempty"`
	CVEs          []CVEReference `json:"cves,omitempty"`
	RiskLevel     RiskLevel     `json:"risk_level,omitempty"`
	WeakAuthNote  string        `json:"weak_auth_note,omitempty"`
	Timestamp     time.Time     `json:"timestamp"`
}

// TLSCertInfo contains parsed X.509 certificate information.
type TLSCertInfo struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	SANs               []string  `json:"sans"`
	PublicKeyAlgorithm string    `json:"public_key_algorithm"`
	KeySize            int       `json:"key_size"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	SHA1Fingerprint    string    `json:"sha1_fingerprint"`
	SHA256Fingerprint  string    `json:"sha256_fingerprint"`
	IsSelfSigned       bool      `json:"is_self_signed"`
	IsExpired          bool      `json:"is_expired"`
	IsWeakKey          bool      `json:"is_weak_key"`
}

// SSHAlgorithms contains SSH server supported algorithms.
type SSHAlgorithms struct {
	HostKey []string `json:"host_key"`
	KEX     []string `json:"kex"`
	Cipher  []string `json:"cipher"`
	MAC     []string `json:"mac"`
}

// DBServiceInfo contains database service detection information.
type DBServiceInfo struct {
	DBType       string `json:"db_type"`
	Version      string `json:"version,omitempty"`
	AuthRequired bool   `json:"auth_required"`
	AuthMethod   string `json:"auth_method,omitempty"`
	TLSSupported bool   `json:"tls_supported"`
	ExtraInfo    string `json:"extra_info,omitempty"`
}

// CVEReference links a service to a known vulnerability.
type CVEReference struct {
	CVEID       string    `json:"cve_id"`
	Description string    `json:"description"`
	CVSSScore   float64   `json:"cvss_score"`
	Severity    RiskLevel `json:"severity"`
	CPE         string    `json:"cpe"`
}

// ScanSession represents a complete scan operation with results.
type ScanSession struct {
	ID            string        `json:"id"`
	Name          string        `json:"name,omitempty"`
	Config        ScanConfig    `json:"config"`
	StartTime     time.Time     `json:"start_time"`
	EndTime       time.Time     `json:"end_time"`
	Duration      time.Duration `json:"duration"`
	TotalTargets  int           `json:"total_targets"`
	AliveHosts    int           `json:"alive_hosts"`
	ScannedPorts  int           `json:"scanned_ports"`
	OpenPorts     int           `json:"open_ports"`
	IsBaseline    bool          `json:"is_baseline"`
	Hosts         []HostInfo    `json:"hosts"`
	Ports         []PortResult  `json:"ports"`
	Status        SessionStatus `json:"status"`
	Tags          []string      `json:"tags,omitempty"`
}

// SessionStatus represents the current state of a scan session.
type SessionStatus string

const (
	SessionRunning   SessionStatus = "running"
	SessionPaused    SessionStatus = "paused"
	SessionCompleted SessionStatus = "completed"
	SessionStopped   SessionStatus = "stopped"
	SessionError     SessionStatus = "error"
)

// SessionDiff represents the differences between two scan sessions.
type SessionDiff struct {
	SessionA      SessionMeta        `json:"session_a"`
	SessionB      SessionMeta        `json:"session_b"`
	NewHosts      []HostInfo         `json:"new_hosts"`
	LostHosts     []HostInfo         `json:"lost_hosts"`
	NewPorts      []PortResult       `json:"new_ports"`
	ClosedPorts   []PortResult       `json:"closed_ports"`
	ServiceChanges []ServiceChange   `json:"service_changes"`
	OSChanges     []OSChange         `json:"os_changes"`
}

// SessionMeta contains summary metadata for a scan session.
type SessionMeta struct {
	ID           string        `json:"id"`
	Name         string        `json:"name,omitempty"`
	StartTime    time.Time     `json:"start_time"`
	EndTime      time.Time     `json:"end_time,omitempty"`
	Duration     time.Duration `json:"duration"`
	TotalTargets int           `json:"total_targets"`
	AliveHosts   int           `json:"alive_hosts"`
	ScannedPorts int           `json:"scanned_ports"`
	OpenPorts    int           `json:"open_ports"`
	IsBaseline   bool          `json:"is_baseline"`
	Targets      []string      `json:"targets"`
	Status       SessionStatus `json:"status"`
	Tags         []string      `json:"tags,omitempty"`
}

// ServiceChange records a change in service on a specific port.
type ServiceChange struct {
	IP          netip.Addr `json:"ip"`
	Port        int        `json:"port"`
	Protocol    string     `json:"protocol"`
	OldService  string     `json:"old_service"`
	NewService  string     `json:"new_service"`
	OldVersion  string     `json:"old_version"`
	NewVersion  string     `json:"new_version"`
	ChangeType  string     `json:"change_type"`
}

// OSChange records a change in detected OS for a host.
type OSChange struct {
	IP        netip.Addr `json:"ip"`
	OldOS     string     `json:"old_os"`
	NewOS     string     `json:"new_os"`
}

// PortGroup defines a predefined set of ports.
type PortGroup struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Ports       []int  `json:"ports"`
}

// ScheduledTask defines a recurring scan job.
type ScheduledTask struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	CronExpr    string     `json:"cron_expr"`
	Config      ScanConfig `json:"config"`
	Enabled     bool       `json:"enabled"`
	LastRun     time.Time  `json:"last_run,omitempty"`
	NextRun     time.Time  `json:"next_run,omitempty"`
	NotifyOnComplete bool  `json:"notify_on_complete"`
	AutoSave    bool       `json:"auto_save"`
	CreatedAt   time.Time  `json:"created_at"`
}

// LogLevel represents log severity levels.
type LogLevel string

const (
	LogDebug LogLevel = "debug"
	LogInfo  LogLevel = "info"
	LogWarn  LogLevel = "warn"
	LogError LogLevel = "error"
)

// LogConfig holds logging configuration.
type LogConfig struct {
	Level      LogLevel `json:"level"`
	Output     string   `json:"output"`
	FilePath   string   `json:"file_path"`
	MaxSizeMB  int      `json:"max_size_mb"`
	MaxAgeDays int      `json:"max_age_days"`
	MaskMAC    bool     `json:"mask_mac"`
}

// DefaultLogConfig returns default logging configuration.
func DefaultLogConfig() LogConfig {
	return LogConfig{
		Level:      LogInfo,
		Output:     "both",
		FilePath:   "",
		MaxSizeMB:  10,
		MaxAgeDays: 30,
		MaskMAC:    false,
	}
}

// AppConfig holds the global application configuration.
type AppConfig struct {
	Theme              string            `json:"theme"`
	Language           string            `json:"language"`
	MaxConcurrency     int               `json:"max_concurrency"`
	DefaultTimeout     time.Duration     `json:"default_timeout"`
	DefaultRetries     int               `json:"default_retries"`
	CustomOUIPath      string            `json:"custom_oui_path"`
	Proxy              string            `json:"proxy"`
	LogConfig          LogConfig         `json:"log_config"`
	DisclaimerAccepted bool              `json:"disclaimer_accepted"`
	DisclaimerVersion  string            `json:"disclaimer_version"`
	DisclaimerTime     time.Time         `json:"disclaimer_time,omitempty"`
	WindowWidth        int               `json:"window_width"`
	WindowHeight       int               `json:"window_height"`
	WindowX            int               `json:"window_x"`
	WindowY            int               `json:"window_y"`
	ColumnWidths       map[string]int    `json:"column_widths,omitempty"`
	SortColumns        map[string]string `json:"sort_columns,omitempty"`
	LastTargets        []string          `json:"last_targets"`
	AutoCleanDays      int               `json:"auto_clean_days"`
	LockTimeout        time.Duration     `json:"lock_timeout"`
	LockPassword       string            `json:"lock_password,omitempty"`
}

// DefaultAppConfig returns sensible default application configuration.
func DefaultAppConfig() AppConfig {
	return AppConfig{
		Theme:          "dark",
		Language:       "zh-CN",
		MaxConcurrency: 1000,
		DefaultTimeout: 3 * time.Second,
		DefaultRetries: 2,
		LogConfig:      DefaultLogConfig(),
		AutoCleanDays:  90,
		LockTimeout:    30 * time.Minute,
	}
}

// Known port groups used by the scanner.
var KnownPortGroups = []PortGroup{
	{Name: "top20", Description: "Top 20 most common service ports", Ports: []int{21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080}},
	{Name: "top100", Description: "Top 100 ports by frequency", Ports: top100Ports()},
	{Name: "top1000", Description: "Top 1000 ports by frequency", Ports: top1000Ports()},
	{Name: "top5000", Description: "Top 5000 ports by frequency", Ports: top5000Ports()},
	{Name: "web", Description: "Web service ports", Ports: []int{80, 443, 8080, 8443, 8000, 8888, 9090, 3000, 5000, 4000, 9000, 8008, 9443, 10443}},
	{Name: "database", Description: "Database service ports", Ports: []int{1433, 1521, 3306, 5432, 6379, 27017, 9200, 11211, 1434, 50000, 27018, 27019}},
	{Name: "remote", Description: "Remote administration ports", Ports: []int{22, 3389, 5900, 5901, 5902, 5903, 5904, 5905, 23, 5631, 5632, 22}},
	{Name: "mail", Description: "Email service ports", Ports: []int{25, 110, 143, 465, 587, 993, 995, 2525, 4190}},
	{Name: "windows", Description: "Windows service ports", Ports: []int{135, 139, 445, 3389, 5985, 5986, 47001, 49152, 49153, 49154, 49155, 49156, 49157}},
	{Name: "ot", Description: "Industrial control / OT ports", Ports: []int{502, 102, 20000, 44818, 47808, 4840, 4843, 2404, 9600, 34962, 34963, 34964}},
	{Name: "all", Description: "All ports 1-65535", Ports: allPorts()},
}

func top100Ports() []int {
	return []int{
		7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 82, 83, 84, 85, 88, 106, 110,
		111, 113, 119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513,
		514, 515, 543, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027,
		1028, 1029, 1030, 1031, 1032, 1033, 1034, 1035, 1036, 1037, 1038, 1039, 1040,
		1041, 1042, 1043, 1044, 1045, 1046, 1047, 1048, 1049, 1050, 1080, 1099, 1100,
		1194, 1352, 1433, 1434, 1521, 1720, 1723, 1755, 1812, 1900, 2000, 2001, 2049,
		2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101,
		5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6379, 6646, 7070, 8000,
		8008, 8080, 8081, 8443, 8888, 9100, 9200, 9999, 10000, 27017, 32768, 49152, 49153,
		49154, 49155, 49156, 49157,
	}
}

func top1000Ports() []int {
	ports := top100Ports()
	extra := []int{
		1, 3, 4, 6, 17, 18, 19, 20, 24, 30, 32, 33, 35, 38, 42, 43, 47, 48, 49, 50,
		51, 52, 54, 55, 56, 57, 58, 59, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72,
		73, 74, 75, 76, 77, 78, 86, 87, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100,
		101, 102, 103, 104, 105, 107, 108, 109, 112, 115, 116, 117, 118, 120, 121, 122, 123,
		124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 136, 137, 138, 140, 141, 142,
		145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159, 160,
		161, 162, 163, 164, 165, 166, 167, 168, 170, 171, 172, 173, 174, 175, 176, 177, 178,
		180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196,
		197, 198, 200, 201, 202, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220,
		222, 225, 226, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239, 240,
		241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255, 256,
		257, 258, 259, 260, 264, 280, 282, 308, 311, 318, 340, 344, 345, 346, 347, 350,
		351, 356, 366, 369, 370, 371, 383, 384, 387, 401, 402, 406, 407, 411, 416, 422,
		425, 428, 434, 440, 442, 449, 456, 458, 464, 468, 475, 481, 487, 488, 489, 491,
		494, 496, 497, 500, 502, 504, 508, 509, 510, 511, 512, 518, 520, 522, 523, 524,
		525, 526, 529, 530, 531, 532, 533, 534, 535, 536, 538, 540, 541, 542, 544, 545,
		546, 547, 549, 550, 551, 552, 553, 554, 555, 556, 558, 559, 560, 561, 562, 563,
		564, 565, 566, 567, 568, 569, 570, 571, 572, 573, 574, 575, 576, 577, 578, 579,
		581, 582, 583, 584, 585, 586, 587, 588, 589, 590, 591, 592, 593, 594, 595, 596,
		597, 598, 599, 600, 606, 607, 608, 609, 610, 611, 612, 613, 614, 615, 616, 617,
		618, 619, 620, 621, 622, 623, 624, 625, 626, 628, 632, 634, 635, 636, 637, 638,
		639, 640, 641, 642, 643, 644, 645, 647, 648, 649, 650, 651, 652, 653, 654, 655,
		656, 657, 658, 659, 660, 661, 662, 663, 664, 665, 666, 668, 669, 670, 671, 672,
		673, 674, 675, 676, 677, 678, 679, 680, 681, 683, 684, 685, 686, 687, 688, 689,
		690, 691, 692, 694, 695, 698, 699, 700, 701, 702, 703, 704, 705, 706, 707, 708,
		709, 710, 711, 712, 714, 720, 722, 726, 749, 750, 751, 752, 753, 754, 758, 760,
		762, 763, 764, 765, 767, 769, 772, 774, 775, 776, 777, 779, 780, 781, 782, 783,
		784, 786, 787, 789, 790, 791, 792, 793, 794, 795, 796, 797, 798, 799, 800, 801,
		802, 803, 804, 805, 806, 807, 808, 809, 810, 828, 829, 830, 831, 832, 833, 834,
		835, 836, 837, 838, 839, 840, 841, 842, 843, 844, 845, 846, 847, 848, 849, 850,
		860, 861, 862, 863, 864, 865, 866, 867, 868, 869, 870, 871, 880, 886, 887, 888,
		889, 890, 891, 892, 893, 894, 895, 896, 897, 898, 899, 900, 901, 902, 903, 904,
		905, 906, 907, 908, 909, 910, 911, 912, 913, 914, 915, 916, 917, 918, 919, 920,
		921, 922, 923, 924, 925, 926, 927, 928, 929, 930, 931, 932, 933, 934, 935, 936,
		937, 938, 939, 940, 941, 942, 943, 944, 945, 946, 947, 948, 949, 950, 951, 952,
		953, 954, 955, 956, 957, 958, 959, 960, 961, 962, 963, 964, 965, 966, 967, 968,
		969, 970, 971, 972, 973, 974, 975, 976, 977, 978, 979, 980, 981, 982, 983, 984,
		985, 986, 987, 988, 989, 991, 992, 993, 994, 995, 996, 997, 998, 999,
	}
	return append(ports, extra...)
}

func top5000Ports() []int {
	base := top1000Ports()
	// Extend with common high ports
	for i := 1001; i <= 5000; i++ {
		base = append(base, i)
	}
	return base
}

func allPorts() []int {
	ports := make([]int, 65535)
	for i := 0; i < 65535; i++ {
		ports[i] = i + 1
	}
	return ports
}

// Common SNMP community strings used for enumeration.
var CommonSNMPCommunities = []string{
	"public", "private", "internal", "manager", "readonly",
	"read", "write", "admin", "snmp", "network", "security",
	"cisco", "router", "switch", "monitor", "root", "default",
	"secret", "access", "snmpd",
}

// Services commonly checked for weak authentication.
var ServicesNeedingAuthCheck = map[int]string{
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
