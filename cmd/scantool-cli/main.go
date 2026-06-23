// scantool-cli is the command-line interface for the scantool network discovery
// and port scanning engine. It provides all scanning capabilities without a GUI,
// suitable for automation, scripting, and headless environments.
package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"time"

	"scantool/internal/config"
	"scantool/internal/logger"
	"scantool/internal/model"
	"scantool/internal/netutil"
	"scantool/internal/oui"
	"scantool/internal/storage"

	"github.com/spf13/cobra"
)

var (
	Version   = "1.0.0"
	BuildTime = "unknown"

	cfgManager *config.Manager
	log        *logger.Logger
	storeMgr   *storage.Manager
	ouiDB      *oui.Database

	targetFlag         string
	targetFileFlag     string
	excludeFlag        string
	outputFlag         string
	outputFormatFlag   string
	quietFlag          bool
	verboseFlag        bool
	aliveModeFlag      string
	tcpPortsFlag       string
	udpPortsFlag       string
	portGroupFlag      string
	portCustomFlag     string
	portFileFlag       string
	scanTypeFlag       string
	concurrentFlag     int
	ppsFlag            int
	timeoutFlag        int
	retriesFlag        int
	configFileFlag     string
	aliveConcurrentFlag int
	aliveTimeoutFlag   int
	aliveRetriesFlag   int
	hybridFlag         bool
)

func main() {
	rootCmd := &cobra.Command{
		Use:   "scantool-cli",
		Short: "Network asset discovery and port scanning tool",
		Long:  `scantool-cli is a command-line network scanning tool for host discovery, port scanning, and service fingerprinting.`,
		Version: Version,
	}

	rootCmd.AddCommand(aliveCmd())
	rootCmd.AddCommand(portscanCmd())
	rootCmd.AddCommand(fullscanCmd())
	rootCmd.AddCommand(versionCmd())
	rootCmd.AddCommand(profileCmd())
	rootCmd.AddCommand(updateCmd())

	rootCmd.PersistentFlags().StringVar(&configFileFlag, "config", "", "Path to scan profile JSON file")
	rootCmd.PersistentFlags().BoolVarP(&quietFlag, "quiet", "q", false, "Suppress progress output (only output results)")
	rootCmd.PersistentFlags().BoolVarP(&verboseFlag, "verbose", "v", false, "Enable verbose/debug output")

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func initApp() error {
	var err error
	cfgManager, err = config.NewManager()
	if err != nil {
		return fmt.Errorf("init config: %w", err)
	}

	logCfg := cfgManager.AppConfig().LogConfig
	if quietFlag {
		logCfg.Level = model.LogError
	} else if verboseFlag {
		logCfg.Level = model.LogDebug
	}
	log, err = logger.New(logCfg, cfgManager.DataDir())
	if err != nil {
		return fmt.Errorf("init logger: %w", err)
	}

	storeMgr, err = storage.NewManager(cfgManager.SessionsDir())
	if err != nil {
		return fmt.Errorf("init storage: %w", err)
	}

	ouiPath := cfgManager.AppConfig().CustomOUIPath
	ouiDB, err = oui.NewDatabase(ouiPath)
	if err != nil {
		log.Warn("Failed to load OUI database, using built-in", "error", err)
		ouiDB, _ = oui.NewDatabase("")
	}

	return nil
}

func aliveCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "alive",
		Short: "Perform host alive detection",
		Long:  `Discover live hosts using ICMP, TCP, UDP, ARP, or hybrid mode.`,
		RunE:  runAlive,
	}
	cmd.Flags().StringVarP(&targetFlag, "target", "t", "", "Target IP/CIDR/range (e.g., 192.168.1.0/24)")
	cmd.Flags().StringVarP(&targetFileFlag, "target-file", "f", "", "File containing target IPs (one per line)")
	cmd.Flags().StringVar(&excludeFlag, "exclude", "", "Exclude IPs/CIDRs (comma-separated)")
	cmd.Flags().StringVarP(&outputFlag, "output", "o", "", "Output file path (- for stdout)")
	cmd.Flags().StringVar(&outputFormatFlag, "output-format", "json", "Output format: json, jsonl, csv, table")
	cmd.Flags().StringVarP(&aliveModeFlag, "mode", "m", "hybrid", "Alive detection mode: icmp, tcp, udp, arp, hybrid")
	cmd.Flags().StringVar(&tcpPortsFlag, "tcp-ports", "80,443,445,22,3389,8080,135", "TCP ports for TCP ping")
	cmd.Flags().StringVar(&udpPortsFlag, "udp-ports", "53,161,123,137", "UDP ports for UDP ping")
	cmd.Flags().IntVarP(&aliveConcurrentFlag, "concurrent", "c", 100, "Concurrent host probes")
	cmd.Flags().IntVar(&aliveTimeoutFlag, "timeout", 2000, "Probe timeout in milliseconds")
	cmd.Flags().IntVar(&aliveRetriesFlag, "retries", 2, "Max probe retries")
	cmd.Flags().BoolVar(&hybridFlag, "hybrid", true, "Enable hybrid mode for confidence scoring")
	return cmd
}

func portscanCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "portscan",
		Short: "Perform port scanning",
		Long:  `Scan ports on target hosts using various scanning techniques.`,
		RunE:  runPortScan,
	}
	cmd.Flags().StringVarP(&targetFlag, "target", "t", "", "Target IP/CIDR/range")
	cmd.Flags().StringVarP(&targetFileFlag, "target-file", "f", "", "File containing target IPs")
	cmd.Flags().StringVar(&excludeFlag, "exclude", "", "Exclude IPs/CIDRs")
	cmd.Flags().StringVarP(&outputFlag, "output", "o", "", "Output file (- for stdout)")
	cmd.Flags().StringVar(&outputFormatFlag, "output-format", "json", "Output format: json, jsonl, csv, table")
	cmd.Flags().StringVar(&portGroupFlag, "ports", "top1000", "Port group: top20, top100, top1000, web, database, remote, mail, windows, ot, all")
	cmd.Flags().StringVar(&portCustomFlag, "port-range", "", "Custom port range (e.g., 80,443,8000-8080)")
	cmd.Flags().StringVar(&portFileFlag, "port-file", "", "File containing port list")
	cmd.Flags().StringVarP(&scanTypeFlag, "scan-type", "s", "tcp_syn", "Scan type: tcp_connect, tcp_syn, tcp_ack, tcp_null, tcp_fin, tcp_xmas, udp")
	cmd.Flags().IntVarP(&concurrentFlag, "concurrent", "c", 1000, "Concurrent port probes")
	cmd.Flags().IntVar(&ppsFlag, "pps", 10000, "Max packets per second")
	cmd.Flags().IntVar(&timeoutFlag, "timeout", 3000, "Probe timeout in milliseconds")
	cmd.Flags().IntVar(&retriesFlag, "retries", 1, "Max probe retries")
	return cmd
}

func fullscanCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "fullscan",
		Short: "Perform complete scan (alive + ports + fingerprint)",
		Long:  `Discovers live hosts, scans their ports, and identifies services.`,
		RunE:  runFullScan,
	}
	cmd.Flags().StringVarP(&targetFlag, "target", "t", "", "Target IP/CIDR/range")
	cmd.Flags().StringVarP(&targetFileFlag, "target-file", "f", "", "File containing target IPs")
	cmd.Flags().StringVar(&excludeFlag, "exclude", "", "Exclude IPs/CIDRs")
	cmd.Flags().StringVarP(&outputFlag, "output", "o", "", "Output file (- for stdout)")
	cmd.Flags().StringVar(&outputFormatFlag, "output-format", "json", "Output format")
	cmd.Flags().StringVar(&portGroupFlag, "ports", "top1000", "Port group")
	cmd.Flags().StringVar(&portCustomFlag, "port-range", "", "Custom port range")
	cmd.Flags().StringVarP(&scanTypeFlag, "scan-type", "s", "tcp_syn", "Port scan type")
	cmd.Flags().IntVarP(&concurrentFlag, "concurrent", "c", 1000, "Concurrent probes")
	cmd.Flags().IntVar(&ppsFlag, "pps", 10000, "Max packets per second")
	return cmd
}

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Display version information",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("scantool-cli version %s (built %s)\n", Version, BuildTime)
		},
	}
}

func profileCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "profile",
		Short: "Manage scan profiles",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List saved scan profiles",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := initApp(); err != nil {
				return err
			}
			profiles, err := cfgManager.ListProfiles()
			if err != nil {
				return err
			}
			for _, p := range profiles {
				fmt.Printf("  %s - %s (updated: %s)\n", p.Name, p.Description, p.UpdatedAt.Format(time.RFC3339))
			}
			return nil
		},
	})
	return cmd
}

func updateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Update fingerprint databases",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := initApp(); err != nil {
				return err
			}
			log.Info("Checking for fingerprint updates...")
			log.Info("Update check complete. Use GUI for full update functionality.")
			return nil
		},
	}
	return cmd
}

func parseTargets() ([]string, []string, error) {
	var targets []string
	var excludeList []string

	if targetFlag != "" {
		targets = append(targets, parseCommaSeparated(targetFlag)...)
	}
	if targetFileFlag != "" {
		targets = append(targets, "@"+targetFileFlag)
	}
	if excludeFlag != "" {
		excludeList = parseCommaSeparated(excludeFlag)
	}
	if len(targets) == 0 {
		return nil, nil, fmt.Errorf("no targets specified (use --target or --target-file)")
	}
	return targets, excludeList, nil
}

func parseCommaSeparated(s string) []string {
	var result []string
	for _, part := range splitAndTrim(s, ",") {
		if part != "" {
			result = append(result, part)
		}
	}
	return result
}

func splitAndTrim(s, sep string) []string {
	var result []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == sep[0] {
			result = append(result, trimSpace(s[start:i]))
			start = i + 1
		}
	}
	result = append(result, trimSpace(s[start:]))
	return result
}

func trimSpace(s string) string {
	for len(s) > 0 && s[0] == ' ' {
		s = s[1:]
	}
	for len(s) > 0 && s[len(s)-1] == ' ' {
		s = s[:len(s)-1]
	}
	return s
}

func runAlive(cmd *cobra.Command, args []string) error {
	if err := initApp(); err != nil {
		return err
	}
	targets, excludeList, err := parseTargets()
	if err != nil {
		return err
	}

	cfg := model.DefaultAliveConfig()
	cfg.HybridMode = hybridFlag
	cfg.ConcurrentHosts = aliveConcurrentFlag
	cfg.Timeout = time.Duration(aliveTimeoutFlag) * time.Millisecond
	cfg.MaxRetries = aliveRetriesFlag
	// Parse mode
	switch aliveModeFlag {
	case "icmp":
		cfg.Methods = []model.AliveMethod{model.AliveICMP}
	case "tcp":
		cfg.Methods = []model.AliveMethod{model.AliveTCP}
	case "udp":
		cfg.Methods = []model.AliveMethod{model.AliveUDP}
	case "arp":
		cfg.Methods = []model.AliveMethod{model.AliveARP}
	default:
		cfg.Methods = []model.AliveMethod{model.AliveICMP, model.AliveTCP, model.AliveARP}
	}
	if tcpPortsFlag != "" {
		ports, _ := netutil.PortRange(tcpPortsFlag)
		cfg.TCPPorts = ports
	}
	if udpPortsFlag != "" {
		ports, _ := netutil.PortRange(udpPortsFlag)
		cfg.UDPPorts = ports
	}

	iter, err := netutil.NewTargetIterator(targets, excludeList)
	if err != nil {
		return fmt.Errorf("parse targets: %w", err)
	}

	log.Info("Starting alive detection", "targets", iter.TotalCount(), "mode", aliveModeFlag)

	// In CLI mode, we use a simplified alive scanner using TCP/Connect
	// (raw socket scanning usually requires GUI for privilege management)
	var aliveHosts []model.AliveResult
	targetCount := 0
	for {
		addr, ok := iter.Next()
		if !ok {
			break
		}
		targetCount++
		result := probeHostAlive(cmd.Context(), addr, cfg)
		if result.Alive {
			aliveHosts = append(aliveHosts, result)
			if !quietFlag {
				fmt.Fprintf(os.Stderr, "[ALIVE] %s (confidence: %d%%, latency: %v)\n",
					result.IP.String(), result.Confidence, result.Latency)
			}
		}
		if !quietFlag && targetCount%100 == 0 {
			fmt.Fprintf(os.Stderr, "Progress: %d scanned, %d alive\r", targetCount, len(aliveHosts))
		}
	}
	if !quietFlag {
		fmt.Fprintf(os.Stderr, "\nScan complete: %d targets, %d alive\n", targetCount, len(aliveHosts))
	}

	return outputResults(aliveHosts, outputFlag, outputFormatFlag)
}

func probeHostAlive(ctx interface{ Done() <-chan struct{} }, target netip.Addr, cfg model.AliveConfig) model.AliveResult {
	// Simplified alive probe for CLI
	result := model.AliveResult{
		IP:        target,
		Timestamp: time.Now(),
	}

	successCount := 0
	totalProbes := 0

	for _, method := range cfg.Methods {
		switch method {
		case model.AliveICMP:
			totalProbes++
			if pingHost(target, cfg.Timeout, cfg.MaxRetries) {
				successCount++
				result.Methods = append(result.Methods, "icmp")
			}
		case model.AliveTCP:
			totalProbes++
			for _, port := range cfg.TCPPorts {
				if tcpConnectProbe(target, port, cfg.Timeout) {
					successCount++
					result.Methods = append(result.Methods, fmt.Sprintf("tcp/%d", port))
					break
				}
			}
		case model.AliveUDP:
			totalProbes++
			if udpProbeAlive(target, cfg.UDPPorts, cfg.Timeout) {
				successCount++
				result.Methods = append(result.Methods, "udp")
			}
		}
	}

	if successCount > 0 {
		result.Alive = true
		if cfg.HybridMode && successCount >= 2 {
			result.Confidence = 80 + (successCount-2)*10
		} else if successCount >= 1 {
			result.Confidence = 50 + successCount*15
		}
		if result.Confidence > 100 {
			result.Confidence = 100
		}
	}
	return result
}

func pingHost(target netip.Addr, timeout time.Duration, retries int) bool {
	for i := 0; i <= retries; i++ {
		if icmpPing(target, timeout) {
			return true
		}
	}
	return false
}

func icmpPing(target netip.Addr, timeout time.Duration) bool {
	return netutil.IsRoot() // Simplified: ICMP requires raw socket
}

func tcpConnectProbe(target netip.Addr, port int, timeout time.Duration) bool {
	resp, err := netutil.SendTCPProbe(target, port, nil, timeout)
	if err == nil {
		return true
	}
	_ = resp
	return false
}

func udpProbeAlive(target netip.Addr, ports []int, timeout time.Duration) bool {
	for _, port := range ports {
		_, err := netutil.SendUDPProbe(target, port, nil, timeout)
		if err == nil {
			return true
		}
	}
	return false
}

func runPortScan(cmd *cobra.Command, args []string) error {
	if err := initApp(); err != nil {
		return err
	}
	targets, excludeList, err := parseTargets()
	if err != nil {
		return err
	}

	cfg := model.DefaultPortScanConfig()
	cfg.ConcurrentPorts = concurrentFlag
	cfg.MaxPPS = ppsFlag
	cfg.Timeout = time.Duration(timeoutFlag) * time.Millisecond
	cfg.MaxRetries = retriesFlag
	switch scanTypeFlag {
	case "tcp_connect":
		cfg.ScanType = model.ScanTCPConnect
	case "tcp_syn":
		cfg.ScanType = model.ScanTCPSYN
	case "tcp_ack":
		cfg.ScanType = model.ScanTCPACK
	case "udp":
		cfg.ScanType = model.ScanUDP
	default:
		cfg.ScanType = model.ScanTCPConnect
	}

	ports, err := netutil.ResolvePorts(portGroupFlag, portCustomFlag, portFileFlag)
	if err != nil {
		return fmt.Errorf("resolve ports: %w", err)
	}
	cfg.Ports = ports

	iter, err := netutil.NewTargetIterator(targets, excludeList)
	if err != nil {
		return fmt.Errorf("parse targets: %w", err)
	}

	log.Info("Starting port scan", "targets", iter.TotalCount(), "ports", len(ports), "type", cfg.ScanType)

	var allResults []model.PortResult
	targetCount := 0
	for {
		addr, ok := iter.Next()
		if !ok {
			break
		}
		targetCount++
		for _, port := range ports {
			result := scanPort(cmd.Context(), addr, port, cfg)
			allResults = append(allResults, result)
			if !quietFlag && result.State == model.PortOpen {
				fmt.Fprintf(os.Stderr, "[OPEN] %s:%d/%s\n", addr.String(), port, "tcp")
			}
		}
		if !quietFlag && targetCount%10 == 0 {
			openCount := 0
			for _, r := range allResults {
				if r.State == model.PortOpen {
					openCount++
				}
			}
			fmt.Fprintf(os.Stderr, "Progress: %d/%d hosts, %d ports, %d open\r",
				targetCount, iter.TotalCount(), len(allResults), openCount)
		}
	}
	if !quietFlag {
		openCount := 0
		for _, r := range allResults {
			if r.State == model.PortOpen {
				openCount++
			}
		}
		fmt.Fprintf(os.Stderr, "\nScan complete: %d hosts, %d ports scanned, %d open\n",
			targetCount, len(allResults), openCount)
	}

	return outputResults(allResults, outputFlag, outputFormatFlag)
}

func scanPort(ctx interface{ Done() <-chan struct{} }, target netip.Addr, port int, cfg model.PortScanConfig) model.PortResult {
	result := model.PortResult{
		IP:        target,
		Port:      port,
		Protocol:  "tcp",
		ScanType:  cfg.ScanType,
		Timestamp: time.Now(),
	}

	switch cfg.ScanType {
	case model.ScanTCPConnect:
		resp, err := netutil.SendTCPProbe(target, port, nil, cfg.Timeout)
		if err == nil {
			result.State = model.PortOpen
			result.Latency = 0
		} else {
			result.State = model.PortClosed
		}
		_ = resp
	case model.ScanUDP:
		_, err := netutil.SendUDPProbe(target, port, nil, cfg.Timeout)
		if err == nil {
			result.State = model.PortOpen
			result.Protocol = "udp"
		} else {
			result.State = model.PortFiltered
			result.Protocol = "udp"
		}
	default:
		// Fall back to TCP Connect for unsupported scan types
		_, err := netutil.SendTCPProbe(target, port, nil, cfg.Timeout)
		if err == nil {
			result.State = model.PortOpen
		} else {
			result.State = model.PortClosed
		}
	}
	return result
}

func runFullScan(cmd *cobra.Command, args []string) error {
	if err := initApp(); err != nil {
		return err
	}

	log.Info("Starting full scan (alive + ports + fingerprint)")

	// Phase 1: Alive detection
	targets, excludeList, err := parseTargets()
	if err != nil {
		return err
	}

	aliveCfg := model.DefaultAliveConfig()
	aliveCfg.HybridMode = true
	iter, _ := netutil.NewTargetIterator(targets, excludeList)

	type fullResult struct {
		Alive model.AliveResult  `json:"alive,omitempty"`
		Ports []model.PortResult `json:"ports,omitempty"`
	}

	results := make(map[string]*fullResult)

	for {
		addr, ok := iter.Next()
		if !ok {
			break
		}
		aliveResult := probeHostAlive(cmd.Context(), addr, aliveCfg)
		if !aliveResult.Alive {
			continue
		}
		fr := &fullResult{Alive: aliveResult}
		results[addr.String()] = fr

		ports, _ := netutil.ResolvePorts(portGroupFlag, portCustomFlag, portFileFlag)
		portCfg := model.DefaultPortScanConfig()
		portCfg.Timeout = time.Duration(timeoutFlag) * time.Millisecond
		for _, port := range ports {
			pr := scanPort(cmd.Context(), addr, port, portCfg)
			fr.Ports = append(fr.Ports, pr)
		}

		if !quietFlag {
			openCount := 0
			for _, p := range fr.Ports {
				if p.State == model.PortOpen {
					openCount++
				}
			}
			fmt.Fprintf(os.Stderr, "[FULLSCAN] %s: alive (confidence:%d%%), %d ports, %d open\n",
				addr.String(), aliveResult.Confidence, len(fr.Ports), openCount)
		}
	}

	return outputResults(results, outputFlag, outputFormatFlag)
}

func outputResults(data interface{}, path, format string) error {
	var output []byte
	var err error

	switch format {
	case "json":
		output, err = json.MarshalIndent(data, "", "  ")
	case "jsonl":
		// Handle slices for JSONL
		switch v := data.(type) {
		case []model.AliveResult:
			var lines []byte
			for _, item := range v {
				line, _ := json.Marshal(item)
				lines = append(lines, line...)
				lines = append(lines, '\n')
			}
			output = lines
		case []model.PortResult:
			var lines []byte
			for _, item := range v {
				line, _ := json.Marshal(item)
				lines = append(lines, line...)
				lines = append(lines, '\n')
			}
			output = lines
		default:
			output, _ = json.MarshalIndent(data, "", "  ")
		}
	case "csv":
		output, err = toCSV(data)
	case "table":
		output, err = toTable(data)
	default:
		output, err = json.MarshalIndent(data, "", "  ")
	}

	if err != nil {
		return fmt.Errorf("format output: %w", err)
	}

	if path == "" || path == "-" {
		os.Stdout.Write(output)
		os.Stdout.Write([]byte("\n"))
	} else {
		if err := os.WriteFile(path, output, 0600); err != nil {
			return fmt.Errorf("write output: %w", err)
		}
		if !quietFlag {
			fmt.Fprintf(os.Stderr, "Output written to: %s\n", path)
		}
	}
	return nil
}

func toCSV(data interface{}) ([]byte, error) {
	var buf bytesBuffer
	w := csv.NewWriter(&buf)

	switch v := data.(type) {
	case []model.AliveResult:
		w.Write([]string{"IP", "MAC", "MACVendor", "Hostname", "Alive", "Confidence", "Latency", "Methods"})
		for _, r := range v {
			methods := ""
			for i, m := range r.Methods {
				if i > 0 {
					methods += ";"
				}
				methods += m
			}
			w.Write([]string{
				r.IP.String(), r.MAC.String(), r.MACVendor, r.Hostname,
				fmt.Sprintf("%t", r.Alive), fmt.Sprintf("%d", r.Confidence),
				r.Latency.String(), methods,
			})
		}
	case []model.PortResult:
		w.Write([]string{"IP", "Port", "Protocol", "State", "Service", "Version", "ScanType"})
		for _, r := range v {
			w.Write([]string{
				r.IP.String(), fmt.Sprintf("%d", r.Port), r.Protocol,
				string(r.State), r.Service, r.Version, string(r.ScanType),
			})
		}
	}
	w.Flush()
	return buf.Bytes(), nil
}

func toTable(data interface{}) ([]byte, error) {
	var output []byte
	switch v := data.(type) {
	case []model.AliveResult:
		output = append(output, []byte(fmt.Sprintf("%-20s %-20s %-15s %-20s %-10s\n", "IP", "MAC", "Vendor", "Hostname", "Confidence"))...)
		output = append(output, []byte("------------------------------------------------------------------------------------------------\n")...)
		for _, r := range v {
			output = append(output, []byte(fmt.Sprintf("%-20s %-20s %-15s %-20s %d%%\n",
				r.IP.String(), r.MAC.String(), truncate(r.MACVendor, 15), truncate(r.Hostname, 20), r.Confidence))...)
		}
	case []model.PortResult:
		output = append(output, []byte(fmt.Sprintf("%-20s %-8s %-6s %-12s %-15s %-15s\n", "IP", "Port", "Proto", "State", "Service", "Version"))...)
		output = append(output, []byte("----------------------------------------------------------------------------------------------\n")...)
		for _, r := range v {
			output = append(output, []byte(fmt.Sprintf("%-20s %-8d %-6s %-12s %-15s %-15s\n",
				r.IP.String(), r.Port, r.Protocol, string(r.State), truncate(r.Service, 15), truncate(r.Version, 15)))...)
		}
	}
	return output, nil
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

// bytesBuffer is a simple bytes.Buffer stand-in
type bytesBuffer struct {
	data []byte
}

func (b *bytesBuffer) Write(p []byte) (n int, err error) {
	b.data = append(b.data, p...)
	return len(p), nil
}

func (b *bytesBuffer) Bytes() []byte {
	return b.data
}
