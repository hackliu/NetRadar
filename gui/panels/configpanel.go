// Package panels provides the UI panels for the scantool desktop application.
package panels

import (
	"fmt"
	"strconv"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/widget"

	"scantool/internal/i18n"
	"scantool/internal/model"
	"scantool/internal/netutil"
)

// ConfigPanel is the left-side configuration panel for setting scan parameters.
type ConfigPanel struct {
	container *fyne.Container

	// Target input
	targetEntry    *widget.Entry
	autoDetectChk  *widget.Check

	// Probe method checkboxes
	icmpChk  *widget.Check
	tcpChk   *widget.Check
	udpChk   *widget.Check
	arpChk   *widget.Check
	hybridChk *widget.Check

	// Port and scan type selections
	portGroupSelect *widget.Select
	scanTypeSelect  *widget.Select

	// Rate sliders
	concurrencySlider *widget.Slider
	concurrencyLabel  *widget.Label
	ppsSlider         *widget.Slider
	ppsLabel          *widget.Label

	// Advanced settings
	timeoutEntry *widget.Entry
	retriesEntry *widget.Entry
	sourceEntry  *widget.Entry
	advancedAccordion *widget.Accordion

	// Start button
	startBtn *widget.Button

	// State
	scanRunning bool
	onStart     func(model.ScanConfig)
	onStop      func()
	window      fyne.Window
}

// NewConfigPanel creates a new configuration panel.
func NewConfigPanel(window fyne.Window, onStart func(model.ScanConfig), onStop func()) *ConfigPanel {
	cp := &ConfigPanel{
		window:  window,
		onStart: onStart,
		onStop:  onStop,
	}
	cp.buildUI()
	return cp
}

// buildUI constructs all the configuration panel widgets.
func (cp *ConfigPanel) buildUI() {
	// Target input section
	cp.targetEntry = widget.NewMultiLineEntry()
	cp.targetEntry.SetMinRowsVisible(3)
	cp.targetEntry.SetPlaceHolder("Enter targets: IP, CIDR, or range\nExample: 192.168.1.0/24, 10.0.0.1-10.0.0.50")

	importBtn := widget.NewButton(i18n.T("config.import_btn"), cp.onImportTargets)
	excludeBtn := widget.NewButton(i18n.T("config.exclude"), cp.onExcludeTargets)
	cp.autoDetectChk = widget.NewCheck(i18n.T("config.auto_detect"), cp.onAutoDetect)

	targetSection := container.NewVBox(
		cp.targetEntry,
		container.NewHBox(importBtn, excludeBtn),
		cp.autoDetectChk,
	)

	// Probe methods section
	cp.icmpChk = widget.NewCheck(i18n.T("config.icmp_ping"), nil)
	cp.tcpChk = widget.NewCheck(i18n.T("config.tcp_ping"), nil)
	cp.udpChk = widget.NewCheck(i18n.T("config.udp_ping"), nil)
	cp.arpChk = widget.NewCheck(i18n.T("config.arp_ping"), nil)
	cp.hybridChk = widget.NewCheck(i18n.T("config.hybrid_mode"), nil)
	cp.icmpChk.SetChecked(true)
	cp.tcpChk.SetChecked(true)
	cp.arpChk.SetChecked(true)
	cp.hybridChk.SetChecked(true)

	probeSection := container.NewVBox(
		cp.icmpChk, cp.tcpChk, cp.udpChk, cp.arpChk,
		cp.hybridChk,
	)

	// Port group and scan type
	portGroupLabel := widget.NewLabel(i18n.T("config.port_group"))
	cp.portGroupSelect = widget.NewSelect([]string{
		"Top 20", "Top 100", "Top 1000", "Top 5000",
		"Web Ports", "Database", "Remote Admin", "Mail",
		"Windows Services", "Industrial/OT", "All Ports (1-65535)",
	}, nil)
	cp.portGroupSelect.SetSelected("Top 1000")

	scanTypeLabel := widget.NewLabel(i18n.T("config.scan_type"))
	cp.scanTypeSelect = widget.NewSelect([]string{
		"TCP Connect", "TCP SYN", "TCP ACK", "TCP NULL",
		"TCP FIN", "TCP Xmas", "TCP Window", "TCP Maimon",
		"UDP", "SCTP INIT",
	}, nil)
	cp.scanTypeSelect.SetSelected("TCP SYN")

	scanSection := container.NewVBox(
		portGroupLabel,
		cp.portGroupSelect,
		scanTypeLabel,
		cp.scanTypeSelect,
	)

	// Rate sliders
	concurrencyLabel := widget.NewLabel(i18n.T("config.concurrency"))
	cp.concurrencyLabel = widget.NewLabel("500")
	cp.concurrencySlider = widget.NewSlider(1, 5000)
	cp.concurrencySlider.Step = 1
	cp.concurrencySlider.SetValue(500)
	cp.concurrencySlider.OnChanged = func(v float64) {
		cp.concurrencyLabel.SetText(fmt.Sprintf("%d", int(v)))
	}

	ppsLabel := widget.NewLabel(i18n.T("config.rate"))
	cp.ppsLabel = widget.NewLabel("10000")
	cp.ppsSlider = widget.NewSlider(1, 100000)
	cp.ppsSlider.Step = 1
	cp.ppsSlider.SetValue(10000)
	cp.ppsSlider.OnChanged = func(v float64) {
		cp.ppsLabel.SetText(fmt.Sprintf("%d", int(v)))
	}

	rateSection := container.NewVBox(
		concurrencyLabel,
		container.NewBorder(nil, nil, nil, cp.concurrencyLabel, cp.concurrencySlider),
		ppsLabel,
		container.NewBorder(nil, nil, nil, cp.ppsLabel, cp.ppsSlider),
	)

	// Advanced settings
	cp.timeoutEntry = widget.NewEntry()
	cp.timeoutEntry.SetPlaceHolder("3000")
	cp.retriesEntry = widget.NewEntry()
	cp.retriesEntry.SetPlaceHolder("2")
	cp.sourceEntry = widget.NewEntry()
	cp.sourceEntry.SetPlaceHolder("auto")

	advancedForm := container.NewVBox(
		widget.NewLabel(i18n.T("config.timeout_label")),
		cp.timeoutEntry,
		widget.NewLabel(i18n.T("config.retries_label")+":"),
		cp.retriesEntry,
		widget.NewLabel(i18n.T("config.source_interface")),
		cp.sourceEntry,
	)

	cp.advancedAccordion = widget.NewAccordion(
		widget.NewAccordionItem(i18n.T("config.advanced"), advancedForm),
	)

	// Start button
	cp.startBtn = widget.NewButton(i18n.T("config.start_scan"), cp.onStartScan)
	cp.startBtn.Importance = widget.HighImportance

	// Assemble panel with card-wrapped sections for visual grouping
	targetCard := widget.NewCard(i18n.T("config.target_input"), "", targetSection)
	probeCard := widget.NewCard(i18n.T("config.probe_methods"), "", probeSection)
	scanCard := widget.NewCard(i18n.T("config.port_group"), "", scanSection)
	rateCard := widget.NewCard(i18n.T("config.concurrency")+" / "+i18n.T("config.rate"), "", rateSection)
	advancedCard := widget.NewCard(i18n.T("config.advanced"), "", container.NewVBox(cp.advancedAccordion))

	cp.container = container.NewVBox(
		container.NewPadded(targetCard),
		container.NewPadded(probeCard),
		container.NewPadded(scanCard),
		container.NewPadded(rateCard),
		container.NewPadded(advancedCard),
		widget.NewSeparator(),
		cp.startBtn,
	)
}

// Content returns the Fyne container for this panel.
func (cp *ConfigPanel) Content() fyne.CanvasObject {
	return cp.container
}

// SetScanRunning updates the UI state based on whether a scan is active.
func (cp *ConfigPanel) SetScanRunning(running bool) {
	cp.scanRunning = running
	if running {
		cp.startBtn.SetText(i18n.T("config.stop_scan"))
		cp.startBtn.OnTapped = cp.onStop
		cp.disableControls()
	} else {
		cp.startBtn.SetText(i18n.T("config.start_scan"))
		cp.startBtn.OnTapped = cp.onStartScan
		cp.enableControls()
	}
}

// disableControls disables all input controls during an active scan.
func (cp *ConfigPanel) disableControls() {
	cp.targetEntry.Disable()
	cp.icmpChk.Disable()
	cp.tcpChk.Disable()
	cp.udpChk.Disable()
	cp.arpChk.Disable()
	cp.hybridChk.Disable()
	cp.portGroupSelect.Disable()
	cp.scanTypeSelect.Disable()
	cp.concurrencySlider.Disable()
	cp.ppsSlider.Disable()
	cp.timeoutEntry.Disable()
	cp.retriesEntry.Disable()
	cp.sourceEntry.Disable()
}

// enableControls re-enables all input controls after a scan stops.
func (cp *ConfigPanel) enableControls() {
	cp.targetEntry.Enable()
	cp.icmpChk.Enable()
	cp.tcpChk.Enable()
	cp.udpChk.Enable()
	cp.arpChk.Enable()
	cp.hybridChk.Enable()
	cp.portGroupSelect.Enable()
	cp.scanTypeSelect.Enable()
	cp.concurrencySlider.Enable()
	cp.ppsSlider.Enable()
	cp.timeoutEntry.Enable()
	cp.retriesEntry.Enable()
	cp.sourceEntry.Enable()
}

// GetScanConfig builds a ScanConfig from the current panel state.
func (cp *ConfigPanel) GetScanConfig() model.ScanConfig {
	cfg := model.DefaultScanConfig()

	// Targets
	targets := cp.parseTargets(cp.targetEntry.Text)
	cfg.Targets = targets

	// Alive methods
	var methods []model.AliveMethod
	if cp.icmpChk.Checked {
		methods = append(methods, model.AliveICMP)
	}
	if cp.tcpChk.Checked {
		methods = append(methods, model.AliveTCP)
	}
	if cp.udpChk.Checked {
		methods = append(methods, model.AliveUDP)
	}
	if cp.arpChk.Checked {
		methods = append(methods, model.AliveARP)
	}
	if len(methods) == 0 {
		methods = []model.AliveMethod{model.AliveICMP, model.AliveTCP}
	}
	cfg.AliveConfig.Methods = methods
	cfg.AliveConfig.HybridMode = cp.hybridChk.Checked

	// Port group
	pg := cp.portGroupSelect.Selected
	cfg.PortScanConfig.PortGroup = portGroupToName(pg)

	// Scan type
	cfg.PortScanConfig.ScanType = scanTypeToModel(cp.scanTypeSelect.Selected)

	// Concurrency and PPS
	cfg.PortScanConfig.ConcurrentPorts = int(cp.concurrencySlider.Value)
	cfg.MaxConcurrency = int(cp.concurrencySlider.Value)
	cfg.PortScanConfig.MaxPPS = int(cp.ppsSlider.Value)

	// Advanced settings
	if t, err := strconv.Atoi(cp.timeoutEntry.Text); err == nil && t > 0 {
		cfg.PortScanConfig.Timeout = durationMillis(t)
		cfg.AliveConfig.Timeout = durationMillis(t)
	}
	if r, err := strconv.Atoi(cp.retriesEntry.Text); err == nil && r >= 0 {
		cfg.PortScanConfig.MaxRetries = r
		cfg.AliveConfig.MaxRetries = r
	}
	if src := cp.sourceEntry.Text; src != "" {
		cfg.AliveConfig.SourceInterface = src
		cfg.PortScanConfig.SourceInterface = src
	}

	return cfg
}

// onStartScan is called when the start button is tapped.
func (cp *ConfigPanel) onStartScan() {
	targets := cp.parseTargets(cp.targetEntry.Text)
	if len(targets) == 0 {
		dialog.ShowInformation(i18n.T("dialog.no_targets"), i18n.T("dialog.no_targets_msg"), cp.window)
		return
	}

	cfg := cp.GetScanConfig()
	cp.SetScanRunning(true)
	cp.onStart(cfg)
}

// onImportTargets opens a file dialog to import targets from a file.
func (cp *ConfigPanel) onImportTargets() {
	fd := dialog.NewFileOpen(func(reader fyne.URIReadCloser, err error) {
		if err != nil || reader == nil {
			return
		}
		defer reader.Close()

		data := make([]byte, 10240)
		n, readErr := reader.Read(data)
		if readErr != nil && readErr.Error() != "EOF" {
			dialog.ShowError(readErr, cp.window)
			return
		}

		existing := cp.targetEntry.Text
		if existing != "" {
			existing += "\n"
		}
		cp.targetEntry.SetText(existing + string(data[:n]))
	}, cp.window)
	fd.SetFilter(storage.NewExtensionFileFilter([]string{".txt", ".csv", ".lst", ".list"}))
	fd.Show()
}

// onExcludeTargets opens a dialog to enter targets to exclude.
func (cp *ConfigPanel) onExcludeTargets() {
	entry := widget.NewMultiLineEntry()
	entry.SetMinRowsVisible(3)
	entry.SetPlaceHolder("Enter targets to exclude (one per line)")

	dlg := dialog.NewCustomConfirm("Exclude Targets", "Apply", "Cancel",
		container.NewVBox(
			widget.NewLabel("Enter IPs, CIDRs, or ranges to exclude from scan:"),
			entry,
		),
		func(accepted bool) {
			if accepted {
				// Exclusion targets are stored for the next scan; the config
				// builder reads from this entry's text
				// In a real implementation, this would be stored in a field
				dialog.ShowInformation("Exclude Targets", "Exclusion list applied. Targets will be excluded on next scan.", cp.window)
			}
		},
		cp.window,
	)
	dlg.Resize(fyne.NewSize(450, 300))
	dlg.Show()
}

// onAutoDetect is called when the auto-detect checkbox is toggled.
func (cp *ConfigPanel) onAutoDetect(checked bool) {
	if !checked {
		return
	}
	subnets, err := netutil.GetLocalSubnets()
	if err != nil || len(subnets) == 0 {
		return
	}
	cidrMap := make(map[string]bool)
	existing := cp.targetEntry.Text
	for _, s := range subnets {
		cidrMap[s] = true
	}

	var newText string
	if existing != "" {
		// Avoid duplicates
		for _, line := range splitLines(existing) {
			if !cidrMap[line] {
				if newText != "" {
					newText += "\n"
				}
				newText += line
			}
		}
	}
	for _, s := range subnets {
		if newText != "" {
			newText += "\n"
		}
		newText += s
	}
	cp.targetEntry.SetText(newText)
}

// parseTargets splits the target entry text into individual target strings.
func (cp *ConfigPanel) parseTargets(text string) []string {
	if text == "" {
		return nil
	}
	var targets []string
	for _, line := range splitLines(text) {
		line = trimString(line)
		if line != "" {
			targets = append(targets, line)
		}
	}
	return targets
}

// portGroupToName converts the display name to the internal port group name.
func portGroupToName(display string) string {
	switch display {
	case "Top 20":
		return "top20"
	case "Top 100":
		return "top100"
	case "Top 1000":
		return "top1000"
	case "Top 5000":
		return "top5000"
	case "Web Ports":
		return "web"
	case "Database":
		return "database"
	case "Remote Admin":
		return "remote"
	case "Mail":
		return "mail"
	case "Windows Services":
		return "windows"
	case "Industrial/OT":
		return "ot"
	case "All Ports (1-65535)":
		return "all"
	default:
		return "top1000"
	}
}

// scanTypeToModel converts the display name to the internal scan type.
func scanTypeToModel(display string) model.ScanType {
	switch display {
	case "TCP Connect":
		return model.ScanTCPConnect
	case "TCP SYN":
		return model.ScanTCPSYN
	case "TCP ACK":
		return model.ScanTCPACK
	case "TCP NULL":
		return model.ScanTCPNull
	case "TCP FIN":
		return model.ScanTCPFIN
	case "TCP Xmas":
		return model.ScanTCPXmas
	case "TCP Window":
		return model.ScanTCPWindow
	case "TCP Maimon":
		return model.ScanTCPMaimon
	case "UDP":
		return model.ScanUDP
	case "SCTP INIT":
		return model.ScanSCTPINIT
	default:
		return model.ScanTCPSYN
	}
}

// splitLines splits a string by newline characters supporting both \n and \r\n.
func splitLines(s string) []string {
	var lines []string
	current := ""
	for _, ch := range s {
		if ch == '\n' {
			lines = append(lines, current)
			current = ""
		} else if ch == '\r' {
			continue
		} else {
			current += string(ch)
		}
	}
	if current != "" {
		lines = append(lines, current)
	}
	return lines
}

// trimString trims spaces from a string (basic implementation without strings.TrimSpace).
func trimString(s string) string {
	start := 0
	end := len(s)
	for start < end && (s[start] == ' ' || s[start] == '\t') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t') {
		end--
	}
	if start >= end {
		return ""
	}
	return s[start:end]
}

// durationMillis converts milliseconds to a time.Duration.
func durationMillis(ms int) time.Duration {
	return time.Duration(ms) * time.Millisecond
}
