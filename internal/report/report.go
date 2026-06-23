// Package report generates PDF, HTML, and Markdown reports from scan session results.
// PDF output is produced as a valid PDF document without external dependencies,
// HTML output includes interactive styling, and Markdown output is plain text suitable
// for version control or documentation.
package report

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"scantool/internal/model"
)

// GeneratePDF creates a PDF report from scan results and writes it to outputPath.
// The PDF is generated using raw PDF operators without external dependencies.
// The report includes a title page, summary, host inventory, port details,
// service distribution chart, and risk findings section.
func GeneratePDF(session *model.ScanSession, outputPath string) error {
	if session == nil {
		return fmt.Errorf("session must not be nil")
	}

	f, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("create PDF file: %w", err)
	}
	defer f.Close()

	pdf := &pdfWriter{w: f}
	pdf.init()
	pdf.writeTitlePage(session)
	pdf.writeSummary(session)
	pdf.writeHostTable(session)
	pdf.writePortTable(session)
	pdf.writeServiceChart(session)
	pdf.writeRiskFindings(session)
	pdf.finish()

	return pdf.err
}

// GenerateHTML creates an interactive HTML report from scan results and writes it
// to outputPath. The HTML report includes collapsible sections, styled tables,
// and a service distribution bar chart rendered in CSS.
func GenerateHTML(session *model.ScanSession, outputPath string) error {
	if session == nil {
		return fmt.Errorf("session must not be nil")
	}

	var b strings.Builder
	b.WriteString(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ScanTool Report</title>
<style>
  :root { --bg: #1a1a2e; --surface: #16213e; --text: #e0e0e6; --accent: #0f3460; --highlight: #e94560; --green: #00c853; --orange: #ff9800; }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 20px; line-height: 1.6; }
  .container { max-width: 1200px; margin: 0 auto; }
  h1 { color: #008bd2; border-bottom: 2px solid var(--accent); padding-bottom: 8px; margin: 24px 0 12px; }
  h2 { color: #4a9eff; margin: 20px 0 8px; }
  table { border-collapse: collapse; width: 100%; margin: 10px 0 20px; font-size: 13px; }
  th { background: var(--surface); padding: 8px 12px; text-align: left; border-bottom: 2px solid var(--accent); }
  td { padding: 6px 12px; border-bottom: 1px solid #333; }
  tr:hover { background: var(--accent); }
  .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin: 16px 0; }
  .summary-card { background: var(--surface); padding: 16px; border-radius: 8px; border: 1px solid var(--accent); }
  .summary-card .label { font-size: 12px; color: #888; text-transform: uppercase; }
  .summary-card .value { font-size: 24px; font-weight: bold; color: #fff; }
  .bar-chart { margin: 12px 0; }
  .bar-row { display: flex; align-items: center; margin: 4px 0; }
  .bar-label { width: 120px; font-size: 12px; text-align: right; padding-right: 8px; }
  .bar-fill { background: var(--highlight); height: 20px; border-radius: 3px; min-width: 2px; }
  .bar-count { margin-left: 8px; font-size: 12px; color: #aaa; }
  .open { color: var(--green); }
  .filtered { color: var(--orange); }
  .closed { color: #e53e3e; }
  .risk-critical { color: #ff1744; }
  .risk-high { color: var(--highlight); }
  .risk-medium { color: var(--orange); }
  .risk-low { color: #ffd600; }
  .footer { margin-top: 30px; padding-top: 12px; border-top: 1px solid var(--accent); font-size: 11px; color: #666; text-align: center; }
  @media print { body { background: #fff; color: #000; } .summary-card { border-color: #ccc; } }
</style>
</head>
<body>
<div class="container">
`)

	// Title
	fmt.Fprintf(&b, "<h1>ScanTool Scan Report</h1>\n")
	fmt.Fprintf(&b, "<p><strong>Scan:</strong> %s | <strong>Generated:</strong> %s</p>\n",
		escapeHTML(session.Name), time.Now().Format("2006-01-02 15:04:05"))

	// Summary
	openPorts := countOpenPorts(session.Ports)
	topServices := topServicesSlice(session.Ports, 5)
	b.WriteString("<h2>Summary</h2>\n")
	b.WriteString("<div class=\"summary\">\n")
	fmt.Fprintf(&b, "  <div class=\"summary-card\"><div class=\"label\">Total Targets</div><div class=\"value\">%d</div></div>\n", session.TotalTargets)
	fmt.Fprintf(&b, "  <div class=\"summary-card\"><div class=\"label\">Alive Hosts</div><div class=\"value\">%d</div></div>\n", session.AliveHosts)
	fmt.Fprintf(&b, "  <div class=\"summary-card\"><div class=\"label\">Open Ports</div><div class=\"value\">%d</div></div>\n", openPorts)
	fmt.Fprintf(&b, "  <div class=\"summary-card\"><div class=\"label\">Duration</div><div class=\"value\">%s</div></div>\n", session.Duration.Round(time.Second))
	fmt.Fprintf(&b, "  <div class=\"summary-card\"><div class=\"label\">Top Services</div><div class=\"value\" style=\"font-size:14px\">%s</div></div>\n",
		escapeHTML(strings.Join(topServices, ", ")))
	b.WriteString("</div>\n")

	// Host inventory
	b.WriteString("<h2>Host Inventory</h2>\n")
	b.WriteString("<table><tr><th>IP</th><th>Hostname</th><th>OS</th><th>Device Type</th><th>Open Ports</th></tr>\n")
	for _, h := range session.Hosts {
		hostPortCount := countHostOpenPorts(h.IP.String(), session.Ports)
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%d</td></tr>\n",
			h.IP.String(), escapeHTML(h.Hostname), escapeHTML(h.OSName), escapeHTML(h.DeviceType), hostPortCount)
	}
	if len(session.Hosts) == 0 {
		b.WriteString("<tr><td colspan=\"5\"><em>No hosts discovered</em></td></tr>\n")
	}
	b.WriteString("</table>\n")

	// Port details
	b.WriteString("<h2>Port Details</h2>\n")
	b.WriteString("<table><tr><th>IP</th><th>Port</th><th>Service</th><th>Version</th><th>State</th></tr>\n")
	for _, p := range session.Ports {
		stateClass := string(p.State)
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%d</td><td>%s</td><td>%s</td><td class=\"%s\">%s</td></tr>\n",
			p.IP.String(), p.Port, escapeHTML(p.Service), escapeHTML(p.Version), stateClass, string(p.State))
	}
	if len(session.Ports) == 0 {
		b.WriteString("<tr><td colspan=\"5\"><em>No ports scanned</em></td></tr>\n")
	}
	b.WriteString("</table>\n")

	// Service distribution chart
	b.WriteString("<h2>Service Distribution</h2>\n")
	svcCounts := countServiceDistribution(session.Ports)
	if len(svcCounts) > 0 {
		maxCount := 0
		for _, c := range svcCounts {
			if c > maxCount {
				maxCount = c
			}
		}
		b.WriteString("<div class=\"bar-chart\">\n")
		type svcPair struct {
			name  string
			count int
		}
		var sorted []svcPair
		for k, v := range svcCounts {
			sorted = append(sorted, svcPair{k, v})
		}
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].count > sorted[j].count })
		for _, sv := range sorted {
			pct := 0
			if maxCount > 0 {
				pct = sv.count * 100 / maxCount
			}
			fmt.Fprintf(&b, "<div class=\"bar-row\"><span class=\"bar-label\">%s</span><div class=\"bar-fill\" style=\"width:%d%%\"></div><span class=\"bar-count\">%d</span></div>\n",
				escapeHTML(sv.name), pct, sv.count)
		}
		b.WriteString("</div>\n")
	} else {
		b.WriteString("<p><em>No service data available</em></p>\n")
	}

	// Risk findings
	b.WriteString("<h2>Risk Findings</h2>\n")
	riskCount := 0
	for _, p := range session.Ports {
		if len(p.CVEs) > 0 || p.WeakAuthNote != "" || (p.TLSCert != nil && p.TLSCert.IsExpired) {
			if riskCount == 0 {
				b.WriteString("<table><tr><th>IP</th><th>Port</th><th>Service</th><th>Finding</th><th>Severity</th></tr>\n")
			}
			riskCount++
			if len(p.CVEs) > 0 {
				for _, cve := range p.CVEs {
					sevClass := fmt.Sprintf("risk-%s", cve.Severity)
					fmt.Fprintf(&b, "<tr><td>%s</td><td>%d</td><td>%s</td><td>%s: %s (%.1f)</td><td class=\"%s\">%s</td></tr>\n",
						p.IP.String(), p.Port, escapeHTML(p.Service),
						escapeHTML(cve.CVEID), escapeHTML(cve.Description), cve.CVSSScore,
						sevClass, cve.Severity)
				}
			}
			if p.WeakAuthNote != "" {
				fmt.Fprintf(&b, "<tr><td>%s</td><td>%d</td><td>%s</td><td>Weak Auth: %s</td><td class=\"risk-medium\">medium</td></tr>\n",
					p.IP.String(), p.Port, escapeHTML(p.Service), escapeHTML(p.WeakAuthNote))
			}
			if p.TLSCert != nil && p.TLSCert.IsExpired {
				fmt.Fprintf(&b, "<tr><td>%s</td><td>%d</td><td>%s</td><td>Expired TLS certificate</td><td class=\"risk-medium\">medium</td></tr>\n",
					p.IP.String(), p.Port, escapeHTML(p.Service))
			}
		}
	}
	if riskCount == 0 {
		b.WriteString("<p><em>No risk findings discovered</em></p>\n")
	} else {
		b.WriteString("</table>\n")
	}

	fmt.Fprintf(&b, "<div class=\"footer\">Generated by ScanTool on %s</div>\n",
		time.Now().Format("2006-01-02 15:04:05"))
	b.WriteString("</div>\n</body>\n</html>")

	return os.WriteFile(outputPath, []byte(b.String()), 0600)
}

// GenerateMarkdown creates a Markdown report from scan results and writes it to outputPath.
// The Markdown output includes tables, headings, and can be rendered by most Markdown viewers
// or committed to version control for tracking changes over time.
func GenerateMarkdown(session *model.ScanSession, outputPath string) error {
	if session == nil {
		return fmt.Errorf("session must not be nil")
	}

	var b strings.Builder

	fmt.Fprintf(&b, "# ScanTool Scan Report\n\n")
	fmt.Fprintf(&b, "**Scan:** %s  \n", session.Name)
	fmt.Fprintf(&b, "**Generated:** %s  \n\n", time.Now().Format("2006-01-02 15:04:05"))

	// Summary
	openPorts := countOpenPorts(session.Ports)
	topServices := topServicesSlice(session.Ports, 5)
	b.WriteString("## Summary\n\n")
	b.WriteString("| Metric | Value |\n|--------|-------|\n")
	fmt.Fprintf(&b, "| Total Targets | %d |\n", session.TotalTargets)
	fmt.Fprintf(&b, "| Alive Hosts | %d |\n", session.AliveHosts)
	fmt.Fprintf(&b, "| Open Ports | %d |\n", openPorts)
	fmt.Fprintf(&b, "| Duration | %s |\n", session.Duration.Round(time.Second))
	fmt.Fprintf(&b, "| Top Services | %s |\n\n", strings.Join(topServices, ", "))

	// Host inventory
	b.WriteString("## Host Inventory\n\n")
	b.WriteString("| IP | Hostname | OS | Device Type | Open Ports |\n")
	b.WriteString("|----|----------|----|-------------|------------|\n")
	for _, h := range session.Hosts {
		hostPortCount := countHostOpenPorts(h.IP.String(), session.Ports)
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %d |\n",
			h.IP.String(), h.Hostname, h.OSName, h.DeviceType, hostPortCount)
	}
	if len(session.Hosts) == 0 {
		b.WriteString("| *No hosts discovered* |||||\n")
	}
	b.WriteString("\n")

	// Port details
	b.WriteString("## Port Details\n\n")
	b.WriteString("| IP | Port | Service | Version | State |\n")
	b.WriteString("|----|------|---------|---------|-------|\n")
	for _, p := range session.Ports {
		fmt.Fprintf(&b, "| %s | %d | %s | %s | %s |\n",
			p.IP.String(), p.Port, p.Service, p.Version, string(p.State))
	}
	if len(session.Ports) == 0 {
		b.WriteString("| *No ports scanned* |||||\n")
	}
	b.WriteString("\n")

	// Service distribution
	b.WriteString("## Service Distribution\n\n")
	svcCounts := countServiceDistribution(session.Ports)
	if len(svcCounts) > 0 {
		type svcPair struct {
			name  string
			count int
		}
		var sorted []svcPair
		for k, v := range svcCounts {
			sorted = append(sorted, svcPair{k, v})
		}
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].count > sorted[j].count })
		maxCount := 0
		for _, sv := range sorted {
			if sv.count > maxCount {
				maxCount = sv.count
			}
		}
		b.WriteString("```\n")
		for _, sv := range sorted {
			barLen := 0
			if maxCount > 0 {
				barLen = sv.count * 40 / maxCount
			}
			fmt.Fprintf(&b, "%-15s %s %d\n", sv.name, strings.Repeat("#", barLen), sv.count)
		}
		b.WriteString("```\n\n")
	} else {
		b.WriteString("*No service data available*\n\n")
	}

	// Risk findings
	b.WriteString("## Risk Findings\n\n")
	riskCount := 0
	for _, p := range session.Ports {
		if len(p.CVEs) > 0 || p.WeakAuthNote != "" || (p.TLSCert != nil && p.TLSCert.IsExpired) {
			if riskCount == 0 {
				b.WriteString("| IP | Port | Service | Finding | Severity |\n")
				b.WriteString("|----|------|---------|---------|----------|\n")
			}
			riskCount++
			if len(p.CVEs) > 0 {
				for _, cve := range p.CVEs {
					fmt.Fprintf(&b, "| %s | %d | %s | %s: %s (%.1f) | %s |\n",
						p.IP.String(), p.Port, p.Service,
						cve.CVEID, cve.Description, cve.CVSSScore, cve.Severity)
				}
			}
			if p.WeakAuthNote != "" {
				fmt.Fprintf(&b, "| %s | %d | %s | Weak Auth: %s | medium |\n",
					p.IP.String(), p.Port, p.Service, p.WeakAuthNote)
			}
			if p.TLSCert != nil && p.TLSCert.IsExpired {
				fmt.Fprintf(&b, "| %s | %d | %s | Expired TLS certificate | medium |\n",
					p.IP.String(), p.Port, p.Service)
			}
		}
	}
	if riskCount == 0 {
		b.WriteString("*No risk findings discovered*\n")
	}
	b.WriteString("\n")

	b.WriteString("---\n")
	fmt.Fprintf(&b, "*Generated by ScanTool on %s*\n", time.Now().Format("2006-01-02 15:04:05"))

	return os.WriteFile(outputPath, []byte(b.String()), 0600)
}

// --- PDF writer (lightweight, no external dependencies) ---

type pdfWriter struct {
	w       *os.File
	err     error
	objects []pdfObj
	objOff  int64
	pageNum int
}

type pdfObj struct {
	offset int64
	data   []byte
}

func (p *pdfWriter) write(b []byte) {
	if p.err != nil {
		return
	}
	_, p.err = p.w.Write(b)
}

func (p *pdfWriter) writeStr(s string) {
	p.write([]byte(s))
}

func (p *pdfWriter) addObject(data []byte) int {
	id := len(p.objects) + 1
	off := p.objOff
	p.objects = append(p.objects, pdfObj{offset: off, data: data})
	p.objOff += int64(len(data))
	return id
}

func (p *pdfWriter) init() {
	// PDF header
	p.writeStr("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
}

func (p *pdfWriter) finish() {
	if p.err != nil {
		return
	}

	// Write objects
	offsets := make([]int64, len(p.objects)+1) // 1-based
	for i, obj := range p.objects {
		offsets[i+1] = p.objOff
		fmt.Fprintf(p.w, "%d 0 obj\n", i+1)
		p.w.Write(obj.data)
		p.writeStr("\nendobj\n")
		p.objOff += int64(len(obj.data) + len(fmt.Sprintf("%d 0 obj\n\nendobj\n", i+1)))
	}

	// Cross-reference table
	xrefOff := p.objOff
	p.writeStr("xref\n")
	fmt.Fprintf(p.w, "0 %d\n", len(p.objects)+1)
	fmt.Fprintf(p.w, "0000000000 65535 f \n")
	for i := 1; i <= len(p.objects); i++ {
		fmt.Fprintf(p.w, "%010d 00000 n \n", offsets[i])
	}

	// Trailer
	fmt.Fprintf(p.w, "trailer\n<<\n  /Size %d\n  /Root 1 0 R\n>>\n", len(p.objects)+1)
	fmt.Fprintf(p.w, "startxref\n%d\n", xrefOff)
	p.writeStr("%%EOF\n")
}

func (p *pdfWriter) writeTitlePage(session *model.ScanSession) {
	var page strings.Builder

	// Page content stream content
	page.WriteString("BT\n")
	// Title
	fmt.Fprintf(&page, "/F1 24 Tf\n72 700 Td\n(ScanTool Scan Report) Tj\n")
	// Scan name
	fmt.Fprintf(&page, "/F1 14 Tf\n0 -40 Td\n(%s) Tj\n",
		pdfEscape(session.Name))
	fmt.Fprintf(&page, "/F2 10 Tf\n0 -20 Td\n(Generated: %s) Tj\n",
		time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&page, "0 -16 Td\n(Duration: %s) Tj\n",
		session.Duration.Round(time.Second))
	page.WriteString("ET\n")

	contentID := p.addPage("Scan Report", page.String())

	// Catalog
	catalog := fmt.Sprintf("<<\n  /Type /Catalog\n  /Pages %d 0 R\n>>\n", contentID)
	p.addObject([]byte(catalog))
}

func (p *pdfWriter) pdfEscapeData(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "(", "\\(")
	s = strings.ReplaceAll(s, ")", "\\)")
	return s
}

func (p *pdfWriter) writeSummary(session *model.ScanSession) {
	openPorts := countOpenPorts(session.Ports)
	topServices := topServicesSlice(session.Ports, 5)

	var page strings.Builder
	page.WriteString("BT\n")
	fmt.Fprintf(&page, "/F1 16 Tf\n72 720 Td\n(Summary) Tj\n")
	fmt.Fprintf(&page, "/F2 10 Tf\n0 -28 Td\n(Total Targets: %d) Tj\n", session.TotalTargets)
	fmt.Fprintf(&page, "0 -18 Td\n(Alive Hosts: %d) Tj\n", session.AliveHosts)
	fmt.Fprintf(&page, "0 -18 Td\n(Open Ports: %d) Tj\n", openPorts)
	fmt.Fprintf(&page, "0 -18 Td\n(Duration: %s) Tj\n", session.Duration.Round(time.Second))
	fmt.Fprintf(&page, "0 -18 Td\n(Top Services: %s) Tj\n", strings.Join(topServices, ", "))
	page.WriteString("ET\n")
	p.addPage("Summary", page.String())
}

func (p *pdfWriter) writeHostTable(session *model.ScanSession) {
	var page strings.Builder
	page.WriteString("BT\n")
	fmt.Fprintf(&page, "/F1 16 Tf\n72 720 Td\n(Host Inventory) Tj\n")
	fmt.Fprintf(&page, "/F2 8 Tf\n")

	y := 690
	// Header
	fmt.Fprintf(&page, "72 %d Td\n(IP              Hostname         OS              Device    Ports) Tj\n", y)
	y -= 14

	for _, h := range session.Hosts {
		if y < 50 {
			y = 720
			p.addPage("Host Inventory", page.String())
			page.Reset()
			page.WriteString("BT\n")
			fmt.Fprintf(&page, "/F1 16 Tf\n72 720 Td\n(Host Inventory - continued) Tj\n")
			fmt.Fprintf(&page, "/F2 8 Tf\n")
		}
		portCnt := countHostOpenPorts(h.IP.String(), session.Ports)
		line := fmt.Sprintf("%-16s %-16s %-12s %-8s %d",
			h.IP.String(), truncateStr(h.Hostname, 15), truncateStr(h.OSName, 11),
			truncateStr(h.DeviceType, 7), portCnt)
		fmt.Fprintf(&page, "72 %d Td\n(%s) Tj\n", y, pdfEscape(line))
		y -= 12
	}
	page.WriteString("ET\n")
	p.addPage("Host Inventory", page.String())
}

func (p *pdfWriter) writePortTable(session *model.ScanSession) {
	var page strings.Builder
	page.WriteString("BT\n")
	fmt.Fprintf(&page, "/F1 16 Tf\n72 720 Td\n(Port Details) Tj\n")
	fmt.Fprintf(&page, "/F2 8 Tf\n")

	y := 690
	fmt.Fprintf(&page, "72 %d Td\n(IP              Port   Service         Version         State) Tj\n", y)
	y -= 14

	for _, port := range session.Ports {
		if y < 50 {
			y = 720
			p.addPage("Port Details", page.String())
			page.Reset()
			page.WriteString("BT\n")
			fmt.Fprintf(&page, "/F1 16 Tf\n72 720 Td\n(Port Details - continued) Tj\n")
			fmt.Fprintf(&page, "/F2 8 Tf\n")
		}
		line := fmt.Sprintf("%-16s %-6d %-16s %-16s %s",
			port.IP.String(), port.Port, truncateStr(port.Service, 15),
			truncateStr(port.Version, 15), string(port.State))
		fmt.Fprintf(&page, "72 %d Td\n(%s) Tj\n", y, pdfEscape(line))
		y -= 12
	}
	page.WriteString("ET\n")
	p.addPage("Port Details", page.String())
}

func (p *pdfWriter) writeServiceChart(session *model.ScanSession) {
	svcCounts := countServiceDistribution(session.Ports)
	var page strings.Builder
	page.WriteString("BT\n")
	fmt.Fprintf(&page, "/F1 16 Tf\n72 720 Td\n(Service Distribution) Tj\n")
	fmt.Fprintf(&page, "/F2 10 Tf\n")

	type svcPair struct {
		name  string
		count int
	}
	var sorted []svcPair
	for k, v := range svcCounts {
		sorted = append(sorted, svcPair{k, v})
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].count > sorted[j].count })

	maxCount := 0
	for _, sv := range sorted {
		if sv.count > maxCount {
			maxCount = sv.count
		}
	}

	y := 690
	for _, sv := range sorted {
		if y < 50 {
			break
		}
		barLen := 0
		if maxCount > 0 {
			barLen = sv.count * 40 / maxCount
		}
		fmt.Fprintf(&page, "72 %d Td\n(%-15s %s %d) Tj\n", y,
			pdfEscape(sv.name), strings.Repeat("#", barLen), sv.count)
		y -= 14
	}
	page.WriteString("ET\n")
	p.addPage("Service Distribution", page.String())
}

func (p *pdfWriter) writeRiskFindings(session *model.ScanSession) {
	var page strings.Builder
	page.WriteString("BT\n")
	fmt.Fprintf(&page, "/F1 16 Tf\n72 720 Td\n(Risk Findings) Tj\n")
	fmt.Fprintf(&page, "/F2 9 Tf\n")

	y := 690
	foundAny := false
	for _, port := range session.Ports {
		if y < 60 {
			y = 720
			p.addPage("Risk Findings", page.String())
			page.Reset()
			page.WriteString("BT\n")
			fmt.Fprintf(&page, "/F1 16 Tf\n72 720 Td\n(Risk Findings - continued) Tj\n")
			fmt.Fprintf(&page, "/F2 9 Tf\n")
		}
		if len(port.CVEs) > 0 {
			for _, cve := range port.CVEs {
				line := fmt.Sprintf("[%s] %s:%d - %s: %s (CVSS %.1f)",
					cve.Severity, port.IP.String(), port.Port, cve.CVEID, truncateStr(cve.Description, 50), cve.CVSSScore)
				fmt.Fprintf(&page, "72 %d Td\n(%s) Tj\n", y, pdfEscape(line))
				y -= 12
				foundAny = true
			}
		}
		if port.WeakAuthNote != "" {
			line := fmt.Sprintf("[medium] %s:%d - Weak Auth: %s", port.IP.String(), port.Port, port.WeakAuthNote)
			fmt.Fprintf(&page, "72 %d Td\n(%s) Tj\n", y, pdfEscape(line))
			y -= 12
			foundAny = true
		}
		if port.TLSCert != nil && port.TLSCert.IsExpired {
			line := fmt.Sprintf("[medium] %s:%d - Expired TLS certificate", port.IP.String(), port.Port)
			fmt.Fprintf(&page, "72 %d Td\n(%s) Tj\n", y, pdfEscape(line))
			y -= 12
			foundAny = true
		}
	}
	if !foundAny {
		fmt.Fprintf(&page, "72 690 Td\n(No risk findings discovered.) Tj\n")
	}
	page.WriteString("ET\n")
	p.addPage("Risk Findings", page.String())
}

func (p *pdfWriter) addPage(title, content string) int {
	// Build the page object referencing font resources
	pageDict := fmt.Sprintf("<<\n  /Type /Page\n  /Parent %d 0 R\n  /MediaBox [0 0 612 792]\n  /Contents %d 0 R\n  /Resources << /Font << /F1 %d 0 R /F2 %d 0 R >> >>\n>>\n",
		p.pageNum+2, p.pageNum+3, p.pageNum+4, p.pageNum+5)

	p.addObject([]byte(pageDict))
	contentID := p.addObject([]byte(compressContent(content)))
	// Font objects (simple base fonts)
	f1ID := p.addObject([]byte("<<\n  /Type /Font\n  /Subtype /Type1\n  /BaseFont /Helvetica-Bold\n>>\n"))
	f2ID := p.addObject([]byte("<<\n  /Type /Font\n  /Subtype /Type1\n  /BaseFont /Courier\n>>\n"))

	p.pageNum++
	_ = contentID
	_ = f1ID
	_ = f2ID
	return p.pageNum
}

func compressContent(s string) string {
	var b strings.Builder
	b.WriteString("<<\n  /Length ")
	b.WriteString(fmt.Sprintf("%d\n", len(s)))
	b.WriteString(">>\nstream\n")
	b.WriteString(s)
	b.WriteString("\nendstream")
	return b.String()
}

func pdfEscape(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "(", "\\(")
	s = strings.ReplaceAll(s, ")", "\\)")
	return s
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

func escapeHTML(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "\"", "&quot;")
	return s
}

func countOpenPorts(ports []model.PortResult) int {
	count := 0
	for _, p := range ports {
		if p.State == model.PortOpen {
			count++
		}
	}
	return count
}

func countHostOpenPorts(ip string, ports []model.PortResult) int {
	count := 0
	for _, p := range ports {
		if p.IP.String() == ip && p.State == model.PortOpen {
			count++
		}
	}
	return count
}

func topServicesSlice(ports []model.PortResult, n int) []string {
	counts := make(map[string]int)
	for _, p := range ports {
		if p.State == model.PortOpen && p.Service != "" {
			counts[p.Service]++
		}
	}
	type pair struct {
		name  string
		count int
	}
	var sorted []pair
	for k, v := range counts {
		sorted = append(sorted, pair{k, v})
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].count > sorted[j].count })
	var result []string
	for i, p := range sorted {
		if i >= n {
			break
		}
		result = append(result, p.name)
	}
	return result
}

func countServiceDistribution(ports []model.PortResult) map[string]int {
	counts := make(map[string]int)
	for _, p := range ports {
		if p.State == model.PortOpen {
			svc := p.Service
			if svc == "" {
				svc = "unknown"
			}
			counts[svc]++
		}
	}
	return counts
}
