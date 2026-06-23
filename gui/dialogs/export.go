package dialogs

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"scantool/internal/i18n"
	"scantool/internal/model"
)

// ExportDialog provides format selection and file save dialog for exporting scan results.
type ExportDialog struct {
	window fyne.Window

	formatSelect *widget.Select
	scopeSelect  *widget.Select

	hosts []model.HostInfo
	ports []model.PortResult
}

// ShowExport opens the export dialog for the given results.
func ShowExport(hosts []model.HostInfo, ports []model.PortResult, window fyne.Window) {
	ed := &ExportDialog{
		window: window,
		hosts:  hosts,
		ports:  ports,
	}

	ed.formatSelect = widget.NewSelect([]string{
		"CSV", "JSON", "Excel", "HTML",
	}, nil)
	ed.formatSelect.SetSelected("JSON")

	ed.scopeSelect = widget.NewSelect([]string{
		i18n.T("dialog.export_all"), i18n.T("dialog.export_hosts_only"), i18n.T("dialog.export_ports_only"), i18n.T("dialog.export_open_only"),
	}, nil)
	ed.scopeSelect.SetSelected(i18n.T("dialog.export_all"))

	form := &widget.Form{}
	form.Append(i18n.T("dialog.export_format"), ed.formatSelect)
	form.Append(i18n.T("dialog.export_scope"), ed.scopeSelect)

	dlg := dialog.NewCustomConfirm(i18n.T("dialog.export_title"), i18n.T("toolbar.export"), "Cancel",
		container.NewVBox(
			widget.NewLabel("Choose export format and scope:"),
			form,
		),
		func(accepted bool) {
			if accepted {
				ed.doExport()
			}
		},
		window,
	)
	dlg.Resize(fyne.NewSize(400, 250))
	dlg.Show()
}

// doExport opens a file save dialog and writes the results.
func (ed *ExportDialog) doExport() {
	format := ed.formatSelect.Selected
	// Determine file extension
	var ext string
	switch format {
	case "CSV":
		ext = ".csv"
	case "JSON":
		ext = ".json"
	case "Excel":
		ext = ".xlsx"
	case "HTML":
		ext = ".html"
	default:
		ext = ".json"
	}

	fd := dialog.NewFileSave(func(writer fyne.URIWriteCloser, err error) {
		if err != nil || writer == nil {
			if err != nil {
				dialog.ShowError(err, ed.window)
			}
			return
		}
		defer writer.Close()

		path := writer.URI().Path()
		if !strings.HasSuffix(strings.ToLower(path), ext) {
			path += ext
		}

		if err := ed.writeExport(format, path); err != nil {
			dialog.ShowError(fmt.Errorf("export failed: %w", err), ed.window)
			return
		}

		dialog.ShowInformation(i18n.T("dialog.export_complete"), fmt.Sprintf(i18n.T("dialog.export_success"), path), ed.window)
	}, ed.window)

	fd.SetFileName("scantool_results" + ext)
	fd.Show()
}

// writeExport writes results to a file in the selected format.
func (ed *ExportDialog) writeExport(format, path string) error {
	switch format {
	case "CSV":
		return ed.writeCSV(path)
	case "JSON":
		return ed.writeJSON(path)
	case "HTML":
		return ed.writeHTML(path)
	case "Excel":
		return ed.writeCSV(path) // Fallback to CSV for Excel (real XLSX would need excelize library)
	default:
		return ed.writeJSON(path)
	}
}

// writeCSV exports results as CSV.
func (ed *ExportDialog) writeCSV(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create file: %w", err)
	}
	defer f.Close()

	w := csv.NewWriter(f)
	defer w.Flush()

	scope := ed.scopeSelect.Selected

	// Write headers
	if scope == i18n.T("dialog.export_all") || scope == i18n.T("dialog.export_hosts_only") {
		w.Write([]string{"IP", "MAC", "Vendor", "Hostname", "FQDN", "OS", "Device Type", "Confidence", "Methods"})
		for _, h := range ed.hosts {
			w.Write([]string{
				h.IP.String(),
				h.MAC.String(),
				h.MACVendor,
				h.Hostname,
				h.FQDN,
				h.OSName,
				h.DeviceType,
				fmt.Sprintf("%d", h.Confidence),
				strings.Join(h.AliveMethods, ";"),
			})
		}
	}

	if scope == i18n.T("dialog.export_all") || scope == i18n.T("dialog.export_ports_only") || scope == i18n.T("dialog.export_open_only") {
		if scope == i18n.T("dialog.export_all") {
			w.Write([]string{}) // Empty separator row
		}
		w.Write([]string{"IP", "Port", "Protocol", "State", "Service", "Version", "Details", "TLS", "Scan Type"})
		for _, p := range ed.ports {
			if scope == i18n.T("dialog.export_open_only") && p.State != model.PortOpen {
				continue
			}
			tlsStr := "No"
			if p.TLSEnabled {
				tlsStr = "Yes"
			}
			w.Write([]string{
				p.IP.String(),
				fmt.Sprintf("%d", p.Port),
				p.Protocol,
				string(p.State),
				p.Service,
				p.Version,
				p.ExtraInfo,
				tlsStr,
				string(p.ScanType),
			})
		}
	}

	return nil
}

// writeJSON exports results as formatted JSON.
func (ed *ExportDialog) writeJSON(path string) error {
	scope := ed.scopeSelect.Selected

	type exportData struct {
		Hosts []model.HostInfo   `json:"hosts,omitempty"`
		Ports []model.PortResult `json:"ports,omitempty"`
	}

	data := exportData{}

	switch scope {
	case i18n.T("dialog.export_all"):
		data.Hosts = ed.hosts
		data.Ports = ed.ports
	case i18n.T("dialog.export_hosts_only"):
		data.Hosts = ed.hosts
	case i18n.T("dialog.export_ports_only"):
		data.Ports = ed.ports
	case i18n.T("dialog.export_open_only"):
		for _, p := range ed.ports {
			if p.State == model.PortOpen {
				data.Ports = append(data.Ports, p)
			}
		}
	}

	bytes, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal JSON: %w", err)
	}

	return os.WriteFile(path, bytes, 0600)
}

// writeHTML exports results as an HTML report.
func (ed *ExportDialog) writeHTML(path string) error {
	var b strings.Builder

	b.WriteString(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ScanTool Results</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 20px; background: #1a1a2e; color: #e0e0e6; }
  h1 { color: #008bd2; }
  table { border-collapse: collapse; width: 100%; margin-bottom: 20px; }
  th { background: #2a2a40; padding: 8px 12px; text-align: left; }
  td { padding: 6px 12px; border-bottom: 1px solid #444455; }
  tr:hover { background: #2a2a40; }
  .open { color: #00c853; }
  .closed { color: #e53e3e; }
  .filtered { color: #ff9800; }
</style>
</head>
<body>
<h1>ScanTool Scan Results</h1>
`)

	scope := ed.scopeSelect.Selected

	if (scope == i18n.T("dialog.export_all") || scope == i18n.T("dialog.export_hosts_only")) && len(ed.hosts) > 0 {
		b.WriteString("<h2>Alive Hosts</h2>\n")
		b.WriteString("<table><tr><th>IP</th><th>MAC</th><th>Vendor</th><th>Hostname</th><th>OS</th><th>Device Type</th><th>Methods</th></tr>\n")
		for _, h := range ed.hosts {
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
				h.IP.String(), h.MAC.String(), h.MACVendor, h.Hostname, h.OSName, h.DeviceType,
				strings.Join(h.AliveMethods, ", "))
		}
		b.WriteString("</table>\n")
	}

	if (scope == i18n.T("dialog.export_all") || scope == i18n.T("dialog.export_ports_only") || scope == i18n.T("dialog.export_open_only")) && len(ed.ports) > 0 {
		b.WriteString("<h2>Port Scan Results</h2>\n")
		b.WriteString("<table><tr><th>IP</th><th>Port</th><th>Protocol</th><th>State</th><th>Service</th><th>Version</th><th>Details</th></tr>\n")
		for _, p := range ed.ports {
			if scope == i18n.T("dialog.export_open_only") && p.State != model.PortOpen {
				continue
			}
			stateClass := string(p.State)
			if stateClass == "open" {
				stateClass = "open"
			}
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%d</td><td>%s</td><td class=\"%s\">%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
				p.IP.String(), p.Port, p.Protocol, string(p.State), string(p.State), p.Service, p.Version, p.ExtraInfo)
		}
		b.WriteString("</table>\n")
	}

	b.WriteString("</body>\n</html>")

	return os.WriteFile(path, []byte(b.String()), 0600)
}
