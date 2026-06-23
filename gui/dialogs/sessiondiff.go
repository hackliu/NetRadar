package dialogs

import (
	"fmt"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"scantool/internal/i18n"
	"scantool/internal/model"
	"scantool/internal/storage"
)

// ShowSessionDiff opens a dialog comparing two scan sessions with color-coded changes.
func ShowSessionDiff(sessionAID, sessionBID string, store *storage.Manager, window fyne.Window) {
	diff, err := store.CompareSessions(sessionAID, sessionBID)
	if err != nil {
		dialog.ShowError(fmt.Errorf("failed to compare sessions: %w", err), window)
		return
	}

	content := buildDiffContent(diff)
	scroll := container.NewVScroll(content)
	scroll.SetMinSize(fyne.NewSize(800, 500))

	title := fmt.Sprintf(i18n.T("dialog.session_diff")+": %s vs %s",
		formatSessionLabel(diff.SessionA),
		formatSessionLabel(diff.SessionB),
	)

	dlg := dialog.NewCustom(title, "Close", scroll, window)
	dlg.Resize(fyne.NewSize(850, 600))
	dlg.Show()
}

// formatSessionLabel creates a short label for a session meta.
func formatSessionLabel(meta model.SessionMeta) string {
	if meta.Name != "" {
		return meta.Name
	}
	return meta.StartTime.Format("01-02 15:04")
}

// buildDiffContent builds the comparison view content.
func buildDiffContent(diff *model.SessionDiff) fyne.CanvasObject {
	result := container.NewVBox()

	// Summary header
	summaryText := fmt.Sprintf(
		"Session A: %s (%d hosts, %d ports)\n"+
			"Session B: %s (%d hosts, %d ports)\n\n"+
			"Changes: +%d hosts, -%d hosts, +%d ports, -%d ports, %d service changes, %d OS changes",
		formatSessionLabel(diff.SessionA), diff.SessionA.AliveHosts, diff.SessionA.OpenPorts,
		formatSessionLabel(diff.SessionB), diff.SessionB.AliveHosts, diff.SessionB.OpenPorts,
		len(diff.NewHosts), len(diff.LostHosts),
		len(diff.NewPorts), len(diff.ClosedPorts),
		len(diff.ServiceChanges), len(diff.OSChanges),
	)

	summaryLabel := widget.NewLabel(summaryText)
	result.Add(summaryLabel)
	result.Add(widget.NewSeparator())

	// New hosts (green)
	if len(diff.NewHosts) > 0 {
		hostSection := buildNewHostsSection(diff.NewHosts)
		result.Add(hostSection)
		result.Add(widget.NewSeparator())
	}

	// Lost hosts (red)
	if len(diff.LostHosts) > 0 {
		lostSection := buildLostHostsSection(diff.LostHosts)
		result.Add(lostSection)
		result.Add(widget.NewSeparator())
	}

	// New ports (green)
	if len(diff.NewPorts) > 0 {
		portSection := buildNewPortsSection(diff.NewPorts)
		result.Add(portSection)
		result.Add(widget.NewSeparator())
	}

	// Closed ports (red)
	if len(diff.ClosedPorts) > 0 {
		closedSection := buildClosedPortsSection(diff.ClosedPorts)
		result.Add(closedSection)
		result.Add(widget.NewSeparator())
	}

	// Service changes (yellow)
	if len(diff.ServiceChanges) > 0 {
		svcSection := buildServiceChangesSection(diff.ServiceChanges)
		result.Add(svcSection)
		result.Add(widget.NewSeparator())
	}

	// OS changes (yellow)
	if len(diff.OSChanges) > 0 {
		osSection := buildOSChangesSection(diff.OSChanges)
		result.Add(osSection)
	}

	return result
}

// buildNewHostsSection shows newly discovered hosts with green highlight.
func buildNewHostsSection(hosts []model.HostInfo) fyne.CanvasObject {
	label := widget.NewLabel(fmt.Sprintf("New Hosts (+%d):", len(hosts)))
	label.Importance = widget.HighImportance

	var items []fyne.CanvasObject
	items = append(items, label)
	for _, h := range hosts {
		line := fmt.Sprintf("  + %s  %s  %s  %s",
			h.IP.String(),
			h.MACVendor,
			h.Hostname,
			h.OSName,
		)
		items = append(items, widget.NewLabel(line))
	}
	return container.NewVBox(items...)
}

// buildLostHostsSection shows hosts that disappeared with red highlight.
func buildLostHostsSection(hosts []model.HostInfo) fyne.CanvasObject {
	label := widget.NewLabel(fmt.Sprintf("Lost Hosts (-%d):", len(hosts)))
	label.Importance = widget.WarningImportance

	var items []fyne.CanvasObject
	items = append(items, label)
	for _, h := range hosts {
		line := fmt.Sprintf("  - %s  %s  %s  %s",
			h.IP.String(),
			h.MACVendor,
			h.Hostname,
			h.OSName,
		)
		items = append(items, widget.NewLabel(line))
	}
	return container.NewVBox(items...)
}

// buildNewPortsSection shows newly opened ports with green highlight.
func buildNewPortsSection(ports []model.PortResult) fyne.CanvasObject {
	label := widget.NewLabel(fmt.Sprintf("New Open Ports (+%d):", len(ports)))
	label.Importance = widget.HighImportance

	var items []fyne.CanvasObject
	items = append(items, label)
	for _, p := range ports {
		line := fmt.Sprintf("  + %s:%d/%s  %s  %s",
			p.IP.String(), p.Port, p.Protocol,
			p.State, p.Service,
		)
		items = append(items, widget.NewLabel(line))
	}
	return container.NewVBox(items...)
}

// buildClosedPortsSection shows ports that closed with red highlight.
func buildClosedPortsSection(ports []model.PortResult) fyne.CanvasObject {
	label := widget.NewLabel(fmt.Sprintf("Closed Ports (-%d):", len(ports)))
	label.Importance = widget.WarningImportance

	var items []fyne.CanvasObject
	items = append(items, label)
	for _, p := range ports {
		line := fmt.Sprintf("  - %s:%d/%s  %s  %s",
			p.IP.String(), p.Port, p.Protocol,
			p.State, p.Service,
		)
		items = append(items, widget.NewLabel(line))
	}
	return container.NewVBox(items...)
}

// buildServiceChangesSection shows service changes with yellow highlight.
func buildServiceChangesSection(changes []model.ServiceChange) fyne.CanvasObject {
	label := widget.NewLabel(fmt.Sprintf("Service Changes (%d):", len(changes)))
	label.Importance = widget.WarningImportance

	var items []fyne.CanvasObject
	items = append(items, label)
	for _, c := range changes {
		line := fmt.Sprintf("  ~ %s:%d/%s  %s/%s -> %s/%s  [%s]",
			c.IP.String(), c.Port, c.Protocol,
			c.OldService, c.OldVersion,
			c.NewService, c.NewVersion,
			c.ChangeType,
		)
		items = append(items, widget.NewLabel(line))
	}
	return container.NewVBox(items...)
}

// buildOSChangesSection shows OS changes with yellow highlight.
func buildOSChangesSection(changes []model.OSChange) fyne.CanvasObject {
	label := widget.NewLabel(fmt.Sprintf("OS Changes (%d):", len(changes)))
	label.Importance = widget.WarningImportance

	var items []fyne.CanvasObject
	items = append(items, label)
	for _, c := range changes {
		line := fmt.Sprintf("  ~ %s  %s -> %s",
			c.IP.String(),
			c.OldOS,
			c.NewOS,
		)
		items = append(items, widget.NewLabel(line))
	}
	return container.NewVBox(items...)
}

// FormatDuration formats a duration for display in diff views.
func FormatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
}


// stringsJoin is used for joining slices where needed.
func stringsJoin(elems []string, sep string) string {
	return strings.Join(elems, sep)
}
