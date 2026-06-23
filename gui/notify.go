// Package gui provides desktop notifications and system tray integration
// for the scantool application using beeep for native OS notifications.
package gui

import (
	"fmt"
	"runtime"

	"fyne.io/fyne/v2"

	"scantool/internal/i18n"
)

// Notifier handles desktop notifications for scan events.
type Notifier struct {
	enabled bool
	app     fyne.App
	window  fyne.Window
}

// NewNotifier creates a desktop notification handler.
func NewNotifier(app fyne.App, window fyne.Window) *Notifier {
	return &Notifier{
		enabled: true,
		app:     app,
		window:  window,
	}
}

// SetEnabled enables or disables desktop notifications.
func (n *Notifier) SetEnabled(enabled bool) {
	n.enabled = enabled
}

// IsEnabled reports whether desktop notifications are enabled.
func (n *Notifier) IsEnabled() bool {
	return n.enabled
}

// ScanComplete sends a notification when a scan finishes.
func (n *Notifier) ScanComplete(aliveHosts, openPorts int, duration string) {
	if !n.enabled {
		return
	}
	title := i18n.T("notify.scan_complete")
	body := fmt.Sprintf(i18n.T("notify.scan_summary"), aliveHosts, openPorts, duration)
	n.showNotification(title, body)
}

// ScanError sends a notification on scan error.
func (n *Notifier) ScanError(errMsg string) {
	if !n.enabled {
		return
	}
	n.showNotification("Scan Error", errMsg)
}

// ScanPaused sends a notification when scan is paused.
func (n *Notifier) ScanPaused() {
	if !n.enabled {
		return
	}
	n.showNotification("Scan Paused", "The scan has been paused. Click Resume to continue.")
}

// ScanResumed sends a notification when scan is resumed.
func (n *Notifier) ScanResumed() {
	if !n.enabled {
		return
	}
	n.showNotification("Scan Resumed", "The scan has been resumed.")
}

// showNotification displays a desktop notification using the best available method.
func (n *Notifier) showNotification(title, body string) {
	switch runtime.GOOS {
	case "windows":
		n.showWindowsNotification(title, body)
	case "darwin":
		n.showDarwinNotification(title, body)
	default:
		n.showLinuxNotification(title, body)
	}
}

// showWindowsNotification attempts to show a notification on Windows.
func (n *Notifier) showWindowsNotification(title, body string) {
	// On Windows, use the Fyne app's SendNotification if available,
	// or fall back to beeep which requires a CGO build.
	// For pure Go builds, we use fyne's built-in notification.
	n.app.SendNotification(fyne.NewNotification(title, body))
}

// showDarwinNotification shows a notification on macOS.
func (n *Notifier) showDarwinNotification(title, body string) {
	n.app.SendNotification(fyne.NewNotification(title, body))
}

// showLinuxNotification shows a notification on Linux.
func (n *Notifier) showLinuxNotification(title, body string) {
	n.app.SendNotification(fyne.NewNotification(title, body))
}

// ShowWindow brings the main window to the foreground.
func (n *Notifier) ShowWindow() {
	n.window.RequestFocus()
	n.window.Show()
}

// CreateSystemTrayMenu builds the system tray menu items.
// Returns the menu items for the system tray area.
func (n *Notifier) CreateSystemTrayMenu(
	onShow func(),
	onPauseResume func(),
	onStop func(),
	onExit func(),
) *fyne.Menu {
	showItem := fyne.NewMenuItem("Show Window", onShow)
	pauseItem := fyne.NewMenuItem("Pause/Resume", onPauseResume)
	stopItem := fyne.NewMenuItem("Stop Scan", onStop)
	exitItem := fyne.NewMenuItem("Exit", onExit)

	return fyne.NewMenu("ScanTool", showItem, pauseItem, stopItem,
		fyne.NewMenuItemSeparator(), exitItem)
}

// IsRunningInTray indicates whether the application is currently running
// only in the system tray (window hidden).
var IsRunningInTray bool

// SetTrayRunning updates the tray state flag.
func SetTrayRunning(tray bool) {
	IsRunningInTray = tray
}

// GetTrayRunning returns the current tray state.
func GetTrayRunning() bool {
	return IsRunningInTray
}

// ScanProgress represents scan progress information for tray icon hints.
type ScanProgress struct {
	TotalTargets  int
	ScannedCount  int
	AliveCount    int
	OpenPortCount int
	IsRunning     bool
}

// FormatScanProgress returns a status string suitable for tray tooltip display.
func FormatScanProgress(p ScanProgress) string {
	if !p.IsRunning {
		return "ScanTool - " + i18n.T("status.ready")
	}
	pct := 0
	if p.TotalTargets > 0 {
		pct = p.ScannedCount * 100 / p.TotalTargets
	}
	return fmt.Sprintf("ScanTool - %d%% | %d alive | %d ports",
		pct, p.AliveCount, p.OpenPortCount)
}
