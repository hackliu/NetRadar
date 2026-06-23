// scantool is a native desktop application for network asset discovery and port scanning.
// It provides a pure Go GUI using the Fyne toolkit with no web dependencies.
package main

import (
	"fmt"
	"os"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	fyneapp "fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"scantool/gui"
	"scantool/gui/dialogs"
	"scantool/gui/panels"
	guitheme "scantool/gui/theme"
	"scantool/internal/config"
	"scantool/internal/i18n"
	"scantool/internal/lock"
	"scantool/internal/logger"
	"scantool/internal/model"
	"scantool/internal/oui"
	"scantool/internal/scheduler"
	"scantool/internal/storage"
)

var Version = "1.0.0"

type mainApp struct {
	fyneApp     fyne.App
	window      fyne.Window
	cfgManager  *config.Manager
	log         *logger.Logger
	ouiDB       *oui.Database
	storage     *storage.Manager
	scanCtrl    *gui.ScanController
	notifier    *gui.Notifier
	sched       *scheduler.Scheduler
	lockMgr     *lock.Manager

	configPanel  *panels.ConfigPanel
	aliveTable   *panels.AliveTable
	portTable    *panels.PortTable
	statsPanel   *panels.StatsPanel
	sessionPanel *panels.SessionPanel

	progressBar *widget.ProgressBar
	statusLabel *widget.Label
	logEntry    *widget.Entry
	logFilter   *widget.Select

	pauseBtn *widget.Button
	stopBtn  *widget.Button

	scanRunning bool
	scanStarted time.Time

	done         chan struct{} // signals lock check goroutine to stop
	shuttingDown sync.Once     // ensures shutdown runs exactly once
}

func main() {
	ma := &mainApp{
		done: make(chan struct{}),
	}

	// Initialize i18n with default Chinese
	i18n.Init(i18n.LangZhCN)

	cfgManager, err := config.NewManager()
	if err != nil {
		os.Stderr.WriteString("Failed to initialize config: " + err.Error() + "\n")
		os.Exit(1)
	}
	ma.cfgManager = cfgManager
	appCfg := cfgManager.AppConfig()

	// Apply saved language setting
	if appCfg.Language == "en-US" {
		i18n.SetLang(i18n.LangEnUS)
	}

	logCfg := appCfg.LogConfig
	log, err := logger.New(logCfg, cfgManager.DataDir())
	if err != nil {
		os.Stderr.WriteString("Failed to initialize logger: " + err.Error() + "\n")
		os.Exit(1)
	}
	ma.log = log
	defer log.Close()

	log.Info("starting scantool", "version", Version)

	ouiDB, err := initOUIDB(appCfg, cfgManager)
	if err != nil {
		log.Warn("failed to load OUI database, using built-in", "error", err)
		ouiDB, _ = oui.NewDatabase("")
	}
	ma.ouiDB = ouiDB

	store, err := storage.NewManager(cfgManager.SessionsDir())
	if err != nil {
		log.Error("failed to initialize storage", "error", err)
		os.Exit(1)
	}
	ma.storage = store

	ma.scanCtrl = gui.NewScanController(ouiDB, store)

	// Create a scheduler-compatible adapter for the scan controller.
	// The scheduler expects StartScan(cfg) error while ScanController returns channels.
	schedAdapter := &schedulerScanAdapter{ctrl: ma.scanCtrl, log: log}

	// Initialize scheduler
	ma.sched = scheduler.NewScheduler(cfgManager, log, schedAdapter)
	ma.sched.SetNotificationCallback(func(taskName string, aliveHosts, openPorts int, duration time.Duration) {
		time.Sleep(100 * time.Millisecond) // Small delay for channel propagation
		if ma.notifier != nil {
			ma.notifier.ScanComplete(aliveHosts, openPorts, fmt.Sprintf("%s (scheduled: %s)", formatDurationStr(duration), taskName))
		}
	})

	// Load existing schedules
	schedPath := ma.sched.DefaultSavePath()
	if err := ma.sched.Load(schedPath); err != nil {
		log.Warn("failed to load schedules", "path", schedPath, "error", err)
	}

	// Start the scheduler
	ma.sched.Start()

	// Initialize lock manager
	lockTimeout := appCfg.LockTimeout
	if lockTimeout <= 0 {
		lockTimeout = 30 * time.Minute
	}
	ma.lockMgr = lock.NewManager(appCfg.LockPassword, lockTimeout)

	// Start periodic lock checking
	go ma.lockCheckLoop()

	fyneApp := fyneapp.NewWithID("com.netradar.app")
	ma.fyneApp = fyneApp

	applyTheme(fyneApp, appCfg.Theme)

	window := fyneApp.NewWindow(i18n.T("app.title"))
	ma.window = window
	window.Resize(fyne.NewSize(1280, 800))
	window.SetMaster()

	ma.notifier = gui.NewNotifier(fyneApp, window)

	if !appCfg.DisclaimerAccepted {
		ma.showDisclaimer(func() {
			ma.buildMainUI()
		})
	} else {
		ma.buildMainUI()
	}

	window.SetOnClosed(func() {
		ma.shutdown()
	})

	ma.setupKeyboardShortcuts()

	window.ShowAndRun()
}

func (ma *mainApp) showDisclaimer(onAccept func()) {
	disclaimerText := `SCANTOOL - Authorization Agreement

This tool is intended for authorized network security assessment,
asset management, and compliance verification only.

By using this tool you confirm:
1. You have authorization to scan the target networks.
2. You will comply with all applicable laws and regulations.
3. You will not use this tool for any illegal or unauthorized activity.
4. The tool authors assume no liability for misuse.

Unauthorized network scanning may violate laws and regulations.
Please ensure you have proper authorization before using this tool.`

	accepted := false
	check := widget.NewCheck("I have read and agree to the above terms", func(v bool) {
		accepted = v
	})

	dlg := dialog.NewCustomConfirm(i18n.T("dialog.disclaimer_title"), i18n.T("dialog.disclaimer_accept"), i18n.T("dialog.disclaimer_decline"),
		container.NewVBox(
			widget.NewLabel(disclaimerText),
			check,
		),
		func(accept bool) {
			if accept && accepted {
				ma.cfgManager.AcceptDisclaimer("1.0")
				onAccept()
			} else if !accept {
				os.Exit(0)
			}
		},
		ma.window,
	)
	dlg.Resize(fyne.NewSize(520, 420))
	dlg.Show()
}

func (ma *mainApp) buildMainUI() {
	mainMenu := ma.buildMenuBar()
	toolbar := ma.buildToolbar()

	// ---- Panels ----
	ma.configPanel = panels.NewConfigPanel(ma.window, ma.onStartScan, ma.onStopScan)

	ma.aliveTable = panels.NewAliveTable(ma.window)
	ma.aliveTable.SetOnViewDetails(func(host model.HostInfo) {
		dialogs.ShowHostDetails(host, ma.window)
	})

	ma.portTable = panels.NewPortTable(ma.window)
	ma.portTable.SetOnOpenBrowser(func(port model.PortResult) {
		ma.openInBrowser(port)
	})
	ma.portTable.SetOnHTTPPreview(func(port model.PortResult) {
		dialogs.ShowHTTPPreview(port.IP, port.Port, ma.window)
	})
	ma.portTable.SetOnSSLCert(func(port model.PortResult) {
		if port.TLSCert != nil {
			dialogs.ShowSSLCert(port.TLSCert, ma.window)
		} else {
			dialog.ShowInformation(i18n.T("dialog.no_results"), i18n.T("dialog.no_results"), ma.window)
		}
	})
	ma.portTable.SetOnFingerprintDebug(func(port model.PortResult) {
		info := fmt.Sprintf("Service: %s\nVersion: %s\nDetails: %s\nConfidence: %d%%\nTLS: %v",
			port.Service, port.Version, port.ExtraInfo, port.FingerprintConfidence, port.TLSEnabled)
		dialogs.ShowBannerPreview("Fingerprint Debug - "+fmt.Sprintf("%s:%d", port.IP.String(), port.Port), info, ma.window)
	})

	ma.statsPanel = panels.NewStatsPanel()
	ma.sessionPanel = panels.NewSessionPanel(ma.storage, ma.window)

	ma.sessionPanel.SetOnLoad(func(sessionID string) {
		session, err := ma.storage.LoadSession(sessionID)
		if err != nil {
			dialog.ShowError(err, ma.window)
			return
		}
		ma.aliveTable.SetHosts(session.Hosts)
		ma.portTable.SetPorts(session.Ports)
		ma.statsPanel.Update(session.Hosts, session.Ports, session.Duration, 0)
	})

	ma.sessionPanel.SetOnRescan(func(sessionID string) {
		session, err := ma.storage.LoadSession(sessionID)
		if err != nil {
			dialog.ShowError(err, ma.window)
			return
		}
		ma.onStartScan(session.Config)
	})

	ma.sessionPanel.SetOnCompare(func(sessionAID, sessionBID string) {
		dialogs.ShowSessionDiff(sessionAID, sessionBID, ma.storage, ma.window)
	})

	ma.sessionPanel.SetOnDelete(func(sessionID string) {
		ma.log.Info("session deleted", "id", sessionID)
	})

	ma.sessionPanel.SetOnScheduler(func() {
		dialogs.ShowScheduler(ma.sched, ma.cfgManager, ma.window)
	})

	// ---- Results area with tabs ----
	resultsTabs := container.NewAppTabs(
		container.NewTabItemWithIcon(i18n.T("tab.alive_hosts"), theme.ComputerIcon(), ma.aliveTable.Content()),
		container.NewTabItemWithIcon(i18n.T("tab.port_scan"), theme.SearchIcon(), ma.portTable.Content()),
		container.NewTabItemWithIcon(i18n.T("tab.statistics"), theme.VisibilityIcon(), ma.statsPanel.Content()),
		container.NewTabItemWithIcon(i18n.T("tab.sessions"), theme.DocumentIcon(), ma.sessionPanel.Content()),
	)
	resultsTabs.SetTabLocation(container.TabLocationTop)

	// ---- Status bar with progress ----
	ma.progressBar = widget.NewProgressBar()
	ma.statusLabel = widget.NewLabel(fmt.Sprintf("%s | %s", i18n.T("status.ready"), fmt.Sprintf(i18n.T("status.found_format"), 0, 0, 0, "00:00:00")))
	statusBar := container.NewBorder(
		nil, nil,
		container.NewPadded(ma.progressBar),
		nil,
		container.NewPadded(ma.statusLabel),
	)

	// ---- Log panel with scroll ----
	logPanel := ma.buildLogPanel()
	logPanelScroll := container.NewVScroll(logPanel)
	logPanelScroll.SetMinSize(fyne.NewSize(0, 100))

	// ---- Main content: HSplit with 30/70 ratio ----
	configScroll := container.NewVScroll(ma.configPanel.Content())
	configScroll.SetMinSize(fyne.NewSize(280, 400))

	resultsScroll := container.NewVScroll(resultsTabs)
	resultsScroll.SetMinSize(fyne.NewSize(500, 400))

	split := container.NewHSplit(configScroll, resultsScroll)
	split.Offset = 0.3

	// ---- Bottom area: status + log combined ----
	bottomArea := container.NewVSplit(statusBar, logPanelScroll)
	bottomArea.Offset = 0.15

	// ---- Full layout ----
	content := container.NewBorder(
		container.NewVBox(
			container.NewPadded(toolbar),
			widget.NewSeparator(),
		),
		bottomArea,
		nil, nil,
		split,
	)

	ma.window.SetMainMenu(mainMenu)
	ma.window.SetContent(content)
	ma.window.SetMaster()
}

func (ma *mainApp) buildMenuBar() *fyne.MainMenu {
	fileMenu := fyne.NewMenu(i18n.T("menu.file"),
		fyne.NewMenuItem(i18n.T("menu.new_scan")+"\tCtrl+N", nil),
		fyne.NewMenuItem(i18n.T("menu.save_session")+"\tCtrl+S", func() {
			session := ma.scanCtrl.CreateSession()
			if session.ID != "" {
				if err := ma.storage.SaveSession(session); err != nil {
					dialog.ShowError(err, ma.window)
				} else {
					ma.sessionPanel.Refresh()
					dialog.ShowInformation(i18n.T("dialog.save_session"), i18n.T("dialog.save_success"), ma.window)
				}
			}
		}),
		fyne.NewMenuItemSeparator(),
		fyne.NewMenuItem(i18n.T("menu.export")+"\tCtrl+E", func() {
			hosts, ports := ma.scanCtrl.GetResults()
			dialogs.ShowExport(hosts, ports, ma.window)
		}),
		fyne.NewMenuItemSeparator(),
		fyne.NewMenuItem(i18n.T("menu.exit")+"\tCtrl+Q", func() {
			ma.shutdown()
			ma.window.Close()
		}),
	)

	settingsMenu := fyne.NewMenu(i18n.T("menu.settings"),
		fyne.NewMenuItem(i18n.T("dialog.settings")+"...", func() {
			dialogs.ShowSettings(ma.cfgManager, ma.window)
		}),
	)

	toolsMenu := fyne.NewMenu(i18n.T("menu.tools"),
		fyne.NewMenuItem(i18n.T("menu.update_fingerprints")+"\tF5", func() {
			dialogs.ShowFingerprintUpdate(ma.cfgManager.DataDir(), ma.window)
		}),
		fyne.NewMenuItemSeparator(),
		fyne.NewMenuItem(i18n.T("menu.utilities")+"...", func() {
			dialogs.ShowUtilities(ma.window)
		}),
		fyne.NewMenuItem(i18n.T("menu.scheduled_tasks")+"...", func() {
			dialogs.ShowScheduler(ma.sched, ma.cfgManager, ma.window)
		}),
	)

	helpMenu := fyne.NewMenu(i18n.T("menu.help"),
		fyne.NewMenuItem(i18n.T("menu.about"), func() {
			dialog.ShowInformation(i18n.T("dialog.about"),
				"ScanTool v"+Version+"\n\n"+
					i18n.T("dialog.about_content")+"\n\n"+
					i18n.T("author.name"),
				ma.window)
		}),
	)

	return fyne.NewMainMenu(fileMenu, settingsMenu, toolsMenu, helpMenu)
}

func (ma *mainApp) buildToolbar() *fyne.Container {
	startBtn := widget.NewButtonWithIcon(i18n.T("toolbar.start"), theme.MediaPlayIcon(), ma.onStartScanButton)
	startBtn.Importance = widget.HighImportance
	ma.pauseBtn = widget.NewButtonWithIcon(i18n.T("toolbar.pause"), theme.MediaPauseIcon(), ma.onPauseScan)
	ma.pauseBtn.Disable()
	ma.stopBtn = widget.NewButtonWithIcon(i18n.T("toolbar.stop"), theme.MediaStopIcon(), ma.onStopScan)
	ma.stopBtn.Disable()

	exportBtn := widget.NewButton(i18n.T("toolbar.export"), func() {
		hosts, ports := ma.scanCtrl.GetResults()
		dialogs.ShowExport(hosts, ports, ma.window)
	})
	updateBtn := widget.NewButton(i18n.T("toolbar.update"), func() {
		dialogs.ShowFingerprintUpdate(ma.cfgManager.DataDir(), ma.window)
	})
	schedBtn := widget.NewButton(i18n.T("toolbar.scheduler"), func() {
		dialogs.ShowScheduler(ma.sched, ma.cfgManager, ma.window)
	})

	searchEntry := widget.NewEntry()
	searchEntry.SetPlaceHolder(i18n.T("toolbar.search_placeholder"))

	return container.NewPadded(container.NewHBox(
		startBtn, ma.pauseBtn, ma.stopBtn,
		widget.NewSeparator(),
		exportBtn, updateBtn, schedBtn,
		widget.NewSeparator(),
		searchEntry,
	))
}

func (ma *mainApp) buildLogPanel() fyne.CanvasObject {
	ma.logEntry = widget.NewMultiLineEntry()
	ma.logEntry.SetMinRowsVisible(4)
	ma.logEntry.Disable()

	ma.logFilter = widget.NewSelect([]string{i18n.T("log.all"), i18n.T("log.debug"), i18n.T("log.info"), i18n.T("log.warn"), i18n.T("log.error")}, func(s string) {})
	ma.logFilter.SetSelected(i18n.T("log.all"))

	logSearch := widget.NewEntry()
	logSearch.SetPlaceHolder(i18n.T("log.search"))

	logControls := container.NewHBox(
		widget.NewLabel(i18n.T("log.info")+":"), ma.logFilter,
		logSearch,
	)

	logListener := logger.LogEntryFunc(func(entry logger.LogEntry) {
		filterLevel := ma.logFilter.Selected
		if filterLevel != i18n.T("log.all") && filterLevel != string(entry.Level) {
			return
		}
		current := ma.logEntry.Text
		line := fmt.Sprintf("[%s] [%s] %s", entry.Time.Format("15:04:05"), entry.Level, entry.Message)
		if current != "" {
			line = current + "\n" + line
		}
		ma.logEntry.SetText(line)
	})
	ma.log.AddListener(logListener)

	return container.NewBorder(logControls, nil, nil, nil,
		container.NewScroll(ma.logEntry),
	)
}

func (ma *mainApp) onStartScanButton() {
	if ma.scanRunning {
		ma.onStopScan()
	} else {
		cfg := ma.configPanel.GetScanConfig()
		ma.onStartScan(cfg)
	}
}

func (ma *mainApp) onStartScan(cfg model.ScanConfig) {
	if ma.scanRunning {
		return
	}

	hostCh, portCh, statusCh, errCh, progressCh, err := ma.scanCtrl.StartScan(cfg)
	if err != nil {
		dialog.ShowError(err, ma.window)
		return
	}

	ma.scanRunning = true
	ma.scanStarted = time.Now()
	ma.configPanel.SetScanRunning(true)
	ma.pauseBtn.Enable()
	ma.stopBtn.Enable()

	ma.aliveTable.Clear()
	ma.portTable.Clear()
	ma.progressBar.SetValue(0)

	ma.scanCtrl.StartAutoSave()

	go ma.collectHosts(hostCh)
	go ma.collectPorts(portCh)
	go ma.collectStatus(statusCh)
	go ma.collectErrors(errCh)
	go ma.collectProgress(progressCh)
}

func (ma *mainApp) collectHosts(ch <-chan model.HostInfo) {
	for host := range ch {
		ma.aliveTable.AddHost(host)
	}
}

func (ma *mainApp) collectPorts(ch <-chan model.PortResult) {
	for port := range ch {
		ma.portTable.AddPort(port)
	}
}

func (ma *mainApp) collectStatus(ch <-chan gui.ScanStatus) {
	for status := range ch {
		ma.updateStatusBar(status)
	}
}

func (ma *mainApp) collectErrors(ch <-chan error) {
	for err := range ch {
		ma.statusLabel.SetText("Error: " + err.Error())
		ma.log.LogWithGUI(model.LogError, err.Error())
	}
}

func (ma *mainApp) collectProgress(ch <-chan gui.ScanProgress) {
	for p := range ch {
		ma.progressBar.SetValue(float64(p.ScannedCount) / float64(maxInt(1, p.TotalTargets)))
		ma.statsPanel.UpdateLive(
			p.TotalTargets, p.ScannedCount, p.AliveCount, p.OpenPortCount,
			time.Since(ma.scanStarted), 0,
		)
	}
}

func (ma *mainApp) onPauseScan() {
	if !ma.scanRunning {
		return
	}
	status := ma.scanCtrl.GetStatus()
	if status.Status == model.SessionRunning {
		ma.scanCtrl.PauseScan()
		ma.pauseBtn.SetText(i18n.T("toolbar.resume"))
		ma.notifier.ScanPaused()
	} else if status.Status == model.SessionPaused {
		ma.scanCtrl.ResumeScan()
		ma.pauseBtn.SetText(i18n.T("toolbar.pause"))
		ma.notifier.ScanResumed()
	}
}

func (ma *mainApp) onStopScan() {
	if !ma.scanRunning {
		return
	}

	ma.scanCtrl.StopScan()
	ma.scanRunning = false
	ma.configPanel.SetScanRunning(false)
	ma.pauseBtn.Disable()
	ma.stopBtn.Disable()

	ma.scanCtrl.FlushBatches()

	hosts, ports := ma.scanCtrl.GetResults()
	duration := time.Since(ma.scanStarted)
	ma.statsPanel.Update(hosts, ports, duration, 0)
	ma.progressBar.SetValue(1.0)

	openPorts := 0
	for _, p := range ports {
		if p.State == model.PortOpen {
			openPorts++
		}
	}
	ma.notifier.ScanComplete(len(hosts), openPorts, formatDurationStr(duration))

	session := ma.scanCtrl.CreateSession()
	if err := ma.storage.SaveSession(session); err != nil {
		ma.log.Error("failed to save session", "error", err)
	} else {
		ma.sessionPanel.Refresh()
	}

	ma.statusLabel.SetText(fmt.Sprintf("%s | %s",
		i18n.T("status.completed"),
		fmt.Sprintf(i18n.T("status.found_format"), len(hosts), openPorts, 0, formatDurationStr(duration))))
	ma.progressBar.SetValue(0)
}

func (ma *mainApp) updateStatusBar(status gui.ScanStatus) {
	elapsed := formatDurationStr(status.Elapsed)
	ma.statusLabel.SetText(fmt.Sprintf("%s | %s",
		i18n.T("status.running"),
		fmt.Sprintf(i18n.T("status.found_format"), status.AliveCount, status.PortCount, status.PPS, elapsed)))
	ma.progressBar.SetValue(status.Progress)
}

func (ma *mainApp) openInBrowser(port model.PortResult) {
	scheme := "http"
	if port.Port == 443 || port.Service == "https" {
		scheme = "https"
	}
	url := fmt.Sprintf("%s://%s:%d", scheme, port.IP.String(), port.Port)
	ma.log.Info("open in browser", "url", url)
	dialog.ShowInformation(i18n.T("ctx.open_browser"), "Opening "+url, ma.window)
}

func (ma *mainApp) setupKeyboardShortcuts() {
	canvas := ma.window.Canvas()

	// Ctrl+Enter to start scan
	canvas.AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyReturn, Modifier: fyne.KeyModifierControl}, func(shortcut fyne.Shortcut) {
		cfg := ma.configPanel.GetScanConfig()
		ma.onStartScan(cfg)
	})

	// Ctrl+S to save
	canvas.AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyS, Modifier: fyne.KeyModifierControl}, func(shortcut fyne.Shortcut) {
		session := ma.scanCtrl.CreateSession()
		if session.ID != "" {
			ma.storage.SaveSession(session)
			ma.sessionPanel.Refresh()
		}
	})

	// Ctrl+E to export
	canvas.AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyE, Modifier: fyne.KeyModifierControl}, func(shortcut fyne.Shortcut) {
		hosts, ports := ma.scanCtrl.GetResults()
		dialogs.ShowExport(hosts, ports, ma.window)
	})

	// Ctrl+Q to quit
	canvas.AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyQ, Modifier: fyne.KeyModifierControl}, func(shortcut fyne.Shortcut) {
		ma.window.Close()
	})

	// Escape to stop
	canvas.AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyEscape}, func(shortcut fyne.Shortcut) {
		ma.onStopScan()
	})

	// F5 to update fingerprints
	canvas.AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyF5}, func(shortcut fyne.Shortcut) {
		dialogs.ShowFingerprintUpdate(ma.cfgManager.DataDir(), ma.window)
	})
}

func applyTheme(a fyne.App, themeName string) {
	a.Settings().SetTheme(guitheme.NewTheme(themeName))
}

func initOUIDB(appCfg model.AppConfig, cfgManager *config.Manager) (*oui.Database, error) {
	ouiPath := appCfg.CustomOUIPath
	if ouiPath == "" {
		ouiPath = cfgManager.FingerprintsDir() + "/oui.txt"
	}
	db, err := oui.NewDatabase(ouiPath)
	if err != nil {
		return oui.NewDatabase("")
	}
	return db, nil
}

func formatDurationStr(d time.Duration) string {
	d = d.Round(time.Second)
	h := d / time.Hour
	d -= h * time.Hour
	m := d / time.Minute
	d -= m * time.Minute
	s := d / time.Second
	return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// lockCheckLoop periodically checks whether the application should lock
// due to inactivity. It runs in a background goroutine and shows the
// lock screen overlay when the timeout is reached.
func (ma *mainApp) lockCheckLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ma.done:
			return
		case <-ticker.C:
			if ma.lockMgr.ShouldLock() {
				ma.lockMgr.Lock()
				ma.showLockScreen()
			}
		}
	}
}

// shutdown performs a comprehensive graceful shutdown of the application:
// stops active scans, cancels the lock check goroutine, stops the scheduler,
// saves schedules and window state, and closes the logger.
func (ma *mainApp) shutdown() {
	ma.shuttingDown.Do(func() {
		ma.log.Info("ScanTool exiting gracefully")

		// 1. Stop active scan and wait up to 5 seconds for goroutines
		ma.scanCtrl.Stop()

		// 2. Cancel lock check goroutine
		close(ma.done)

		// 3. Stop scheduler
		ma.sched.Stop()

		// 4. Save schedules
		if err := ma.sched.Save(ma.sched.DefaultSavePath()); err != nil {
			ma.log.Warn("failed to save schedules on exit", "error", err)
		}

		// 5. Save window state
		size := ma.window.Canvas().Size()
		ma.cfgManager.RememberWindowState(int(size.Width), int(size.Height), 0, 0)

		// 6. Close logger
		ma.log.Close()
	})
}

// showLockScreen displays a full-screen password dialog that blocks the
// application until the correct password is entered. If the dialog is
// dismissed without unlocking, it is re-shown.
func (ma *mainApp) showLockScreen() {
	passwordEntry := widget.NewPasswordEntry()
	passwordEntry.SetPlaceHolder(i18n.T("dialog.lock_prompt"))

	errorLabel := widget.NewLabel("")
	errorLabel.Importance = widget.DangerImportance

	var lockDlg dialog.Dialog

	tryUnlock := func(password string) {
		if ma.lockMgr.TryUnlock(password) {
			ma.lockMgr.RecordActivity()
			ma.log.Info("Application unlocked")
			if lockDlg != nil {
				lockDlg.Hide()
			}
		} else {
			errorLabel.SetText(i18n.T("dialog.lock_wrong"))
			passwordEntry.SetText("")
		}
	}

	unlockBtn := widget.NewButton(i18n.T("dialog.lock_unlock"), func() {
		tryUnlock(passwordEntry.Text)
	})

	passwordEntry.OnSubmitted = func(s string) {
		tryUnlock(s)
	}

	content := container.NewVBox(
		widget.NewLabel(i18n.T("dialog.lock_title")),
		widget.NewLabel("The application has been locked due to inactivity."),
		widget.NewSeparator(),
		widget.NewLabel(i18n.T("dialog.lock_prompt")),
		passwordEntry,
		errorLabel,
		unlockBtn,
	)

	lockDlg = dialog.NewCustom("ScanTool - "+i18n.T("dialog.lock_title"), i18n.T("menu.exit"), content, ma.window)
	lockDlg.Resize(fyne.NewSize(400, 250))

	lockDlg.SetOnClosed(func() {
		if ma.lockMgr.IsLocked() {
			ma.showLockScreen()
		}
	})

	lockDlg.Show()
}

// schedulerScanAdapter wraps *gui.ScanController to implement the simpler
// interface required by scheduler.Scheduler (StartScan returning only error).
// It launches the scan in a background goroutine that drains the result channels
// and auto-saves when the scan completes.
type schedulerScanAdapter struct {
	ctrl *gui.ScanController
	log  *logger.Logger
}

// StartScan starts a scan with the given configuration. It runs the scan in a
// background goroutine that drains all result channels and performs an auto-save
// when the scan finishes or is stopped.
func (a *schedulerScanAdapter) StartScan(cfg model.ScanConfig) error {
	hostCh, portCh, statusCh, errCh, progressCh, err := a.ctrl.StartScan(cfg)
	if err != nil {
		return err
	}

	go func() {
		// Drain result channels to prevent goroutine leaks
		for {
			select {
			case _, ok := <-hostCh:
				if !ok {
					hostCh = nil
				}
			case _, ok := <-portCh:
				if !ok {
					portCh = nil
				}
			case status, ok := <-statusCh:
				if !ok {
					statusCh = nil
				} else if status.Status == model.SessionCompleted || status.Status == model.SessionStopped {
					// Scan finished
					a.ctrl.FlushBatches()
					session := a.ctrl.CreateSession()
					if session.ID != "" {
						a.log.Info("scheduled scan session created", "id", session.ID, "hosts", len(session.Hosts), "ports", len(session.Ports))
					}
					return
				}
			case e, ok := <-errCh:
				if !ok {
					errCh = nil
				} else {
					a.log.LogWithGUI(model.LogError, "scheduled scan error: "+e.Error())
				}
			case p, ok := <-progressCh:
				if !ok {
					progressCh = nil
				} else if p.ScannedCount > 0 && p.TotalTargets > 0 && p.ScannedCount >= p.TotalTargets {
					// All targets processed
				}
			}
			if hostCh == nil && portCh == nil && statusCh == nil && errCh == nil && progressCh == nil {
				return
			}
		}
	}()

	return nil
}

// StopScan stops the currently running scan.
func (a *schedulerScanAdapter) StopScan() error {
	return a.ctrl.StopScan()
}
