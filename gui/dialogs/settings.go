package dialogs

import (
	"fmt"
	"strconv"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"scantool/internal/config"
	"scantool/internal/i18n"
	"scantool/internal/model"
)

// SettingsDialog is a tabbed settings dialog with General, Scanning, Network, and Logging tabs.
type SettingsDialog struct {
	window     fyne.Window
	cfgManager *config.Manager
	appCfg     model.AppConfig

	// General tab
	themeSelect  *widget.Select
	langSelect   *widget.Select

	// Scanning tab
	concurrencyEntry *widget.Entry
	timeoutEntry     *widget.Entry
	retriesEntry     *widget.Entry

	// Network tab
	proxyEntry   *widget.Entry
	sourceEntry  *widget.Entry

	// Logging tab
	logLevelSelect  *widget.Select
	logOutputSelect *widget.Select
	logMaxSizeEntry *widget.Entry
	logMaxAgeEntry  *widget.Entry
}

// ShowSettings opens the settings dialog.
func ShowSettings(cfgManager *config.Manager, window fyne.Window) {
	sd := &SettingsDialog{
		window:     window,
		cfgManager: cfgManager,
		appCfg:     cfgManager.AppConfig(),
	}

	tabs := container.NewAppTabs(
		container.NewTabItem(i18n.T("dialog.settings"), sd.buildGeneralTab()),
		container.NewTabItem(i18n.T("tab.statistics"), sd.buildScanningTab()),
		container.NewTabItem(i18n.T("config.source_interface"), sd.buildNetworkTab()),
		container.NewTabItem(i18n.T("log.all"), sd.buildLoggingTab()),
	)
	tabs.SetTabLocation(container.TabLocationTop)

	dlg := dialog.NewCustomConfirm(i18n.T("dialog.settings"), "Save", "Cancel",
		tabs,
		func(accepted bool) {
			if accepted {
				sd.save()
			}
		},
		window,
	)
	dlg.Resize(fyne.NewSize(550, 450))
	dlg.Show()
}

// buildGeneralTab creates the General settings tab content.
func (sd *SettingsDialog) buildGeneralTab() fyne.CanvasObject {
	form := &widget.Form{}

	sd.themeSelect = widget.NewSelect([]string{i18n.T("theme.dark"), i18n.T("theme.light")}, func(s string) {})
	if sd.appCfg.Theme == "light" {
		sd.themeSelect.SetSelected(i18n.T("theme.light"))
	} else {
		sd.themeSelect.SetSelected(i18n.T("theme.dark"))
	}

	sd.langSelect = widget.NewSelect([]string{"zh-CN", "en-US"}, func(s string) {})
	if sd.appCfg.Language == "en-US" {
		sd.langSelect.SetSelected("en-US")
	} else {
		sd.langSelect.SetSelected("zh-CN")
	}

	form.Append(i18n.T("menu.theme"), sd.themeSelect)
	form.Append(i18n.T("menu.language"), sd.langSelect)

	return form
}

// buildScanningTab creates the Scanning settings tab content.
func (sd *SettingsDialog) buildScanningTab() fyne.CanvasObject {
	form := &widget.Form{}

	sd.concurrencyEntry = widget.NewEntry()
	sd.concurrencyEntry.SetText(fmt.Sprintf("%d", sd.appCfg.MaxConcurrency))

	sd.timeoutEntry = widget.NewEntry()
	sd.timeoutEntry.SetText(fmt.Sprintf("%d", int(sd.appCfg.DefaultTimeout.Seconds())))

	sd.retriesEntry = widget.NewEntry()
	sd.retriesEntry.SetText(fmt.Sprintf("%d", sd.appCfg.DefaultRetries))

	form.Append(i18n.T("config.concurrency_label"), sd.concurrencyEntry)
	form.Append(i18n.T("config.timeout_label"), sd.timeoutEntry)
	form.Append(i18n.T("config.retries_label"), sd.retriesEntry)

	return form
}

// buildNetworkTab creates the Network settings tab content.
func (sd *SettingsDialog) buildNetworkTab() fyne.CanvasObject {
	form := &widget.Form{}

	sd.proxyEntry = widget.NewEntry()
	sd.proxyEntry.SetText(sd.appCfg.Proxy)
	sd.proxyEntry.SetPlaceHolder("http://proxy:8080")

	sd.sourceEntry = widget.NewEntry()
	sd.sourceEntry.SetPlaceHolder("auto")

	form.Append(i18n.T("menu.proxy"), sd.proxyEntry)
	form.Append(i18n.T("config.source_interface"), sd.sourceEntry)

	return form
}

// buildLoggingTab creates the Logging settings tab content.
func (sd *SettingsDialog) buildLoggingTab() fyne.CanvasObject {
	form := &widget.Form{}

	sd.logLevelSelect = widget.NewSelect([]string{"debug", "info", "warn", "error"}, func(s string) {})
	if sd.appCfg.LogConfig.Level == model.LogDebug {
		sd.logLevelSelect.SetSelected("debug")
	} else if sd.appCfg.LogConfig.Level == model.LogWarn {
		sd.logLevelSelect.SetSelected("warn")
	} else if sd.appCfg.LogConfig.Level == model.LogError {
		sd.logLevelSelect.SetSelected("error")
	} else {
		sd.logLevelSelect.SetSelected("info")
	}

	sd.logOutputSelect = widget.NewSelect([]string{"console", "file", "both"}, func(s string) {})
	if sd.appCfg.LogConfig.Output == "file" {
		sd.logOutputSelect.SetSelected("file")
	} else if sd.appCfg.LogConfig.Output == "both" {
		sd.logOutputSelect.SetSelected("both")
	} else {
		sd.logOutputSelect.SetSelected("console")
	}

	sd.logMaxSizeEntry = widget.NewEntry()
	sd.logMaxSizeEntry.SetText(fmt.Sprintf("%d", sd.appCfg.LogConfig.MaxSizeMB))

	sd.logMaxAgeEntry = widget.NewEntry()
	sd.logMaxAgeEntry.SetText(fmt.Sprintf("%d", sd.appCfg.LogConfig.MaxAgeDays))

	form.Append(i18n.T("log.info"), sd.logLevelSelect)
	form.Append("Output", sd.logOutputSelect)
	form.Append("Max Log Size (MB)", sd.logMaxSizeEntry)
	form.Append("Max Log Age (days)", sd.logMaxAgeEntry)

	return form
}

// save applies all settings changes.
func (sd *SettingsDialog) save() {
	// General
	themeName := "dark"
	if sd.themeSelect.Selected == i18n.T("theme.light") {
		themeName = "light"
	}
	sd.cfgManager.SetTheme(themeName)

	langName := "zh-CN"
	if sd.langSelect.Selected == "en-US" {
		langName = "en-US"
	}
	sd.cfgManager.SetLanguage(langName)

	// Switch i18n language at runtime
	if langName == "en-US" {
		i18n.SetLang(i18n.LangEnUS)
	} else {
		i18n.SetLang(i18n.LangZhCN)
	}

	// Scanning
	if v, err := strconv.Atoi(sd.concurrencyEntry.Text); err == nil && v > 0 {
		sd.cfgManager.UpdateAppConfig(func(c *model.AppConfig) {
			c.MaxConcurrency = v
		})
	}
	if v, err := strconv.Atoi(sd.timeoutEntry.Text); err == nil && v > 0 {
		sd.cfgManager.UpdateAppConfig(func(c *model.AppConfig) {
			c.DefaultTimeout = time.Duration(v) * time.Second
		})
	}
	if v, err := strconv.Atoi(sd.retriesEntry.Text); err == nil && v >= 0 {
		sd.cfgManager.UpdateAppConfig(func(c *model.AppConfig) {
			c.DefaultRetries = v
		})
	}

	// Network
	sd.cfgManager.UpdateProxy(sd.proxyEntry.Text)

	// Logging
	sd.cfgManager.UpdateAppConfig(func(c *model.AppConfig) {
		switch sd.logLevelSelect.Selected {
		case "debug":
			c.LogConfig.Level = model.LogDebug
		case "warn":
			c.LogConfig.Level = model.LogWarn
		case "error":
			c.LogConfig.Level = model.LogError
		default:
			c.LogConfig.Level = model.LogInfo
		}
		c.LogConfig.Output = sd.logOutputSelect.Selected
		if v, err := strconv.Atoi(sd.logMaxSizeEntry.Text); err == nil && v > 0 {
			c.LogConfig.MaxSizeMB = v
		}
		if v, err := strconv.Atoi(sd.logMaxAgeEntry.Text); err == nil && v > 0 {
			c.LogConfig.MaxAgeDays = v
		}
	})

	dialog.ShowInformation("Settings Saved", i18n.T("dialog.restart_required"), sd.window)
}
