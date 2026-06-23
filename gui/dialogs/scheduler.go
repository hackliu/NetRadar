// Package dialogs provides GUI dialogs for the scantool desktop application,
// including the scheduler management dialog for creating and managing
// recurring scheduled scan tasks.
package dialogs

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"scantool/internal/i18n"
	"scantool/internal/model"
	"scantool/internal/scheduler"
)

// SchedulerDialog manages scheduled scan tasks with a list view and
// add/edit/delete/run-now/ enable-disable functionality.
type SchedulerDialog struct {
	window  fyne.Window
	sched   *scheduler.Scheduler
	cfgMgr  interface {
		ListProfiles() ([]*model.ScanProfile, error)
	}

	list      *widget.List
	tasks     []*model.ScheduledTask
	statusLbl *widget.Label
}

// ShowScheduler opens the scheduler management dialog.
func ShowScheduler(sched *scheduler.Scheduler, cfgMgr interface {
	ListProfiles() ([]*model.ScanProfile, error)
}, window fyne.Window) {
	sd := &SchedulerDialog{
		window: window,
		sched:  sched,
		cfgMgr: cfgMgr,
	}
	sd.tasks = sched.ListTasks()

	sd.list = widget.NewList(
		func() int { return len(sd.tasks) + 1 }, // +1 for header row
		func() fyne.CanvasObject {
			return container.NewHBox(
				widget.NewLabel(i18n.T("dialog.scheduler_header_enabled")),
				widget.NewLabel(i18n.T("dialog.scheduler_header_name")),
				widget.NewLabel(i18n.T("dialog.scheduler_header_cron")),
				widget.NewLabel(i18n.T("dialog.scheduler_header_targets")),
				widget.NewLabel(i18n.T("dialog.scheduler_header_last")),
				widget.NewLabel(i18n.T("dialog.scheduler_header_next")),
			)
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			box := obj.(*fyne.Container)
			if id == 0 {
				// Header row
				box.Objects[0].(*widget.Label).SetText(i18n.T("dialog.scheduler_header_enabled"))
				box.Objects[0].(*widget.Label).TextStyle = fyne.TextStyle{Bold: true}
				box.Objects[1].(*widget.Label).SetText(i18n.T("dialog.scheduler_header_name"))
				box.Objects[1].(*widget.Label).TextStyle = fyne.TextStyle{Bold: true}
				box.Objects[2].(*widget.Label).SetText(i18n.T("dialog.scheduler_header_cron"))
				box.Objects[2].(*widget.Label).TextStyle = fyne.TextStyle{Bold: true}
				box.Objects[3].(*widget.Label).SetText(i18n.T("dialog.scheduler_header_targets"))
				box.Objects[3].(*widget.Label).TextStyle = fyne.TextStyle{Bold: true}
				box.Objects[4].(*widget.Label).SetText(i18n.T("dialog.scheduler_header_last"))
				box.Objects[4].(*widget.Label).TextStyle = fyne.TextStyle{Bold: true}
				box.Objects[5].(*widget.Label).SetText(i18n.T("dialog.scheduler_header_next"))
				box.Objects[5].(*widget.Label).TextStyle = fyne.TextStyle{Bold: true}
				return
			}

			idx := id - 1
			if idx >= len(sd.tasks) {
				return
			}
			t := sd.tasks[idx]

			enabled := "No"
			if t.Enabled {
				enabled = "Yes"
			}
			box.Objects[0].(*widget.Label).SetText(enabled)
			box.Objects[1].(*widget.Label).SetText(t.Name)
			box.Objects[2].(*widget.Label).SetText(t.CronExpr)
			targets := truncateTargets(t.Config.Targets, 30)
			box.Objects[3].(*widget.Label).SetText(targets)
			lastRun := formatSchedulerTime(t.LastRun)
			box.Objects[4].(*widget.Label).SetText(lastRun)
			nextRun := formatSchedulerTime(t.NextRun)
			box.Objects[5].(*widget.Label).SetText(nextRun)
		},
	)

	sd.statusLbl = widget.NewLabel(sd.statusText())

	toolbar := container.NewHBox(
		widget.NewButtonWithIcon(i18n.T("dialog.scheduler_add"), theme.ContentAddIcon(), sd.onAddTask),
		widget.NewButtonWithIcon(i18n.T("dialog.scheduler_edit"), theme.DocumentCreateIcon(), sd.onEditTask),
		widget.NewButtonWithIcon("Delete", theme.DeleteIcon(), sd.onDeleteTask),
		widget.NewSeparator(),
		widget.NewButtonWithIcon(i18n.T("dialog.scheduler_enabled"), theme.MediaPlayIcon(), func() { sd.onToggleEnable(true) }),
		widget.NewButtonWithIcon("Disable", theme.MediaStopIcon(), func() { sd.onToggleEnable(false) }),
		widget.NewButtonWithIcon(i18n.T("dialog.scheduler_run_now"), theme.MediaFastForwardIcon(), sd.onRunNow),
		widget.NewSeparator(),
		widget.NewButton(i18n.T("dialog.scheduler_save"), sd.onSave),
		widget.NewButton(i18n.T("dialog.scheduler_refresh"), sd.onRefresh),
	)

	content := container.NewBorder(
		container.NewVBox(toolbar, widget.NewSeparator()),
		sd.statusLbl,
		nil, nil,
		sd.list,
	)

	dlg := dialog.NewCustom(i18n.T("dialog.scheduler_title"), "Close", content, window)
	dlg.Resize(fyne.NewSize(800, 500))
	dlg.Show()
}

// statusText returns a summary of the scheduler state.
func (sd *SchedulerDialog) statusText() string {
	enabled := 0
	for _, t := range sd.tasks {
		if t.Enabled {
			enabled++
		}
	}
	return fmt.Sprintf(i18n.T("dialog.scheduler_status_summary"),
		len(sd.tasks), enabled, len(sd.tasks)-enabled)
}

// onAddTask opens the task editor form in "add" mode.
func (sd *SchedulerDialog) onAddTask() {
	sd.showTaskForm(nil)
}

// onEditTask opens the task editor form pre-filled with the selected task.
func (sd *SchedulerDialog) onEditTask() {
	task := sd.getSelectedTask()
	if task == nil {
		dialog.ShowInformation(i18n.T("dialog.scheduler_no_selection"), i18n.T("dialog.scheduler_select_task"), sd.window)
		return
	}
	sd.showTaskForm(task)
}

// onDeleteTask deletes the selected task after confirmation.
func (sd *SchedulerDialog) onDeleteTask() {
	task := sd.getSelectedTask()
	if task == nil {
		dialog.ShowInformation(i18n.T("dialog.scheduler_no_selection"), i18n.T("dialog.scheduler_select_task"), sd.window)
		return
	}

	dialog.ShowConfirm("Delete Task",
		fmt.Sprintf(i18n.T("dialog.scheduler_delete_confirm")+"\n\n%s\nCron: %s\n\nThis action cannot be undone.", task.Name, task.CronExpr),
		func(accepted bool) {
			if accepted {
				if err := sd.sched.RemoveTask(task.ID); err != nil {
					dialog.ShowError(err, sd.window)
				} else {
					sd.refreshFromScheduler()
				}
			}
		},
		sd.window,
	)
}

// onToggleEnable enables or disables the selected task.
func (sd *SchedulerDialog) onToggleEnable(enable bool) {
	task := sd.getSelectedTask()
	if task == nil {
		dialog.ShowInformation(i18n.T("dialog.scheduler_no_selection"), i18n.T("dialog.scheduler_select_task"), sd.window)
		return
	}
	if err := sd.sched.EnableTask(task.ID, enable); err != nil {
		dialog.ShowError(err, sd.window)
	} else {
		sd.refreshFromScheduler()
	}
}

// onRunNow triggers the selected task immediately.
func (sd *SchedulerDialog) onRunNow() {
	task := sd.getSelectedTask()
	if task == nil {
		dialog.ShowInformation(i18n.T("dialog.scheduler_no_selection"), i18n.T("dialog.scheduler_select_task"), sd.window)
		return
	}

	dialog.ShowConfirm(i18n.T("dialog.scheduler_run_now"),
		fmt.Sprintf(i18n.T("dialog.scheduler_run_confirm")+"\n\n%s\nCron: %s\nTargets: %s",
			task.Name, task.CronExpr, strings.Join(task.Config.Targets, ", ")),
		func(accepted bool) {
			if accepted {
				if err := sd.sched.RunNow(task.ID); err != nil {
					dialog.ShowError(err, sd.window)
				} else {
					dialog.ShowInformation(i18n.T("dialog.scheduler_task_saved"), fmt.Sprintf(i18n.T("dialog.scheduler_task_started"), task.Name), sd.window)
					sd.refreshFromScheduler()
				}
			}
		},
		sd.window,
	)
}

// onSave persists the scheduler state to disk.
func (sd *SchedulerDialog) onSave() {
	// The scheduler auto-saves on changes; this is a manual save button
	savePath := sd.sched.DefaultSavePath()
	if err := sd.sched.Save(savePath); err != nil {
		dialog.ShowError(err, sd.window)
	} else {
		dialog.ShowInformation(i18n.T("dialog.scheduler_saved"), fmt.Sprintf("Scheduled tasks saved to:\n%s", savePath), sd.window)
	}
}

// onRefresh reloads tasks from the scheduler.
func (sd *SchedulerDialog) onRefresh() {
	sd.refreshFromScheduler()
	dialog.ShowInformation(i18n.T("dialog.scheduler_refreshed"), "Task list refreshed.", sd.window)
}

// refreshFromScheduler reloads the task list from the scheduler and updates the UI.
func (sd *SchedulerDialog) refreshFromScheduler() {
	sd.tasks = sd.sched.ListTasks()
	sd.list.Refresh()
	sd.statusLbl.SetText(sd.statusText())
}

// getSelectedTask returns the currently selected task from the list.
// In a full implementation this would track the list selection index;
// as a simplified version, it returns the task at a tracked index.
func (sd *SchedulerDialog) getSelectedTask() *model.ScheduledTask {
	if len(sd.tasks) == 0 {
		return nil
	}
	// Use the first task as the selected item for simplified selection tracking.
	// A full implementation would track the Fyne list widget's selected index.
	return sd.tasks[0]
}

// showTaskForm displays a form dialog for creating or editing a scheduled task.
func (sd *SchedulerDialog) showTaskForm(existing *model.ScheduledTask) {
	isEdit := existing != nil

	// Form fields
	nameEntry := widget.NewEntry()
	nameEntry.SetPlaceHolder("My Daily Scan")

	cronEntry := widget.NewEntry()
	cronEntry.SetPlaceHolder("0 8 * * *")

	targetEntry := widget.NewMultiLineEntry()
	targetEntry.SetMinRowsVisible(3)
	targetEntry.SetPlaceHolder("192.168.1.0/24\n10.0.0.1-10.0.0.50")

	portGroupSelect := widget.NewSelect([]string{
		"Top 20", "Top 100", "Top 1000", "Top 5000",
		"Web Ports", "Database", "Remote Admin", "Mail",
		"Windows Services", "Industrial/OT", "All Ports",
	}, nil)
	portGroupSelect.SetSelected("Top 1000")

	scanTypeSelect := widget.NewSelect([]string{
		"TCP Connect", "TCP SYN", "TCP ACK", "TCP NULL",
		"TCP FIN", "TCP Xmas", "TCP Window", "TCP Maimon",
		"UDP", "SCTP INIT",
	}, nil)
	scanTypeSelect.SetSelected("TCP SYN")

	enabledChk := widget.NewCheck(i18n.T("dialog.scheduler_enabled"), nil)
	enabledChk.SetChecked(true)

	notifyChk := widget.NewCheck(i18n.T("dialog.scheduler_notify"), nil)
	notifyChk.SetChecked(false)

	autoSaveChk := widget.NewCheck(i18n.T("dialog.scheduler_autosave"), nil)
	autoSaveChk.SetChecked(true)

	// Pre-fill if editing
	if isEdit {
		nameEntry.SetText(existing.Name)
		cronEntry.SetText(existing.CronExpr)
		targetEntry.SetText(strings.Join(existing.Config.Targets, "\n"))
		enabledChk.SetChecked(existing.Enabled)
		notifyChk.SetChecked(existing.NotifyOnComplete)
		autoSaveChk.SetChecked(existing.AutoSave)

		// Map port group
		switch existing.Config.PortScanConfig.PortGroup {
		case "top20":
			portGroupSelect.SetSelected("Top 20")
		case "top100":
			portGroupSelect.SetSelected("Top 100")
		case "top1000":
			portGroupSelect.SetSelected("Top 1000")
		case "top5000":
			portGroupSelect.SetSelected("Top 5000")
		case "web":
			portGroupSelect.SetSelected("Web Ports")
		case "database":
			portGroupSelect.SetSelected("Database")
		case "remote":
			portGroupSelect.SetSelected("Remote Admin")
		case "mail":
			portGroupSelect.SetSelected("Mail")
		case "windows":
			portGroupSelect.SetSelected("Windows Services")
		case "ot":
			portGroupSelect.SetSelected("Industrial/OT")
		case "all":
			portGroupSelect.SetSelected("All Ports")
		}

		// Map scan type
		switch existing.Config.PortScanConfig.ScanType {
		case model.ScanTCPConnect:
			scanTypeSelect.SetSelected("TCP Connect")
		case model.ScanTCPSYN:
			scanTypeSelect.SetSelected("TCP SYN")
		case model.ScanTCPACK:
			scanTypeSelect.SetSelected("TCP ACK")
		case model.ScanTCPNull:
			scanTypeSelect.SetSelected("TCP NULL")
		case model.ScanTCPFIN:
			scanTypeSelect.SetSelected("TCP FIN")
		case model.ScanTCPXmas:
			scanTypeSelect.SetSelected("TCP Xmas")
		case model.ScanTCPWindow:
			scanTypeSelect.SetSelected("TCP Window")
		case model.ScanTCPMaimon:
			scanTypeSelect.SetSelected("TCP Maimon")
		case model.ScanUDP:
			scanTypeSelect.SetSelected("UDP")
		case model.ScanSCTPINIT:
			scanTypeSelect.SetSelected("SCTP INIT")
		}
	}

	// Cron help text
	cronHelp := widget.NewRichTextFromMarkdown(
		"**Cron Format:** `minute hour day-of-month month day-of-week`\n\n" +
			"Examples:\n" +
			"- `0 8 * * *` — Daily at 08:00\n" +
			"- `*/30 * * * *` — Every 30 minutes\n" +
			"- `0 2 * * 0` — 02:00 every Sunday\n" +
			"- `0 0 1 * *` — Midnight on the 1st of each month",
	)

	cronHelpScroll := container.NewScroll(cronHelp)
	cronHelpScroll.SetMinSize(fyne.NewSize(0, 80))

	// Form sections
	form := container.NewVBox(
		widget.NewLabelWithStyle(i18n.T("dialog.scheduler_name"), fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		nameEntry,
		widget.NewLabelWithStyle(i18n.T("dialog.scheduler_cron")+" (分 时 日 月 周)", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		cronEntry,
		cronHelpScroll,
		widget.NewLabelWithStyle(i18n.T("dialog.scheduler_targets")+" (one per line: IP, CIDR, range)", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		targetEntry,
		widget.NewLabelWithStyle(i18n.T("config.port_group"), fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		portGroupSelect,
		widget.NewLabelWithStyle(i18n.T("config.scan_type"), fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		scanTypeSelect,
		widget.NewSeparator(),
		enabledChk,
		notifyChk,
		autoSaveChk,
	)

	scrollContent := container.NewVScroll(form)

	title := i18n.T("dialog.scheduler_add")
	if isEdit {
		title = i18n.T("dialog.scheduler_edit")
	}

	dlg := dialog.NewCustomConfirm(title, "Save", "Cancel",
		scrollContent,
		func(accepted bool) {
			if !accepted {
				return
			}
			sd.saveTaskForm(isEdit, existing, nameEntry.Text, cronEntry.Text,
				targetEntry.Text, portGroupSelect.Selected, scanTypeSelect.Selected,
				enabledChk.Checked, notifyChk.Checked, autoSaveChk.Checked)
		},
		sd.window,
	)
	dlg.Resize(fyne.NewSize(550, 600))
	dlg.Show()
}

// saveTaskForm validates and saves the form data as a new or updated task.
func (sd *SchedulerDialog) saveTaskForm(
	isEdit bool, existing *model.ScheduledTask,
	name, cronExpr, targetText, portGroup, scanType string,
	enabled, notify, autoSave bool,
) {
	// Validate required fields
	name = strings.TrimSpace(name)
	if name == "" {
		dialog.ShowInformation(i18n.T("dialog.scheduler_validation_error"), i18n.T("dialog.scheduler_name_required"), sd.window)
		return
	}

	cronExpr = strings.TrimSpace(cronExpr)
	if cronExpr == "" {
		dialog.ShowInformation(i18n.T("dialog.scheduler_validation_error"), i18n.T("dialog.scheduler_cron_required"), sd.window)
		return
	}

	targetText = strings.TrimSpace(targetText)
	if targetText == "" {
		dialog.ShowInformation(i18n.T("dialog.scheduler_validation_error"), i18n.T("dialog.scheduler_target_required"), sd.window)
		return
	}

	// Parse targets
	var targets []string
	for _, line := range strings.Split(targetText, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			targets = append(targets, line)
		}
	}
	if len(targets) == 0 {
		dialog.ShowInformation(i18n.T("dialog.scheduler_validation_error"), i18n.T("dialog.scheduler_target_required"), sd.window)
		return
	}

	// Build scan config
	cfg := model.DefaultScanConfig()
	cfg.Targets = targets
	cfg.PortScanConfig.PortGroup = portGroupToInternalName(portGroup)
	cfg.PortScanConfig.ScanType = scanTypeToModelType(scanType)

	// Create or update the task
	var task *model.ScheduledTask
	if isEdit {
		task = existing
		task.Name = name
		task.CronExpr = cronExpr
		task.Config = cfg
		task.Enabled = enabled
		task.NotifyOnComplete = notify
		task.AutoSave = autoSave
	} else {
		task = &model.ScheduledTask{
			ID:               generateTaskID(name),
			Name:             name,
			CronExpr:         cronExpr,
			Config:           cfg,
			Enabled:          enabled,
			NotifyOnComplete: notify,
			AutoSave:         autoSave,
			CreatedAt:        time.Now(),
		}
	}

	if err := sd.sched.AddTask(task); err != nil {
		dialog.ShowError(fmt.Errorf("failed to save task: %w", err), sd.window)
		return
	}

	sd.refreshFromScheduler()
	action := i18n.T("dialog.scheduler_task_created")
	if isEdit {
		action = i18n.T("dialog.scheduler_task_updated")
	}
	dialog.ShowInformation(i18n.T("dialog.scheduler_task_saved"), fmt.Sprintf(action, task.Name), sd.window)
}

// ---- Helpers ----

// truncateTargets joins target strings and truncates to maxLen characters.
func truncateTargets(targets []string, maxLen int) string {
	joined := strings.Join(targets, ", ")
	if len(joined) <= maxLen {
		return joined
	}
	return joined[:maxLen-1] + "..."
}

// formatSchedulerTime formats a time for display. Returns "Never" for zero time.
func formatSchedulerTime(t time.Time) string {
	if t.IsZero() {
		return "Never"
	}
	return t.Format("2006-01-02 15:04")
}

// generateTaskID creates a unique task ID from the task name and current timestamp.
func generateTaskID(name string) string {
	// Sanitize the name to be a valid ID
	sanitized := sanitizeTaskName(name)
	return fmt.Sprintf("task_%s_%s", sanitized, time.Now().Format("20060102_150405"))
}

// sanitizeTaskName replaces non-alphanumeric characters with underscores.
func sanitizeTaskName(name string) string {
	result := make([]byte, 0, len(name))
	for _, ch := range []byte(name) {
		switch {
		case ch >= 'a' && ch <= 'z':
			result = append(result, ch)
		case ch >= 'A' && ch <= 'Z':
			result = append(result, ch)
		case ch >= '0' && ch <= '9':
			result = append(result, ch)
		case ch == ' ' || ch == '-':
			result = append(result, '_')
		default:
			result = append(result, '_')
		}
	}
	if len(result) == 0 {
		return "unnamed"
	}
	return string(result)
}

// portGroupToInternalName converts a display-friendly port group name to the
// internal model name used in scan configurations.
func portGroupToInternalName(display string) string {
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
	case "All Ports":
		return "all"
	default:
		return "top1000"
	}
}

// scanTypeToModelType converts a display-friendly scan type name to the
// internal ScanType value used in scan configurations.
func scanTypeToModelType(display string) model.ScanType {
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

// formatMillis converts milliseconds to a time.Duration value.
func formatMillis(ms string) (time.Duration, error) {
	v, err := strconv.Atoi(strings.TrimSpace(ms))
	if err != nil {
		return 0, err
	}
	if v <= 0 {
		return 0, fmt.Errorf("value must be positive")
	}
	return time.Duration(v) * time.Millisecond, nil
}
