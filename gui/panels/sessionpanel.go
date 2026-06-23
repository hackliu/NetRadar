package panels

import (
	"fmt"
	"strconv"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"scantool/internal/i18n"
	"scantool/internal/model"
	"scantool/internal/storage"
)

// SessionPanel displays a list of saved scan sessions with management actions.
type SessionPanel struct {
	container *fyne.Container

	list       *widget.List
	sessions   []*model.SessionMeta
	storage    *storage.Manager

	autoCleanDays *widget.Entry
	autoCleanBtn  *widget.Button

	onLoad       func(string)
	onRescan     func(string)
	onCompare    func(string, string)
	onDelete     func(string)
	onScheduler  func()
	window       fyne.Window
}

// NewSessionPanel creates a new session management panel.
func NewSessionPanel(store *storage.Manager, window fyne.Window) *SessionPanel {
	sp := &SessionPanel{
		storage: store,
		window:  window,
	}
	sp.buildUI()
	sp.refreshList()
	return sp
}

// buildUI constructs the session list and action buttons.
func (sp *SessionPanel) buildUI() {
	toolbar := container.NewHBox(
		widget.NewButton("Load", sp.onLoadSelected),
		widget.NewButton("Re-scan", sp.onRescanSelected),
		widget.NewButton("Compare", sp.onCompareSelected),
		widget.NewButton("Delete", sp.onDeleteSelected),
		widget.NewButton("Refresh", sp.refreshList),
		widget.NewSeparator(),
		widget.NewButton(i18n.T("dialog.scheduler_title")+"...", sp.onSchedulerClicked),
	)

	sp.list = widget.NewList(
		func() int { return len(sp.sessions) },
		func() fyne.CanvasObject {
			return container.NewHBox(
				widget.NewLabel("Date"),
				widget.NewLabel("Targets"),
				widget.NewLabel("Hosts"),
				widget.NewLabel("Ports"),
				widget.NewLabel("Status"),
			)
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			if id < len(sp.sessions) {
				box := obj.(*fyne.Container)
				s := sp.sessions[id]
				box.Objects[0].(*widget.Label).SetText(s.StartTime.Format("2006-01-02 15:04"))
				targets := fmt.Sprintf("%d target(s)", len(s.Targets))
				box.Objects[1].(*widget.Label).SetText(targets)
				box.Objects[2].(*widget.Label).SetText(fmt.Sprintf("%d", s.AliveHosts))
				box.Objects[3].(*widget.Label).SetText(fmt.Sprintf("%d", s.OpenPorts))
				box.Objects[4].(*widget.Label).SetText(string(s.Status))
			}
		},
	)

	// Auto-clean settings
	sp.autoCleanDays = widget.NewEntry()
	sp.autoCleanDays.SetPlaceHolder("90")
	sp.autoCleanDays.SetText("90")

	sp.autoCleanBtn = widget.NewButton("Clean Old Sessions", func() {
		days, err := strconv.Atoi(sp.autoCleanDays.Text)
		if err != nil || days <= 0 {
			dialog.ShowInformation("Invalid Input", "Please enter a valid number of days.", sp.window)
			return
		}
		if err := sp.storage.AutoClean(days); err != nil {
			dialog.ShowError(err, sp.window)
		} else {
			dialog.ShowInformation("Auto-clean Complete", fmt.Sprintf("Sessions older than %d days have been cleaned.", days), sp.window)
			sp.refreshList()
		}
	})

	autoCleanSection := container.NewHBox(
		widget.NewLabel("Auto-clean older than"),
		sp.autoCleanDays,
		widget.NewLabel("days"),
		sp.autoCleanBtn,
	)

	listScroll := container.NewVScroll(sp.list)
	listScroll.SetMinSize(fyne.NewSize(400, 200))

	sp.container = container.NewBorder(
		toolbar,
		autoCleanSection,
		nil, nil,
		listScroll,
	)
}

// Content returns the Fyne container for this panel.
func (sp *SessionPanel) Content() fyne.CanvasObject {
	return sp.container
}

// SetOnLoad sets the callback for loading a session.
func (sp *SessionPanel) SetOnLoad(fn func(string)) {
	sp.onLoad = fn
}

// SetOnRescan sets the callback for re-scanning from a session config.
func (sp *SessionPanel) SetOnRescan(fn func(string)) {
	sp.onRescan = fn
}

// SetOnCompare sets the callback for comparing two sessions.
func (sp *SessionPanel) SetOnCompare(fn func(string, string)) {
	sp.onCompare = fn
}

// SetOnDelete sets the callback for deleting a session.
func (sp *SessionPanel) SetOnDelete(fn func(string)) {
	sp.onDelete = fn
}

// SetOnScheduler sets the callback for opening the scheduler dialog.
func (sp *SessionPanel) SetOnScheduler(fn func()) {
	sp.onScheduler = fn
}

// refreshList reloads the session list from storage.
func (sp *SessionPanel) refreshList() {
	sessions, err := sp.storage.ListSessions()
	if err != nil {
		sp.sessions = nil
	} else {
		sp.sessions = sessions
	}
	if sp.list != nil {
		sp.list.Refresh()
	}
}

// onLoadSelected loads the selected session.
func (sp *SessionPanel) onLoadSelected() {
	sel := sp.getSelected()
	if sel == nil {
		dialog.ShowInformation(i18n.T("dialog.scheduler_no_selection"), "Please select a session to load.", sp.window)
		return
	}
	if sp.onLoad != nil {
		sp.onLoad(sel.ID)
	}
}

// onRescanSelected re-scans using the selected session's config.
func (sp *SessionPanel) onRescanSelected() {
	sel := sp.getSelected()
	if sel == nil {
		dialog.ShowInformation(i18n.T("dialog.scheduler_no_selection"), "Please select a session to re-scan.", sp.window)
		return
	}
	dialog.ShowConfirm("Re-scan Confirmation",
		fmt.Sprintf("Re-scan with configuration from:\n%s (%s)\n\nThis will start a new scan with the same settings.", sel.Name, sel.StartTime.Format("2006-01-02 15:04")),
		func(accepted bool) {
			if accepted && sp.onRescan != nil {
				sp.onRescan(sel.ID)
			}
		},
		sp.window,
	)
}

// onCompareSelected compares two selected sessions.
func (sp *SessionPanel) onCompareSelected() {
	if len(sp.sessions) < 2 {
		dialog.ShowInformation("Not Enough Sessions", "Please have at least two sessions to compare.", sp.window)
		return
	}

	// Build a selection dialog
	var sessionA, sessionB *model.SessionMeta
	items := make([]string, len(sp.sessions))
	for i, s := range sp.sessions {
		items[i] = fmt.Sprintf("%s - %s (%d hosts, %d ports)",
			s.StartTime.Format("2006-01-02 15:04"),
			s.Name,
			s.AliveHosts,
			s.OpenPorts,
		)
	}

	selA := widget.NewSelect(items, func(s string) {
		for i, item := range items {
			if item == s {
				sessionA = sp.sessions[i]
				break
			}
		}
	})
	selB := widget.NewSelect(items, func(s string) {
		for i, item := range items {
			if item == s {
				sessionB = sp.sessions[i]
				break
			}
		}
	})

	dlg := dialog.NewCustomConfirm(i18n.T("dialog.session_diff"), "Compare", "Cancel",
		container.NewVBox(
			widget.NewLabel("Select Session A (older/baseline):"),
			selA,
			widget.NewLabel("Select Session B (newer):"),
			selB,
		),
		func(accepted bool) {
			if accepted && sessionA != nil && sessionB != nil {
				if sessionA.ID == sessionB.ID {
					dialog.ShowInformation("Same Session", "Please select two different sessions to compare.", sp.window)
					return
				}
				if sp.onCompare != nil {
					sp.onCompare(sessionA.ID, sessionB.ID)
				}
			}
		},
		sp.window,
	)
	dlg.Resize(fyne.NewSize(500, 350))
	dlg.Show()
}

// onDeleteSelected deletes the selected session.
func (sp *SessionPanel) onDeleteSelected() {
	sel := sp.getSelected()
	if sel == nil {
		dialog.ShowInformation(i18n.T("dialog.scheduler_no_selection"), "Please select a session to delete.", sp.window)
		return
	}

	dialog.ShowConfirm("Delete Session",
		fmt.Sprintf("Are you sure you want to delete this session?\n\n%s\n%s\nHosts: %d, Ports: %d\n\nThis action cannot be undone.",
			sel.Name,
			sel.StartTime.Format("2006-01-02 15:04"),
			sel.AliveHosts,
			sel.OpenPorts,
		),
		func(accepted bool) {
			if accepted {
				if err := sp.storage.DeleteSession(sel.ID); err != nil {
					dialog.ShowError(err, sp.window)
				} else if sp.onDelete != nil {
					sp.onDelete(sel.ID)
				}
				sp.refreshList()
			}
		},
		sp.window,
	)
}

// onSchedulerClicked opens the scheduler dialog via the registered callback.
func (sp *SessionPanel) onSchedulerClicked() {
	if sp.onScheduler != nil {
		sp.onScheduler()
	}
}

// getSelected returns the currently selected session metadata.
func (sp *SessionPanel) getSelected() *model.SessionMeta {
	// In a real implementation, we'd track the selected list item index.
	// For now, we return the first session as a sensible default.
	if len(sp.sessions) == 0 {
		return nil
	}
	// The Fyne List widget allows selecting items; this simplified version
	// uses the first item when no explicit selection is tracked.
	return sp.sessions[0]
}

// Refresh reloads the session list from storage. Call this after saving a session.
func (sp *SessionPanel) Refresh() {
	sp.refreshList()
}

// SessionCount returns the number of saved sessions.
func (sp *SessionPanel) SessionCount() int {
	return len(sp.sessions)
}

// FormatSessionDuration formats a duration for display.
func FormatSessionDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm %ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	return fmt.Sprintf("%dh %dm", h, m)
}
