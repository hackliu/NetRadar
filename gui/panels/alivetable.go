package panels

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"scantool/internal/i18n"
	"scantool/internal/model"

	_ "fyne.io/fyne/v2/driver/desktop"
)

// AliveTableColumn represents a column in the alive hosts table.
type AliveTableColumn int

const (
	aliveColCheckbox AliveTableColumn = iota
	aliveColTag
	aliveColIP
	aliveColMAC
	aliveColVendor
	aliveColHostname
	aliveColOS
	aliveColDeviceType
	aliveColLatency
	aliveColConfidence
	aliveColMethods
	aliveColCount // must be last
)

// AliveTable is a table widget displaying discovered alive hosts with sorting,
// filtering, context menus, and selection support.
type AliveTable struct {
	table       *widget.Table
	searchEntry *widget.Entry
	container   *fyne.Container

	hosts       []model.HostInfo
	filtered    []model.HostInfo
	selected    map[int]bool
	sortCol     AliveTableColumn
	sortAsc     bool
	filterText  string

	onViewDetails    func(model.HostInfo)
	onSendToPortScan func([]model.HostInfo)
	window           fyne.Window
}

// NewAliveTable creates a new alive hosts table.
func NewAliveTable(window fyne.Window) *AliveTable {
	at := &AliveTable{
		selected: make(map[int]bool),
		sortCol:  aliveColIP,
		sortAsc:  true,
		window:   window,
	}
	at.buildUI()
	return at
}

// buildUI constructs the table and search components.
func (at *AliveTable) buildUI() {
	at.searchEntry = widget.NewEntry()
	at.searchEntry.SetPlaceHolder("Filter hosts...")
	at.searchEntry.OnChanged = func(s string) {
		at.filterText = s
		at.applyFilter()
	}

	at.table = widget.NewTable(
		func() (int, int) {
			if len(at.filtered) == 0 {
				return 1, int(aliveColCount)
			}
			return len(at.filtered), int(aliveColCount)
		},
		func() fyne.CanvasObject {
			cl := &contextLabel{}
			cl.onTappedSecondary = func(pos fyne.Position, row int) {
				at.ShowContextMenu(row, pos)
			}
			return cl
		},
		func(id widget.TableCellID, obj fyne.CanvasObject) {
			at.updateCell(id, obj.(*contextLabel))
		},
	)

	at.table.ShowHeaderRow = true
	colWidths := []float32{40, 40, 140, 140, 130, 140, 100, 110, 80, 70, 140}
	at.table.SetColumnWidth(0, colWidths[0])
	at.table.SetColumnWidth(1, colWidths[1])
	for i := 2; i < len(colWidths); i++ {
		at.table.SetColumnWidth(i, colWidths[i])
	}

	at.table.UpdateHeader = func(id widget.TableCellID, obj fyne.CanvasObject) {
		headers := []string{i18n.T("col.checkbox"), i18n.T("col.tag"), i18n.T("col.ip"), i18n.T("col.mac"), i18n.T("col.vendor"), i18n.T("col.hostname"), i18n.T("col.os"), i18n.T("col.device_type"), i18n.T("col.latency"), i18n.T("col.confidence"), i18n.T("col.methods")}
		if id.Col < len(headers) {
			switch l := obj.(type) {
			case *contextLabel:
				l.SetText(headers[id.Col])
			case *widget.Label:
				l.SetText(headers[id.Col])
			}
		}
	}

	// Sort on header click
	at.table.OnSelected = func(id widget.TableCellID) {
		if id.Row < 0 || id.Row >= len(at.filtered) {
			return
		}
	}
	at.table.OnUnselected = func(id widget.TableCellID) {}

	tableScroll := container.NewVScroll(at.table)
	tableScroll.SetMinSize(fyne.NewSize(500, 200))

	at.container = container.NewBorder(
		container.NewHBox(widget.NewLabel("Filter:"), at.searchEntry),
		nil, nil, nil,
		tableScroll,
	)
}

// updateCell sets the content of a table cell.
func (at *AliveTable) updateCell(id widget.TableCellID, label *contextLabel) {
	label.row = id.Row
	if id.Row < 0 || id.Row >= len(at.filtered) {
		label.SetText("")
		return
	}

	host := at.filtered[id.Row]
	switch AliveTableColumn(id.Col) {
	case aliveColCheckbox:
		if at.selected[id.Row] {
			label.SetText("[x]")
		} else {
			label.SetText("[ ]")
		}
	case aliveColTag:
		if host.ColorTag != "" {
			label.SetText(host.ColorTag)
		} else {
			label.SetText("")
		}
	case aliveColIP:
		label.SetText(host.IP.String())
	case aliveColMAC:
		if len(host.MAC) > 0 {
			label.SetText(host.MAC.String())
		} else {
			label.SetText("")
		}
	case aliveColVendor:
		label.SetText(host.MACVendor)
	case aliveColHostname:
		label.SetText(host.Hostname)
	case aliveColOS:
		label.SetText(host.OSName)
	case aliveColDeviceType:
		label.SetText(host.DeviceType)
	case aliveColLatency:
		if host.Latency > 0 {
			label.SetText(fmt.Sprintf("%.1f ms", float64(host.Latency)/float64(time.Millisecond)))
		} else {
			label.SetText("")
		}
	case aliveColConfidence:
		label.SetText(fmt.Sprintf("%d%%", host.Confidence))
	case aliveColMethods:
		label.SetText(strings.Join(host.AliveMethods, ", "))
	}
}

// Content returns the Fyne container for this table.
func (at *AliveTable) Content() fyne.CanvasObject {
	return at.container
}

// SetHosts replaces the host list and refreshes the table.
func (at *AliveTable) SetHosts(hosts []model.HostInfo) {
	at.hosts = hosts
	at.applyFilter()
}

// AddHost adds a single host and refreshes the table.
func (at *AliveTable) AddHost(host model.HostInfo) {
	at.hosts = append(at.hosts, host)
	at.applyFilter()
}

// AddHosts adds multiple hosts and refreshes the table.
func (at *AliveTable) AddHosts(hosts []model.HostInfo) {
	at.hosts = append(at.hosts, hosts...)
	at.applyFilter()
}

// Clear removes all hosts from the table.
func (at *AliveTable) Clear() {
	at.hosts = nil
	at.filtered = nil
	at.selected = make(map[int]bool)
	if at.table != nil {
		at.table.Refresh()
	}
}

// applyFilter filters hosts by the search text and applies sorting.
func (at *AliveTable) applyFilter() {
	if at.filterText == "" {
		at.filtered = make([]model.HostInfo, len(at.hosts))
		copy(at.filtered, at.hosts)
	} else {
		at.filtered = nil
		lower := strings.ToLower(at.filterText)
		for _, h := range at.hosts {
			if strings.Contains(strings.ToLower(h.IP.String()), lower) ||
				strings.Contains(strings.ToLower(h.MACVendor), lower) ||
				strings.Contains(strings.ToLower(h.Hostname), lower) ||
				strings.Contains(strings.ToLower(h.OSName), lower) ||
				strings.Contains(strings.ToLower(h.DeviceType), lower) ||
				strings.Contains(strings.ToLower(strings.Join(h.AliveMethods, " ")), lower) {
				at.filtered = append(at.filtered, h)
			}
		}
	}
	at.sortFiltered()
	if at.table != nil {
		at.table.Refresh()
	}
}

// sortFiltered sorts the filtered list by the current sort column.
func (at *AliveTable) sortFiltered() {
	col := at.sortCol
	asc := at.sortAsc
	sort.Slice(at.filtered, func(i, j int) bool {
		a, b := at.filtered[i], at.filtered[j]
		cmp := at.compareHosts(a, b, col)
		if asc {
			return cmp < 0
		}
		return cmp > 0
	})
}

// compareHosts compares two hosts by the given column.
func (at *AliveTable) compareHosts(a, b model.HostInfo, col AliveTableColumn) int {
	switch col {
	case aliveColIP:
		return strings.Compare(a.IP.String(), b.IP.String())
	case aliveColMAC:
		return strings.Compare(a.MAC.String(), b.MAC.String())
	case aliveColVendor:
		return strings.Compare(a.MACVendor, b.MACVendor)
	case aliveColHostname:
		return strings.Compare(a.Hostname, b.Hostname)
	case aliveColOS:
		return strings.Compare(a.OSName, b.OSName)
	case aliveColDeviceType:
		return strings.Compare(a.DeviceType, b.DeviceType)
	case aliveColLatency:
		if a.Latency < b.Latency {
			return -1
		}
		if a.Latency > b.Latency {
			return 1
		}
		return 0
	case aliveColConfidence:
		return a.Confidence - b.Confidence
	case aliveColMethods:
		return strings.Compare(strings.Join(a.AliveMethods, ","), strings.Join(b.AliveMethods, ","))
	default:
		return 0
	}
}

// SortBy sets the sort column and toggles direction if already on that column.
func (at *AliveTable) SortBy(col AliveTableColumn) {
	if at.sortCol == col {
		at.sortAsc = !at.sortAsc
	} else {
		at.sortCol = col
		at.sortAsc = true
	}
	at.sortFiltered()
	if at.table != nil {
		at.table.Refresh()
	}
}

// GetSelectedHosts returns the currently checked hosts.
func (at *AliveTable) GetSelectedHosts() []model.HostInfo {
	var hosts []model.HostInfo
	for idx := range at.selected {
		if idx < len(at.filtered) {
			hosts = append(hosts, at.filtered[idx])
		}
	}
	return hosts
}

// ShowContextMenu displays a right-click context menu for a host row.
func (at *AliveTable) ShowContextMenu(row int, pos fyne.Position) {
	if row < 0 || row >= len(at.filtered) {
		return
	}
	host := at.filtered[row]

	menu := fyne.NewMenu("Host Actions",
		fyne.NewMenuItem(i18n.T("ctx.copy_ip"), func() {
			at.window.Clipboard().SetContent(host.IP.String())
		}),
		fyne.NewMenuItem(i18n.T("ctx.copy_mac"), func() {
			at.window.Clipboard().SetContent(host.MAC.String())
		}),
		fyne.NewMenuItem(i18n.T("ctx.copy_hostname"), func() {
			at.window.Clipboard().SetContent(host.Hostname)
		}),
		fyne.NewMenuItem(i18n.T("ctx.copy_row"), func() {
			rowText := fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s\t%s",
				host.IP.String(),
				host.MAC.String(),
				host.MACVendor,
				host.Hostname,
				host.OSName,
				host.DeviceType,
				strings.Join(host.AliveMethods, ", "),
			)
			at.window.Clipboard().SetContent(rowText)
		}),
		fyne.NewMenuItem(i18n.T("ctx.send_to_portscan"), func() {
			if at.onSendToPortScan != nil {
				at.onSendToPortScan([]model.HostInfo{host})
			}
		}),
		fyne.NewMenuItem(i18n.T("ctx.add_tag"), func() {
			at.showAddTagDialog(host)
		}),
		fyne.NewMenuItem(i18n.T("ctx.view_details"), func() {
			if at.onViewDetails != nil {
				at.onViewDetails(host)
			}
		}),
	)

	widget.ShowPopUpMenuAtPosition(menu, at.window.Canvas(), pos)
}

// SetOnViewDetails sets the callback for viewing host details.
func (at *AliveTable) SetOnViewDetails(fn func(model.HostInfo)) {
	at.onViewDetails = fn
}

// SetOnSendToPortScan sets the callback for sending hosts to port scan.
func (at *AliveTable) SetOnSendToPortScan(fn func([]model.HostInfo)) {
	at.onSendToPortScan = fn
}

// showAddTagDialog shows a dialog for adding a tag to a host.
func (at *AliveTable) showAddTagDialog(host model.HostInfo) {
	entry := widget.NewEntry()
	entry.SetPlaceHolder("Enter tag name...")

	colorSelect := widget.NewSelect([]string{"Red", "Green", "Blue", "Yellow", "Orange", "Purple", "Cyan", "Gray"}, nil)
	colorSelect.SetSelected("Blue")

	dlg := dialog.NewCustomConfirm(i18n.T("ctx.add_tag"), "Add", "Cancel",
		container.NewVBox(
			widget.NewLabel(fmt.Sprintf("Add tag for %s:", host.IP.String())),
			entry,
			widget.NewLabel("Tag Color:"),
			colorSelect,
		),
		func(accepted bool) {
			if accepted && entry.Text != "" {
				host.Tags = append(host.Tags, entry.Text)
				host.ColorTag = colorSelect.Selected
				at.applyFilter()
			}
		},
		at.window,
	)
	dlg.Resize(fyne.NewSize(350, 250))
	dlg.Show()
}

// ToggleRow toggles the checkbox selection for a row.
func (at *AliveTable) ToggleRow(row int) {
	if at.selected[row] {
		delete(at.selected, row)
	} else {
		at.selected[row] = true
	}
	if at.table != nil {
		at.table.Refresh()
	}
}

// SelectAll selects or deselects all visible rows.
func (at *AliveTable) SelectAll(selectAll bool) {
	at.selected = make(map[int]bool)
	if selectAll {
		for i := range at.filtered {
			at.selected[i] = true
		}
	}
	if at.table != nil {
		at.table.Refresh()
	}
}

// RowCount returns the number of filtered/visible rows.
func (at *AliveTable) RowCount() int {
	return len(at.filtered)
}

// TotalCount returns the total number of hosts (unfiltered).
func (at *AliveTable) TotalCount() int {
	return len(at.hosts)
}
