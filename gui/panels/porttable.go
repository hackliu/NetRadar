package panels

import (
	"fmt"
	"image/color"
	"sort"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"scantool/gui/theme"
	"scantool/internal/i18n"
	"scantool/internal/model"

	_ "fyne.io/fyne/v2/driver/desktop"
)

// contextLabel is a Fyne label that supports right-click via TappedSecondary.
type contextLabel struct {
	widget.Label
	row               int
	onTappedSecondary func(pos fyne.Position, row int)
}

func (c *contextLabel) TappedSecondary(ev *fyne.PointEvent) {
	if c.onTappedSecondary != nil && c.row >= 0 {
		c.onTappedSecondary(ev.Position, c.row)
	}
}

// PortTableColumn represents a column in the port scan results table.
type PortTableColumn int

const (
	portColIP PortTableColumn = iota
	portColPort
	portColProtocol
	portColState
	portColService
	portColVersion
	portColDetails
	portColTLS
	portColScanType
	portColLatency
	portColCount // must be last
)

// PortTable is a table widget displaying port scan results with sorting,
// filtering, and right-click context menus for HTTP and non-HTTP services.
type PortTable struct {
	table       *widget.Table
	searchEntry *widget.Entry
	stateFilter *widget.Select
	svcFilter   *widget.Entry
	container   *fyne.Container

	ports      []model.PortResult
	filtered   []model.PortResult
	sortCol    PortTableColumn
	sortAsc    bool
	filterText string
	stateFilt  string

	onOpenBrowser      func(model.PortResult)
	onHTTPPreview      func(model.PortResult)
	onSSLCert          func(model.PortResult)
	onFingerprintDebug func(model.PortResult)
	window             fyne.Window
}

// NewPortTable creates a new port scan results table.
func NewPortTable(window fyne.Window) *PortTable {
	pt := &PortTable{
		sortCol:   portColIP,
		sortAsc:   true,
		stateFilt: "All",
		window:    window,
	}
	pt.buildUI()
	return pt
}

// buildUI constructs the table and filter components.
func (pt *PortTable) buildUI() {
	pt.searchEntry = widget.NewEntry()
	pt.searchEntry.SetPlaceHolder("Filter by IP, service, version...")
	pt.searchEntry.OnChanged = func(s string) {
		pt.filterText = s
		pt.applyFilter()
	}

	pt.stateFilter = widget.NewSelect([]string{
		"All", "Open", "Closed", "Filtered", "Open|Filtered",
	}, func(s string) {
		pt.stateFilt = s
		pt.applyFilter()
	})
	pt.stateFilter.SetSelected("All")

	pt.svcFilter = widget.NewEntry()
	pt.svcFilter.SetPlaceHolder("Filter by service name...")
	pt.svcFilter.OnChanged = func(s string) {
		pt.applyFilter()
	}

	filterBar := container.NewHBox(
		widget.NewLabel("Search:"), pt.searchEntry,
		widget.NewLabel("State:"), pt.stateFilter,
		widget.NewLabel("Service:"), pt.svcFilter,
	)

	pt.table = widget.NewTable(
		func() (int, int) {
			if len(pt.filtered) == 0 {
				return 1, int(portColCount)
			}
			return len(pt.filtered), int(portColCount)
		},
		func() fyne.CanvasObject {
			cl := &contextLabel{}
			cl.onTappedSecondary = func(pos fyne.Position, row int) {
				pt.ShowContextMenu(row, pos)
			}
			return cl
		},
		func(id widget.TableCellID, obj fyne.CanvasObject) {
			pt.updateCell(id, obj.(*contextLabel))
		},
	)

	pt.table.ShowHeaderRow = true
	pt.table.UpdateHeader = func(id widget.TableCellID, obj fyne.CanvasObject) {
		headers := []string{i18n.T("col.ip"), i18n.T("col.port"), i18n.T("col.protocol"), i18n.T("col.state"), i18n.T("col.service"), i18n.T("col.version"), i18n.T("col.details"), i18n.T("col.tls"), i18n.T("col.scan_type"), i18n.T("col.latency")}
		if id.Col < len(headers) {
			switch l := obj.(type) {
			case *contextLabel:
				l.SetText(headers[id.Col])
			case *widget.Label:
				l.SetText(headers[id.Col])
			}
		}
	}

	// Column widths
	colWidths := []float32{140, 60, 60, 100, 120, 120, 160, 50, 100, 70}
	for i, w := range colWidths {
		pt.table.SetColumnWidth(i, w)
	}

	tableScroll := container.NewVScroll(pt.table)
	tableScroll.SetMinSize(fyne.NewSize(500, 200))

	pt.container = container.NewBorder(filterBar, nil, nil, nil, tableScroll)
}

// updateCell sets the content of a table cell with color-coded state.
func (pt *PortTable) updateCell(id widget.TableCellID, label *contextLabel) {
	label.row = id.Row
	if id.Row < 0 || id.Row >= len(pt.filtered) {
		label.SetText("")
		return
	}

	port := pt.filtered[id.Row]
	switch PortTableColumn(id.Col) {
	case portColIP:
		label.SetText(port.IP.String())
	case portColPort:
		label.SetText(fmt.Sprintf("%d", port.Port))
	case portColProtocol:
		label.SetText(port.Protocol)
	case portColState:
		// Color code the state
		stateText := string(port.State)
		label.SetText(stateText)
		label.Importance = widget.LowImportance
	case portColService:
		label.SetText(port.Service)
	case portColVersion:
		label.SetText(port.Version)
	case portColDetails:
		label.SetText(port.ExtraInfo)
	case portColTLS:
		if port.TLSEnabled {
			label.SetText("Yes")
		} else {
			label.SetText("")
		}
	case portColScanType:
		label.SetText(string(port.ScanType))
	case portColLatency:
		if port.Latency > 0 {
			label.SetText(fmt.Sprintf("%.1f ms", float64(port.Latency)/float64(time.Millisecond)))
		} else {
			label.SetText("")
		}
	}
}

// Content returns the Fyne container for this table.
func (pt *PortTable) Content() fyne.CanvasObject {
	return pt.container
}

// SetPorts replaces the port list and refreshes the table.
func (pt *PortTable) SetPorts(ports []model.PortResult) {
	pt.ports = ports
	pt.applyFilter()
}

// AddPort adds a single port result and refreshes.
func (pt *PortTable) AddPort(port model.PortResult) {
	pt.ports = append(pt.ports, port)
	pt.applyFilter()
}

// AddPorts adds multiple port results and refreshes.
func (pt *PortTable) AddPorts(ports []model.PortResult) {
	pt.ports = append(pt.ports, ports...)
	pt.applyFilter()
}

// Clear removes all port results.
func (pt *PortTable) Clear() {
	pt.ports = nil
	pt.filtered = nil
	pt.table.Refresh()
}

// applyFilter filters ports by search text, state, and service.
func (pt *PortTable) applyFilter() {
	pt.filtered = nil
	for _, p := range pt.ports {
		if !pt.matchesFilter(p) {
			continue
		}
		pt.filtered = append(pt.filtered, p)
	}
	pt.sortFiltered()
	if pt.table != nil {
		pt.table.Refresh()
	}
}

// matchesFilter checks if a port result matches all active filters.
func (pt *PortTable) matchesFilter(p model.PortResult) bool {
	// State filter
	if pt.stateFilt != "" && pt.stateFilt != "All" {
		if string(p.State) != strings.ToLower(pt.stateFilt) {
			// Handle special cases
			filterLower := strings.ToLower(pt.stateFilt)
			if filterLower == "open|filtered" && p.State != model.PortOpenFiltered {
				return false
			} else if filterLower == "open" && p.State != model.PortOpen {
				return false
			} else if filterLower == "closed" && p.State != model.PortClosed {
				return false
			} else if filterLower == "filtered" && p.State != model.PortFiltered {
				return false
			}
		}
	}

	// Service filter
	if svcText := pt.svcFilter.Text; svcText != "" {
		if !strings.Contains(strings.ToLower(p.Service), strings.ToLower(svcText)) {
			return false
		}
	}

	// Text search
	if pt.filterText != "" {
		lower := strings.ToLower(pt.filterText)
		if !strings.Contains(strings.ToLower(p.IP.String()), lower) &&
			!strings.Contains(strings.ToLower(p.Service), lower) &&
			!strings.Contains(strings.ToLower(p.Version), lower) &&
			!strings.Contains(strings.ToLower(p.ExtraInfo), lower) {
			return false
		}
	}

	return true
}

// sortFiltered sorts the filtered list.
func (pt *PortTable) sortFiltered() {
	col := pt.sortCol
	asc := pt.sortAsc
	sort.Slice(pt.filtered, func(i, j int) bool {
		a, b := pt.filtered[i], pt.filtered[j]
		cmp := pt.comparePorts(a, b, col)
		if asc {
			return cmp < 0
		}
		return cmp > 0
	})
}

// comparePorts compares two port results by the given column.
func (pt *PortTable) comparePorts(a, b model.PortResult, col PortTableColumn) int {
	switch col {
	case portColIP:
		return strings.Compare(a.IP.String(), b.IP.String())
	case portColPort:
		return a.Port - b.Port
	case portColProtocol:
		return strings.Compare(a.Protocol, b.Protocol)
	case portColState:
		return strings.Compare(string(a.State), string(b.State))
	case portColService:
		return strings.Compare(a.Service, b.Service)
	case portColVersion:
		return strings.Compare(a.Version, b.Version)
	case portColDetails:
		return strings.Compare(a.ExtraInfo, b.ExtraInfo)
	case portColTLS:
		if a.TLSEnabled == b.TLSEnabled {
			return 0
		}
		if a.TLSEnabled {
			return 1
		}
		return -1
	case portColScanType:
		return strings.Compare(string(a.ScanType), string(b.ScanType))
	case portColLatency:
		if a.Latency < b.Latency {
			return -1
		}
		if a.Latency > b.Latency {
			return 1
		}
		return 0
	default:
		return 0
	}
}

// SortBy sets the sort column.
func (pt *PortTable) SortBy(col PortTableColumn) {
	if pt.sortCol == col {
		pt.sortAsc = !pt.sortAsc
	} else {
		pt.sortCol = col
		pt.sortAsc = true
	}
	pt.sortFiltered()
	if pt.table != nil {
		pt.table.Refresh()
	}
}

// SetOnOpenBrowser sets the callback for opening in browser.
func (pt *PortTable) SetOnOpenBrowser(fn func(model.PortResult)) {
	pt.onOpenBrowser = fn
}

// SetOnHTTPPreview sets the callback for HTTP preview.
func (pt *PortTable) SetOnHTTPPreview(fn func(model.PortResult)) {
	pt.onHTTPPreview = fn
}

// SetOnSSLCert sets the callback for SSL certificate viewing.
func (pt *PortTable) SetOnSSLCert(fn func(model.PortResult)) {
	pt.onSSLCert = fn
}

// SetOnFingerprintDebug sets the callback for fingerprint debugging.
func (pt *PortTable) SetOnFingerprintDebug(fn func(model.PortResult)) {
	pt.onFingerprintDebug = fn
}

// ShowContextMenu displays a context menu for a port row.
// For HTTP/HTTPS rows, shows browser, URL, HTTP preview, SSL cert options.
// For non-HTTP rows, shows copy IP:Port, copy banner, fingerprint debug.
func (pt *PortTable) ShowContextMenu(row int, pos fyne.Position) {
	if row < 0 || row >= len(pt.filtered) {
		return
	}
	port := pt.filtered[row]

	isHTTP := port.Service == "http" || port.Service == "https" ||
		port.Port == 80 || port.Port == 443 || port.Port == 8080 || port.Port == 8443

	items := []*fyne.MenuItem{
		fyne.NewMenuItem(i18n.T("ctx.copy_ipport"), func() {
			pt.window.Clipboard().SetContent(fmt.Sprintf("%s:%d", port.IP.String(), port.Port))
		}),
	}

	if isHTTP {
		items = append(items,
			fyne.NewMenuItem(i18n.T("ctx.open_browser"), func() {
				if pt.onOpenBrowser != nil {
					pt.onOpenBrowser(port)
				}
			}),
			fyne.NewMenuItem(i18n.T("ctx.copy_url"), func() {
				scheme := "http"
				if port.Port == 443 || port.Service == "https" {
					scheme = "https"
				}
				url := fmt.Sprintf("%s://%s:%d", scheme, port.IP.String(), port.Port)
				pt.window.Clipboard().SetContent(url)
			}),
			fyne.NewMenuItem(i18n.T("ctx.http_preview"), func() {
				if pt.onHTTPPreview != nil {
					pt.onHTTPPreview(port)
				}
			}),
			fyne.NewMenuItem(i18n.T("ctx.ssl_cert"), func() {
				if pt.onSSLCert != nil {
					pt.onSSLCert(port)
				}
			}),
		)
	} else {
		items = append(items,
			fyne.NewMenuItem(i18n.T("ctx.copy_banner"), func() {
				banner := fmt.Sprintf("%s %s %s", port.Service, port.Version, port.ExtraInfo)
				pt.window.Clipboard().SetContent(strings.TrimSpace(banner))
			}),
			fyne.NewMenuItem(i18n.T("ctx.fingerprint_debug"), func() {
				if pt.onFingerprintDebug != nil {
					pt.onFingerprintDebug(port)
				}
			}),
		)
	}

	menu := fyne.NewMenu("Port Actions", items...)
	widget.ShowPopUpMenuAtPosition(menu, pt.window.Canvas(), pos)
}

// GetPortStateColor returns the color for a port state.
func GetPortStateColor(state model.PortState) color.Color {
	switch state {
	case model.PortOpen:
		return theme.PortOpenColor
	case model.PortClosed:
		return theme.PortClosedColor
	case model.PortFiltered:
		return theme.PortFilteredColor
	case model.PortOpenFiltered:
		return theme.PortOpenFilteredColor
	default:
		return theme.PortUnfilteredColor
	}
}

// OpenCount returns the number of open ports.
func (pt *PortTable) OpenCount() int {
	count := 0
	for _, p := range pt.ports {
		if p.State == model.PortOpen {
			count++
		}
	}
	return count
}

// TotalCount returns the total number of port results.
func (pt *PortTable) TotalCount() int {
	return len(pt.ports)
}
