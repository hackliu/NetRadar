package panels

import (
	"fmt"
	"sort"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"scantool/internal/i18n"
	"scantool/internal/model"
)

// StatsPanel displays a statistics dashboard with summary cards, service
// distribution, and port state distribution.
type StatsPanel struct {
	container *fyne.Container

	// Summary cards
	totalHostsCard    *widget.Card
	aliveHostsCard    *widget.Card
	openPortsCard     *widget.Card
	scanDurationCard  *widget.Card
	scanRateCard      *widget.Card

	// Service distribution
	serviceList *widget.List
	serviceData []serviceCount

	// Port state distribution
	stateList  *widget.List
	stateData  []stateCount

	// Raw data
	hosts []model.HostInfo
	ports []model.PortResult
}

type serviceCount struct {
	Name  string
	Count int
}

type stateCount struct {
	State string
	Count int
}

// NewStatsPanel creates a new statistics dashboard panel.
func NewStatsPanel() *StatsPanel {
	sp := &StatsPanel{}
	sp.buildUI()
	return sp
}

// buildUI constructs the statistics dashboard layout.
func (sp *StatsPanel) buildUI() {
	// Summary cards
	sp.totalHostsCard = widget.NewCard(i18n.T("tab.statistics")+" - "+i18n.T("col.ip"), "0", nil)
	sp.aliveHostsCard = widget.NewCard(i18n.T("tab.alive_hosts"), "0", nil)
	sp.openPortsCard = widget.NewCard("Open Ports", "0", nil)
	sp.scanDurationCard = widget.NewCard("Scan Duration", "00:00:00", nil)
	sp.scanRateCard = widget.NewCard("Scan Rate", "0 pps", nil)

	cardsRow1 := container.NewGridWithColumns(5,
		sp.totalHostsCard,
		sp.aliveHostsCard,
		sp.openPortsCard,
		sp.scanDurationCard,
		sp.scanRateCard,
	)

	// Service distribution
	sp.serviceList = widget.NewList(
		func() int { return len(sp.serviceData) },
		func() fyne.CanvasObject {
			return container.NewHBox(
				widget.NewLabel("Service"),
				widget.NewLabel("Count"),
			)
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			if id < len(sp.serviceData) {
				box := obj.(*fyne.Container)
				svc := sp.serviceData[id]
				box.Objects[0].(*widget.Label).SetText(svc.Name)
				box.Objects[1].(*widget.Label).SetText(fmt.Sprintf("%d", svc.Count))
			}
		},
	)

	// Port state distribution
	sp.stateList = widget.NewList(
		func() int { return len(sp.stateData) },
		func() fyne.CanvasObject {
			return container.NewHBox(
				widget.NewLabel("State"),
				widget.NewLabel("Count"),
			)
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			if id < len(sp.stateData) {
				box := obj.(*fyne.Container)
				st := sp.stateData[id]
				box.Objects[0].(*widget.Label).SetText(st.State)
				box.Objects[1].(*widget.Label).SetText(fmt.Sprintf("%d", st.Count))
			}
		},
	)

	// Layout: summary cards in a row, then service and state distributions in cards
	serviceCard := widget.NewCard("Service Distribution", "", container.NewVBox(sp.serviceList))
	stateCard := widget.NewCard("Port State Distribution", "", container.NewVBox(sp.stateList))

	sp.container = container.NewVBox(
		cardsRow1,
		widget.NewSeparator(),
		serviceCard,
		widget.NewSeparator(),
		stateCard,
	)
}

// Content returns the Fyne container for this panel.
func (sp *StatsPanel) Content() fyne.CanvasObject {
	return sp.container
}

// Update refreshes the statistics from the given host and port data.
func (sp *StatsPanel) Update(hosts []model.HostInfo, ports []model.PortResult, duration time.Duration, pps int64) {
	sp.hosts = hosts
	sp.ports = ports

	totalHosts := len(hosts)
	aliveHosts := 0
	for _, h := range hosts {
		if h.Confidence > 0 {
			aliveHosts++
		}
	}

	openPorts := 0
	for _, p := range ports {
		if p.State == model.PortOpen {
			openPorts++
		}
	}

	sp.totalHostsCard.SetContent(widget.NewLabel(fmt.Sprintf("%d", totalHosts)))
	sp.aliveHostsCard.SetContent(widget.NewLabel(fmt.Sprintf("%d", aliveHosts)))
	sp.openPortsCard.SetContent(widget.NewLabel(fmt.Sprintf("%d", openPorts)))
	sp.scanDurationCard.SetContent(widget.NewLabel(formatDuration(duration)))
	sp.scanRateCard.SetContent(widget.NewLabel(fmt.Sprintf("%d pps", pps)))

	// Update service distribution
	sp.updateServiceDistribution()
	// Update state distribution
	sp.updateStateDistribution()
}

// UpdateLive updates the stats with a scan in progress.
func (sp *StatsPanel) UpdateLive(totalTargets, scannedCount, aliveCount, openPortCount int, duration time.Duration, pps int64) {
	pct := 0
	if totalTargets > 0 {
		pct = scannedCount * 100 / totalTargets
	}

	sp.totalHostsCard.SetContent(widget.NewLabel(fmt.Sprintf("%d (%d%%)", scannedCount, pct)))
	sp.aliveHostsCard.SetContent(widget.NewLabel(fmt.Sprintf("%d", aliveCount)))
	sp.openPortsCard.SetContent(widget.NewLabel(fmt.Sprintf("%d", openPortCount)))
	sp.scanDurationCard.SetContent(widget.NewLabel(formatDuration(duration)))
	sp.scanRateCard.SetContent(widget.NewLabel(fmt.Sprintf("%d pps", pps)))
}

// updateServiceDistribution computes and updates the service count list.
func (sp *StatsPanel) updateServiceDistribution() {
	counts := make(map[string]int)
	for _, p := range sp.ports {
		if p.Service != "" {
			counts[p.Service]++
		}
	}

	sp.serviceData = nil
	for name, count := range counts {
		sp.serviceData = append(sp.serviceData, serviceCount{Name: name, Count: count})
	}
	sort.Slice(sp.serviceData, func(i, j int) bool {
		return sp.serviceData[i].Count > sp.serviceData[j].Count
	})

	if sp.serviceList != nil {
		sp.serviceList.Refresh()
	}
}

// updateStateDistribution computes and updates the port state count list.
func (sp *StatsPanel) updateStateDistribution() {
	counts := make(map[string]int)
	for _, p := range sp.ports {
		counts[string(p.State)]++
	}

	stateOrder := []string{"open", "closed", "filtered", "open|filtered", "unfiltered"}
	sp.stateData = nil
	for _, state := range stateOrder {
		if count, ok := counts[state]; ok {
			sp.stateData = append(sp.stateData, stateCount{State: state, Count: count})
		}
	}
	// Add any states not in the predefined order
	for state, count := range counts {
		found := false
		for _, s := range stateOrder {
			if s == state {
				found = true
				break
			}
		}
		if !found {
			sp.stateData = append(sp.stateData, stateCount{State: state, Count: count})
		}
	}

	if sp.stateList != nil {
		sp.stateList.Refresh()
	}
}

// formatDuration formats a time.Duration as HH:MM:SS.
func formatDuration(d time.Duration) string {
	d = d.Round(time.Second)
	h := d / time.Hour
	d -= h * time.Hour
	m := d / time.Minute
	d -= m * time.Minute
	s := d / time.Second
	return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
}
