// Package dialogs provides the dialog windows for the scantool application.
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
)

// ShowHostDetails opens a dialog displaying all fields of a HostInfo in a scrollable form.
func ShowHostDetails(host model.HostInfo, window fyne.Window) {
	content := buildHostDetailsContent(host, window)
	scroll := container.NewVScroll(content)
	scroll.SetMinSize(fyne.NewSize(550, 450))

	dlg := dialog.NewCustom(i18n.T("dialog.host_details")+" - "+host.IP.String(), "Close", scroll, window)
	dlg.Resize(fyne.NewSize(600, 550))
	dlg.Show()
}

// buildHostDetailsContent constructs the form content for the host details dialog.
func buildHostDetailsContent(host model.HostInfo, window fyne.Window) fyne.CanvasObject {
	form := &widget.Form{}

	form.Append("IP Address", widget.NewLabel(host.IP.String()))

	if len(host.MAC) > 0 {
		form.Append("MAC Address", widget.NewLabel(host.MAC.String()))
	}
	if host.MACVendor != "" {
		form.Append(i18n.T("col.vendor"), widget.NewLabel(host.MACVendor))
	}
	if host.Hostname != "" {
		form.Append(i18n.T("col.hostname"), widget.NewLabel(host.Hostname))
	}
	if host.FQDN != "" {
		form.Append("FQDN", widget.NewLabel(host.FQDN))
	}
	if host.NetBIOSName != "" {
		form.Append("NetBIOS Name", widget.NewLabel(host.NetBIOSName))
	}
	if host.Workgroup != "" {
		form.Append("Workgroup", widget.NewLabel(host.Workgroup))
	}
	if host.Domain != "" {
		form.Append("Domain", widget.NewLabel(host.Domain))
	}
	if host.MDNSName != "" {
		form.Append("mDNS Name", widget.NewLabel(host.MDNSName))
	}
	if len(host.MDNSServices) > 0 {
		form.Append("mDNS Services", widget.NewLabel(strings.Join(host.MDNSServices, ", ")))
	}
	if host.OSName != "" {
		form.Append(i18n.T("col.os"), widget.NewLabel(host.OSName))
	}
	if host.OSVersion != "" {
		form.Append("OS Version", widget.NewLabel(host.OSVersion))
	}
	if host.DeviceType != "" {
		form.Append(i18n.T("col.device_type"), widget.NewLabel(host.DeviceType))
	}
	if host.DeviceModel != "" {
		form.Append("Device Model", widget.NewLabel(host.DeviceModel))
	}
	if host.TTL > 0 {
		form.Append("TTL", widget.NewLabel(fmt.Sprintf("%d", host.TTL)))
	}
	if host.HopLimit > 0 {
		form.Append("Hop Limit", widget.NewLabel(fmt.Sprintf("%d", host.HopLimit)))
	}
	if host.Latency > 0 {
		form.Append(i18n.T("col.latency"), widget.NewLabel(fmt.Sprintf("%.2f ms", float64(host.Latency)/float64(time.Millisecond))))
	}
	form.Append(i18n.T("col.methods"), widget.NewLabel(strings.Join(host.AliveMethods, ", ")))
	form.Append(i18n.T("col.confidence"), widget.NewLabel(fmt.Sprintf("%d%%", host.Confidence)))

	form.Append("First Seen", widget.NewLabel(host.FirstSeen.Format("2006-01-02 15:04:05")))
	form.Append("Last Seen", widget.NewLabel(host.LastSeen.Format("2006-01-02 15:04:05")))

	if len(host.Tags) > 0 {
		form.Append("Tags", widget.NewLabel(strings.Join(host.Tags, ", ")))
	}
	if host.ColorTag != "" {
		form.Append("Tag Color", widget.NewLabel(host.ColorTag))
	}

	if host.SNMPSysDescr != "" {
		form.Append("SNMP SysDescr", widget.NewLabel(host.SNMPSysDescr))
	}
	if host.SNMPSysName != "" {
		form.Append("SNMP SysName", widget.NewLabel(host.SNMPSysName))
	}
	if host.SNMPSysObjectID != "" {
		form.Append("SNMP SysObjectID", widget.NewLabel(host.SNMPSysObjectID))
	}
	if host.HTTPTitle != "" {
		form.Append("HTTP Title", widget.NewLabel(host.HTTPTitle))
	}
	if host.HTTPServer != "" {
		form.Append("HTTP Server", widget.NewLabel(host.HTTPServer))
	}
	if host.FaviconHash != "" {
		form.Append("Favicon Hash", widget.NewLabel(host.FaviconHash))
	}
	if host.SSHBanner != "" {
		form.Append("SSH Banner", widget.NewLabel(host.SSHBanner))
	}
	if host.FTPBanner != "" {
		form.Append("FTP Banner", widget.NewLabel(host.FTPBanner))
	}
	if host.SMTPBanner != "" {
		form.Append("SMTP Banner", widget.NewLabel(host.SMTPBanner))
	}
	if host.HopCount > 0 {
		form.Append("Hop Count", widget.NewLabel(fmt.Sprintf("%d", host.HopCount)))
	}

	// Raw banners section
	if len(host.RawBanners) > 0 {
		var bannerText string
		for proto, banner := range host.RawBanners {
			bannerText += fmt.Sprintf("[%s]\n%s\n\n", proto, banner)
		}
		bannerEntry := widget.NewMultiLineEntry()
		bannerEntry.SetText(strings.TrimSpace(bannerText))
		bannerEntry.Disable()
		bannerEntry.Wrapping = fyne.TextTruncate

		bannerCard := widget.NewCard("Raw Banners", "", bannerEntry)
		form.Append("", bannerCard)
	}

	// Copy all info button
	copyBtn := widget.NewButton("Copy All Info", func() {
		window.Clipboard().SetContent(formatHostInfo(host))
	})

	result := container.NewVBox(
		form,
		widget.NewSeparator(),
		copyBtn,
	)

	return result
}

// formatHostInfo formats all host information as text for clipboard.
func formatHostInfo(host model.HostInfo) string {
	var b strings.Builder

	b.WriteString(fmt.Sprintf("IP Address:    %s\n", host.IP.String()))
	if len(host.MAC) > 0 {
		b.WriteString(fmt.Sprintf("MAC Address:   %s\n", host.MAC.String()))
	}
	if host.MACVendor != "" {
		b.WriteString(fmt.Sprintf("MAC Vendor:    %s\n", host.MACVendor))
	}
	if host.Hostname != "" {
		b.WriteString(fmt.Sprintf("Hostname:      %s\n", host.Hostname))
	}
	if host.FQDN != "" {
		b.WriteString(fmt.Sprintf("FQDN:          %s\n", host.FQDN))
	}
	if host.NetBIOSName != "" {
		b.WriteString(fmt.Sprintf("NetBIOS Name:  %s\n", host.NetBIOSName))
	}
	if host.Workgroup != "" {
		b.WriteString(fmt.Sprintf("Workgroup:     %s\n", host.Workgroup))
	}
	if host.Domain != "" {
		b.WriteString(fmt.Sprintf("Domain:        %s\n", host.Domain))
	}
	if host.MDNSName != "" {
		b.WriteString(fmt.Sprintf("mDNS Name:     %s\n", host.MDNSName))
	}
	if len(host.MDNSServices) > 0 {
		b.WriteString(fmt.Sprintf("mDNS Services: %s\n", strings.Join(host.MDNSServices, ", ")))
	}
	if host.OSName != "" {
		b.WriteString(fmt.Sprintf("OS Name:       %s\n", host.OSName))
	}
	if host.OSVersion != "" {
		b.WriteString(fmt.Sprintf("OS Version:    %s\n", host.OSVersion))
	}
	if host.DeviceType != "" {
		b.WriteString(fmt.Sprintf("Device Type:   %s\n", host.DeviceType))
	}
	if host.DeviceModel != "" {
		b.WriteString(fmt.Sprintf("Device Model:  %s\n", host.DeviceModel))
	}
	if host.TTL > 0 {
		b.WriteString(fmt.Sprintf("TTL:           %d\n", host.TTL))
	}
	if host.HopLimit > 0 {
		b.WriteString(fmt.Sprintf("Hop Limit:     %d\n", host.HopLimit))
	}
	if host.Latency > 0 {
		b.WriteString(fmt.Sprintf("Latency:       %.2f ms\n", float64(host.Latency)/float64(time.Millisecond)))
	}
	b.WriteString(fmt.Sprintf("Alive Methods: %s\n", strings.Join(host.AliveMethods, ", ")))
	b.WriteString(fmt.Sprintf("Confidence:    %d%%\n", host.Confidence))
	b.WriteString(fmt.Sprintf("First Seen:    %s\n", host.FirstSeen.Format("2006-01-02 15:04:05")))
	b.WriteString(fmt.Sprintf("Last Seen:     %s\n", host.LastSeen.Format("2006-01-02 15:04:05")))

	if len(host.Tags) > 0 {
		b.WriteString(fmt.Sprintf("Tags:          %s\n", strings.Join(host.Tags, ", ")))
	}
	if host.ColorTag != "" {
		b.WriteString(fmt.Sprintf("Tag Color:     %s\n", host.ColorTag))
	}

	if host.SNMPSysDescr != "" {
		b.WriteString(fmt.Sprintf("SNMP SysDescr: %s\n", host.SNMPSysDescr))
	}
	if host.SNMPSysName != "" {
		b.WriteString(fmt.Sprintf("SNMP SysName:  %s\n", host.SNMPSysName))
	}
	if host.SNMPSysObjectID != "" {
		b.WriteString(fmt.Sprintf("SNMP SysOID:   %s\n", host.SNMPSysObjectID))
	}
	if host.HTTPTitle != "" {
		b.WriteString(fmt.Sprintf("HTTP Title:    %s\n", host.HTTPTitle))
	}
	if host.HTTPServer != "" {
		b.WriteString(fmt.Sprintf("HTTP Server:   %s\n", host.HTTPServer))
	}
	if host.FaviconHash != "" {
		b.WriteString(fmt.Sprintf("Favicon Hash:  %s\n", host.FaviconHash))
	}
	if host.SSHBanner != "" {
		b.WriteString(fmt.Sprintf("SSH Banner:    %s\n", host.SSHBanner))
	}
	if host.FTPBanner != "" {
		b.WriteString(fmt.Sprintf("FTP Banner:    %s\n", host.FTPBanner))
	}
	if host.SMTPBanner != "" {
		b.WriteString(fmt.Sprintf("SMTP Banner:   %s\n", host.SMTPBanner))
	}
	if host.HopCount > 0 {
		b.WriteString(fmt.Sprintf("Hop Count:     %d\n", host.HopCount))
	}

	if len(host.RawBanners) > 0 {
		b.WriteString("\n--- Raw Banners ---\n")
		for proto, banner := range host.RawBanners {
			b.WriteString(fmt.Sprintf("[%s]\n%s\n\n", proto, banner))
		}
	}

	return b.String()
}
