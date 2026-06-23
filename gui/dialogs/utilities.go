// Package dialogs provides utility dialog windows for the scantool GUI, including
// IP calculator, DNS query, encoding/decoding tools, and WHOIS lookups.
package dialogs

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"scantool/internal/i18n"
	"scantool/internal/util"
)

// ShowUtilities opens the utilities dialog with tabs for various networking and
// encoding tools including IP Calculator, DNS Query, Encoding, and WHOIS.
func ShowUtilities(window fyne.Window) {
	tabs := container.NewAppTabs(
		container.NewTabItem(i18n.T("dialog.ip_calculator"), buildIPCalcTab(window)),
		container.NewTabItem(i18n.T("dialog.dns_query"), buildDNSQueryTab(window)),
		container.NewTabItem(i18n.T("dialog.encoding"), buildEncodingTab(window)),
		container.NewTabItem(i18n.T("dialog.whois"), buildWhoisTab(window)),
	)
	tabs.SetTabLocation(container.TabLocationTop)

	dlg := dialog.NewCustom(i18n.T("dialog.utilities_title"), "Close", tabs, window)
	dlg.Resize(fyne.NewSize(600, 500))
	dlg.Show()
}

// buildIPCalcTab creates the IP Calculator tab content.
func buildIPCalcTab(window fyne.Window) fyne.CanvasObject {
	cidrEntry := widget.NewEntry()
	cidrEntry.SetPlaceHolder("192.168.1.0/24")

	subnetEntry := widget.NewEntry()
	subnetEntry.SetPlaceHolder("Number of subnets (optional)")

	resultLabel := widget.NewLabel("")
	resultLabel.Wrapping = fyne.TextWrapWord

	calcBtn := widget.NewButton("Calculate", func() {
		cidr := strings.TrimSpace(cidrEntry.Text)
		if cidr == "" {
			resultLabel.SetText("Please enter a CIDR notation (e.g., 192.168.1.0/24)")
			return
		}

		subnetsStr := strings.TrimSpace(subnetEntry.Text)
		if subnetsStr != "" {
			var subnets int
			_, err := fmt.Sscanf(subnetsStr, "%d", &subnets)
			if err != nil || subnets < 1 {
				resultLabel.SetText("Invalid subnet count. Must be a positive integer.")
				return
			}
			results, err := util.SubnetSuggest(cidr, subnets)
			if err != nil {
				resultLabel.SetText(fmt.Sprintf("Error: %v", err))
				return
			}
			var sb strings.Builder
			for i, r := range results {
				sb.WriteString(fmt.Sprintf("Subnet %d: %s\n", i+1, r.CIDR))
				sb.WriteString(fmt.Sprintf("  Network: %s, Broadcast: %s\n", r.Network, r.Broadcast))
				sb.WriteString(fmt.Sprintf("  Netmask: %s, Wildcard: %s\n", r.Netmask, r.Wildcard))
				sb.WriteString(fmt.Sprintf("  Range: %s - %s (%d hosts)\n\n", r.FirstHost, r.LastHost, r.TotalHosts))
			}
			resultLabel.SetText(sb.String())
			return
		}

		result, err := util.CalculateCIDR(cidr)
		if err != nil {
			resultLabel.SetText(fmt.Sprintf("Error: %v", err))
			return
		}
		text := fmt.Sprintf(
			"CIDR:        %s\n"+
				"Netmask:     %s\n"+
				"Network:     %s\n"+
				"Broadcast:   %s\n"+
				"First Host:  %s\n"+
				"Last Host:   %s\n"+
				"Total Hosts: %d\n"+
				"Wildcard:    %s",
			result.CIDR, result.Netmask, result.Network, result.Broadcast,
			result.FirstHost, result.LastHost, result.TotalHosts, result.Wildcard,
		)
		resultLabel.SetText(text)
	})

	copyBtn := widget.NewButton("Copy Results", func() {
		text := resultLabel.Text
		if text != "" {
			window.Clipboard().SetContent(text)
		}
	})

	return container.NewVBox(
		widget.NewLabel("Enter CIDR notation:"),
		cidrEntry,
		widget.NewLabel("Or enter subnet count for subnetting:"),
		subnetEntry,
		container.NewHBox(calcBtn, copyBtn),
		widget.NewSeparator(),
		container.NewScroll(resultLabel),
	)
}

// buildDNSQueryTab creates the DNS Query tab content.
func buildDNSQueryTab(window fyne.Window) fyne.CanvasObject {
	domainEntry := widget.NewEntry()
	domainEntry.SetPlaceHolder("example.com")

	typeSelect := widget.NewSelect([]string{"A", "AAAA", "MX", "NS", "TXT", "CNAME", "PTR", "SOA"}, nil)
	typeSelect.SetSelected("A")

	serverEntry := widget.NewEntry()
	serverEntry.SetPlaceHolder("DNS server (optional, e.g., 8.8.8.8)")

	resultList := widget.NewMultiLineEntry()
	resultList.Disable()
	resultList.SetPlaceHolder("Results will appear here...")

	queryBtn := widget.NewButton("Query", func() {
		domain := strings.TrimSpace(domainEntry.Text)
		if domain == "" {
			resultList.SetText("Please enter a domain name.")
			return
		}

		recordType := typeSelect.Selected
		server := strings.TrimSpace(serverEntry.Text)

		result, err := util.DNSQuery(domain, recordType, server)
		if err != nil {
			resultList.SetText(fmt.Sprintf("Error: %v", err))
			return
		}

		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("Domain: %s\n", result.Domain))
		sb.WriteString(fmt.Sprintf("Type:   %s\n", result.Type))
		sb.WriteString(fmt.Sprintf("Server: %s\n", result.Server))
		if result.Error != "" {
			sb.WriteString(fmt.Sprintf("Error:  %s\n", result.Error))
		}
		sb.WriteString(fmt.Sprintf("Records (%d):\n", len(result.Records)))
		for i, r := range result.Records {
			sb.WriteString(fmt.Sprintf("  [%d] %s\n", i+1, r))
		}
		resultList.SetText(sb.String())
	})

	queryAllBtn := widget.NewButton("Query All Types", func() {
		domain := strings.TrimSpace(domainEntry.Text)
		if domain == "" {
			resultList.SetText("Please enter a domain name.")
			return
		}

		results, err := util.DNSQueryAll(domain)
		if err != nil {
			resultList.SetText(fmt.Sprintf("Error: %v", err))
			return
		}

		var sb strings.Builder
		for _, r := range results {
			sb.WriteString(fmt.Sprintf("--- %s (%s) ---\n", r.Type, r.Domain))
			if r.Error != "" {
				sb.WriteString(fmt.Sprintf("Error: %s\n", r.Error))
			}
			for _, rec := range r.Records {
				sb.WriteString(fmt.Sprintf("  %s\n", rec))
			}
			sb.WriteString("\n")
		}
		resultList.SetText(sb.String())
	})

	copyBtn := widget.NewButton("Copy Results", func() {
		text := resultList.Text
		if text != "" {
			window.Clipboard().SetContent(text)
		}
	})

	return container.NewVBox(
		widget.NewLabel("Domain:"),
		domainEntry,
		widget.NewLabel("Record Type:"),
		typeSelect,
		widget.NewLabel("DNS Server (optional):"),
		serverEntry,
		container.NewHBox(queryBtn, queryAllBtn, copyBtn),
		widget.NewSeparator(),
		container.NewScroll(resultList),
	)
}

// buildEncodingTab creates the Encoding/Decoding tab content.
func buildEncodingTab(window fyne.Window) fyne.CanvasObject {
	inputEntry := widget.NewMultiLineEntry()
	inputEntry.SetPlaceHolder("Enter text to encode/decode/hash...")

	operationSelect := widget.NewSelect([]string{
		"Base64 Encode", "Base64 Decode",
		"Hex Encode", "Hex Decode",
		"URL Encode", "URL Decode",
		"MD5 Hash", "SHA1 Hash", "SHA256 Hash",
		"Timestamp to Time", "Time to Timestamp",
	}, nil)
	operationSelect.SetSelected("Base64 Encode")

	outputEntry := widget.NewMultiLineEntry()
	outputEntry.SetPlaceHolder("Output will appear here...")
	outputEntry.Disable()

	processBtn := widget.NewButton("Process", func() {
		input := inputEntry.Text
		op := operationSelect.Selected

		var result string
		var err error

		switch op {
		case "Base64 Encode":
			result = util.EncodeBase64(input)
		case "Base64 Decode":
			decoded, decErr := util.DecodeBase64(input)
			if decErr != nil {
				err = decErr
			} else {
				result = decoded
			}
		case "Hex Encode":
			result = util.EncodeHex([]byte(input))
		case "Hex Decode":
			decoded, decErr := util.DecodeHex(input)
			if decErr != nil {
				err = decErr
			} else {
				result = string(decoded)
			}
		case "URL Encode":
			result = util.EncodeURL(input)
		case "URL Decode":
			decoded, decErr := util.DecodeURL(input)
			if decErr != nil {
				err = decErr
			} else {
				result = decoded
			}
		case "MD5 Hash":
			result = util.HashMD5(input)
		case "SHA1 Hash":
			result = util.HashSHA1(input)
		case "SHA256 Hash":
			result = util.HashSHA256(input)
		case "Timestamp to Time":
			var ts int64
			_, scanErr := fmt.Sscanf(input, "%d", &ts)
			if scanErr != nil {
				err = fmt.Errorf("invalid timestamp: %v", scanErr)
			} else {
				result = util.TimestampToTime(ts)
			}
		case "Time to Timestamp":
			ts, tsErr := util.TimeToTimestamp(input)
			if tsErr != nil {
				err = tsErr
			} else {
				result = fmt.Sprintf("%d", ts)
			}
		}

		if err != nil {
			outputEntry.SetText(fmt.Sprintf("Error: %v", err))
		} else {
			outputEntry.SetText(result)
		}
	})

	copyBtn := widget.NewButton("Copy Output", func() {
		text := outputEntry.Text
		if text != "" {
			window.Clipboard().SetContent(text)
		}
	})

	return container.NewVBox(
		widget.NewLabel("Input:"),
		container.NewGridWithRows(3, inputEntry),
		widget.NewLabel("Operation:"),
		container.NewHBox(operationSelect, processBtn, copyBtn),
		widget.NewLabel("Output:"),
		container.NewGridWithRows(3, outputEntry),
	)
}

// buildWhoisTab creates the WHOIS query tab content.
func buildWhoisTab(window fyne.Window) fyne.CanvasObject {
	ipEntry := widget.NewEntry()
	ipEntry.SetPlaceHolder("8.8.8.8")

	resultLabel := widget.NewRichTextFromMarkdown("")
	resultLabel.Wrapping = fyne.TextWrapWord

	queryBtn := widget.NewButton("Query WHOIS", func() {
		ip := strings.TrimSpace(ipEntry.Text)
		if ip == "" {
			resultLabel.ParseMarkdown("**Error:** Please enter an IP address.")
			return
		}

		result, err := util.WhoisQuery(ip)
		if err != nil {
			resultLabel.ParseMarkdown(fmt.Sprintf("**Error:** %v", err))
			return
		}

		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("# WHOIS Result for %s\n\n", result.IP))
		if result.Error != "" {
			sb.WriteString(fmt.Sprintf("**Error:** %s\n\n", result.Error))
		}
		sb.WriteString("| Field | Value |\n|-------|-------|\n")
		addRow := func(key, val string) {
			if val != "" {
				sb.WriteString(fmt.Sprintf("| %s | %s |\n", key, val))
			}
		}
		addRow("ASN", result.ASN)
		addRow("ASN Name", result.ASNName)
		addRow("Country", result.Country)
		addRow("ISP", result.ISP)
		addRow("Organization", result.Org)
		addRow("NetRange", result.NetRange)

		if result.RawResponse != "" {
			sb.WriteString("\n---\n\n")
			sb.WriteString("**Raw Response (truncated):**\n\n```\n")
			raw := result.RawResponse
			if len(raw) > 2000 {
				raw = raw[:2000] + "..."
			}
			sb.WriteString(raw)
			sb.WriteString("\n```\n")
		}

		resultLabel.ParseMarkdown(sb.String())
	})

	copyBtn := widget.NewButton("Copy Results", func() {
		ip := strings.TrimSpace(ipEntry.Text)
		if ip == "" {
			return
		}
		result, err := util.WhoisQuery(ip)
		if err != nil {
			return
		}
		text := fmt.Sprintf("WHOIS: %s\nASN: %s (%s)\nCountry: %s\nISP: %s\nOrg: %s\nNetRange: %s",
			result.IP, result.ASN, result.ASNName, result.Country, result.ISP, result.Org, result.NetRange)
		window.Clipboard().SetContent(text)
	})

	return container.NewVBox(
		widget.NewLabel("IP Address:"),
		ipEntry,
		container.NewHBox(queryBtn, copyBtn),
		widget.NewSeparator(),
		container.NewScroll(resultLabel),
	)
}
