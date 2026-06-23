package dialogs

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"scantool/internal/i18n"
)

// ShowHTTPPreview fetches the HTTP response from a target and displays it in a dialog.
func ShowHTTPPreview(ip netip.Addr, port int, window fyne.Window) {
	statusLabel := widget.NewLabel("Fetching...")
	headerLabel := widget.NewLabel("")
	bodyEntry := widget.NewMultiLineEntry()
	bodyEntry.SetMinRowsVisible(15)
	bodyEntry.Disable()

	progressBar := widget.NewProgressBarInfinite()

	content := container.NewVBox(
		progressBar,
		statusLabel,
		widget.NewSeparator(),
		widget.NewLabel("Response Headers:"),
		headerLabel,
		widget.NewSeparator(),
		widget.NewLabel("Response Body (first 10KB):"),
		bodyEntry,
	)

	copyBtn := widget.NewButton("Copy Response", func() {
		window.Clipboard().SetContent(bodyEntry.Text)
	})
	copyBtn.Hidden = true

	dlg := dialog.NewCustom(i18n.T("dialog.http_preview")+" - "+fmt.Sprintf("%s:%d", ip.String(), port), "Close",
		container.NewBorder(nil, copyBtn, nil, nil, content), window)
	dlg.Resize(fyne.NewSize(700, 550))
	dlg.Show()

	// Fetch HTTP response in background
	go func() {
		result := fetchHTTPResponse(ip, port)
		if result.Error != "" {
			statusLabel.SetText("Error: " + result.Error)
			progressBar.Hide()
			return
		}

		scheme := "http"
		if port == 443 || result.TLS {
			scheme = "https"
		}

		statusLabel.SetText(fmt.Sprintf("%s://%s:%d  -  Status: %s  -  Size: %d bytes",
			scheme, ip.String(), port, result.Status, len(result.Body)))

		headerLabel.SetText(result.Headers)
		bodyEntry.SetText(string(result.Body))
		if bodyEntry != nil {
			bodyEntry.Refresh()
		}

		progressBar.Hide()
		copyBtn.Show()
	}()
}

// HTTPResponseResult holds the result of an HTTP fetch.
type HTTPResponseResult struct {
	Status  string
	Headers string
	Body    []byte
	TLS     bool
	Error   string
}

// fetchHTTPResponse attempts to fetch an HTTP response from a target.
func fetchHTTPResponse(ip netip.Addr, port int) HTTPResponseResult {
	result := HTTPResponseResult{}

	addr := net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))
	timeout := 5 * time.Second

	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		result.Error = fmt.Sprintf("Connection failed: %v", err)
		return result
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(timeout))

	// Send HTTP GET request
	host := ip.String()
	if port != 80 {
		host = addr
	}
	request := fmt.Sprintf("GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: ScanTool/1.0\r\nAccept: */*\r\n\r\n", host)
	if _, err := conn.Write([]byte(request)); err != nil {
		result.Error = fmt.Sprintf("Failed to send request: %v", err)
		return result
	}

	// Read response with 10KB limit
	var buf [10240]byte
	n, err := conn.Read(buf[:])
	if err != nil && err != io.EOF {
		if n == 0 {
			result.Error = fmt.Sprintf("Failed to read response: %v", err)
			return result
		}
	}

	response := string(buf[:n])
	lines := strings.Split(response, "\r\n")

	// Parse status line
	if len(lines) > 0 {
		result.Status = lines[0]
	}

	// Separate headers from body
	headerEnd := 0
	for i, line := range lines {
		if line == "" {
			headerEnd = i
			break
		}
	}

	if headerEnd > 0 {
		result.Headers = strings.Join(lines[1:headerEnd], "\r\n")
	}

	// Extract body
	if headerEnd > 0 && headerEnd+1 < len(lines) {
		bodyLines := lines[headerEnd+1:]
		result.Body = []byte(strings.Join(bodyLines, "\n"))
	} else if headerEnd == 0 && n > 0 {
		result.Body = buf[:n]
	}

	return result
}

// ShowBannerPreview displays a raw banner in a simple dialog.
func ShowBannerPreview(title string, banner string, window fyne.Window) {
	textEntry := widget.NewMultiLineEntry()
	textEntry.SetText(banner)
	textEntry.SetMinRowsVisible(15)
	textEntry.Disable()

	copyBtn := widget.NewButton(i18n.T("ctx.copy_banner"), func() {
		window.Clipboard().SetContent(banner)
	})

	dlg := dialog.NewCustom(title, "Close",
		container.NewBorder(nil, copyBtn, nil, nil, textEntry), window)
	dlg.Resize(fyne.NewSize(600, 400))
	dlg.Show()
}
