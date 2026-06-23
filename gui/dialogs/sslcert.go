package dialogs

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"scantool/internal/i18n"
	"scantool/internal/model"
)

// ShowSSLCert opens a dialog displaying SSL/TLS certificate details.
func ShowSSLCert(cert *model.TLSCertInfo, win fyne.Window) {
	if cert == nil {
		dialog.ShowInformation(i18n.T("dialog.no_results"), i18n.T("dialog.no_results"), win)
		return
	}

	content := buildSSLCertContent(cert, win)
	scroll := container.NewVScroll(content)
	scroll.SetMinSize(fyne.NewSize(500, 400))

	dlg := dialog.NewCustom(i18n.T("dialog.ssl_cert"), "Close", scroll, win)
	dlg.Resize(fyne.NewSize(550, 500))
	dlg.Show()
}

// buildSSLCertContent constructs the certificate details form with warning badges.
func buildSSLCertContent(cert *model.TLSCertInfo, win fyne.Window) fyne.CanvasObject {
	var warnings []fyne.CanvasObject

	if cert.IsExpired {
		warnings = append(warnings, newWarningBadge("EXPIRED", "The certificate has expired. The site may be insecure."))
	}
	if cert.IsSelfSigned {
		warnings = append(warnings, newWarningBadge("SELF-SIGNED", "This certificate is self-signed and not trusted by a public CA."))
	}
	if cert.IsWeakKey {
		warnings = append(warnings, newWarningBadge("WEAK KEY", "The public key size or algorithm is considered weak."))
	}

	form := &widget.Form{}

	if cert.Subject != "" {
		form.Append("Subject", widget.NewLabel(cert.Subject))
	}
	if cert.Issuer != "" {
		form.Append("Issuer", widget.NewLabel(cert.Issuer))
	}

	form.Append("Valid From", widget.NewLabel(cert.NotBefore.Format("2006-01-02 15:04:05")))
	form.Append("Valid Until", widget.NewLabel(cert.NotAfter.Format("2006-01-02 15:04:05")))

	if len(cert.SANs) > 0 {
		form.Append("Subject Alt Names", widget.NewLabel(strings.Join(cert.SANs, ", ")))
	}
	if cert.PublicKeyAlgorithm != "" {
		form.Append("Public Key Algorithm", widget.NewLabel(cert.PublicKeyAlgorithm))
	}
	if cert.KeySize > 0 {
		form.Append("Key Size", widget.NewLabel(fmt.Sprintf("%d bits", cert.KeySize)))
	}
	if cert.SignatureAlgorithm != "" {
		form.Append("Signature Algorithm", widget.NewLabel(cert.SignatureAlgorithm))
	}
	if cert.SHA1Fingerprint != "" {
		form.Append("SHA1 Fingerprint", newMonospaceLabel(cert.SHA1Fingerprint))
	}
	if cert.SHA256Fingerprint != "" {
		form.Append("SHA256 Fingerprint", newMonospaceLabel(cert.SHA256Fingerprint))
	}

	// Copy button
	copyBtn := widget.NewButton("Copy Certificate Info", func() {
		win.Clipboard().SetContent(formatCertInfo(cert))
	})

	var content fyne.CanvasObject
	if len(warnings) > 0 {
		warningBox := container.NewVBox(warnings...)
		content = container.NewVBox(warningBox, widget.NewSeparator(), form, widget.NewSeparator(), copyBtn)
	} else {
		content = container.NewVBox(form, widget.NewSeparator(), copyBtn)
	}

	return content
}

// newWarningBadge creates a colored warning badge widget.
func newWarningBadge(label, tooltip string) fyne.CanvasObject {
	badge := widget.NewLabel("WARNING: " + label)
	return container.NewHBox(
		widget.NewLabel("!"),
		badge,
	)
}

// newMonospaceLabel creates a label suitable for displaying fingerprints.
func newMonospaceLabel(text string) *widget.Label {
	l := widget.NewLabel(text)
	return l
}

// formatCertInfo formats certificate info as text for clipboard.
func formatCertInfo(cert *model.TLSCertInfo) string {
	var b strings.Builder

	b.WriteString(fmt.Sprintf("Subject:            %s\n", cert.Subject))
	b.WriteString(fmt.Sprintf("Issuer:             %s\n", cert.Issuer))
	b.WriteString(fmt.Sprintf("Valid From:         %s\n", cert.NotBefore.Format("2006-01-02 15:04:05")))
	b.WriteString(fmt.Sprintf("Valid Until:        %s\n", cert.NotAfter.Format("2006-01-02 15:04:05")))

	if len(cert.SANs) > 0 {
		b.WriteString(fmt.Sprintf("Subject Alt Names:  %s\n", strings.Join(cert.SANs, ", ")))
	}
	if cert.PublicKeyAlgorithm != "" {
		b.WriteString(fmt.Sprintf("Public Key Algo:    %s\n", cert.PublicKeyAlgorithm))
	}
	if cert.KeySize > 0 {
		b.WriteString(fmt.Sprintf("Key Size:           %d bits\n", cert.KeySize))
	}
	if cert.SignatureAlgorithm != "" {
		b.WriteString(fmt.Sprintf("Signature Algo:     %s\n", cert.SignatureAlgorithm))
	}
	if cert.SHA1Fingerprint != "" {
		b.WriteString(fmt.Sprintf("SHA1 Fingerprint:   %s\n", cert.SHA1Fingerprint))
	}
	if cert.SHA256Fingerprint != "" {
		b.WriteString(fmt.Sprintf("SHA256 Fingerprint: %s\n", cert.SHA256Fingerprint))
	}

	if cert.IsSelfSigned {
		b.WriteString("WARNING: Self-signed certificate\n")
	}
	if cert.IsExpired {
		b.WriteString("WARNING: Certificate has expired\n")
	}
	if cert.IsWeakKey {
		b.WriteString("WARNING: Weak key detected\n")
	}

	return b.String()
}
