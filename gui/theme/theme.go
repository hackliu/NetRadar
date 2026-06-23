// Package theme provides custom light and dark Fyne themes for the scantool application,
// with color-coded port states and a professional network scanning aesthetic.
package theme

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
)

// Port state colors for consistent visual coding across the application.
var (
	// PortOpenColor is the green color used for open ports.
	PortOpenColor = color.NRGBA{R: 0x00, G: 0xC8, B: 0x53, A: 0xFF}
	// PortClosedColor is the red color used for closed ports.
	PortClosedColor = color.NRGBA{R: 0xE5, G: 0x3E, B: 0x3E, A: 0xFF}
	// PortFilteredColor is the orange color used for filtered ports.
	PortFilteredColor = color.NRGBA{R: 0xFF, G: 0x98, B: 0x00, A: 0xFF}
	// PortOpenFilteredColor is the yellow color used for open|filtered ports.
	PortOpenFilteredColor = color.NRGBA{R: 0xFF, G: 0xD6, B: 0x00, A: 0xFF}
	// PortUnfilteredColor is a gray-blue color used for unfiltered ports.
	PortUnfilteredColor = color.NRGBA{R: 0x60, G: 0x7D, B: 0x8B, A: 0xFF}
)

// PortStateColor returns the appropriate color for a given port state string.
func PortStateColor(state string) color.Color {
	switch state {
	case "open":
		return PortOpenColor
	case "closed":
		return PortClosedColor
	case "filtered":
		return PortFilteredColor
	case "open|filtered":
		return PortOpenFilteredColor
	case "unfiltered":
		return PortUnfilteredColor
	default:
		return color.NRGBA{R: 0x99, G: 0x99, B: 0x99, A: 0xFF}
	}
}

// ScanToolDarkTheme is a custom dark theme with adjusted colors for the network scanner UI.
type ScanToolDarkTheme struct{}

// ScanToolLightTheme is a custom light theme with adjusted colors for the network scanner UI.
type ScanToolLightTheme struct{}

// Color returns the themed color for the given color name.
func (t ScanToolDarkTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	switch name {
	case theme.ColorNameBackground:
		return color.NRGBA{R: 0x1A, G: 0x1A, B: 0x2E, A: 0xFF}
	case theme.ColorNameOverlayBackground:
		return color.NRGBA{R: 0x24, G: 0x24, B: 0x3E, A: 0xFF}
	case theme.ColorNameInputBackground:
		return color.NRGBA{R: 0x2A, G: 0x2A, B: 0x40, A: 0xFF}
	case theme.ColorNameButton:
		return color.NRGBA{R: 0x3A, G: 0x3A, B: 0x50, A: 0xFF}
	case theme.ColorNameDisabledButton:
		return color.NRGBA{R: 0x2A, G: 0x2A, B: 0x35, A: 0x80}
	case theme.ColorNameForeground:
		return color.NRGBA{R: 0xE0, G: 0xE0, B: 0xE6, A: 0xFF}
	case theme.ColorNameDisabled:
		return color.NRGBA{R: 0x66, G: 0x66, B: 0x77, A: 0xFF}
	case theme.ColorNamePrimary:
		return color.NRGBA{R: 0x00, G: 0x8B, B: 0xD2, A: 0xFF}
	case theme.ColorNameHover:
		return color.NRGBA{R: 0x00, G: 0x5A, B: 0x9E, A: 0xFF}
	case theme.ColorNameFocus:
		return color.NRGBA{R: 0x00, G: 0x8B, B: 0xD2, A: 0x60}
	case theme.ColorNamePressed:
		return color.NRGBA{R: 0x00, G: 0x4A, B: 0x8E, A: 0xFF}
	case theme.ColorNameScrollBar:
		return color.NRGBA{R: 0x44, G: 0x44, B: 0x55, A: 0x80}
	case theme.ColorNameShadow:
		return color.NRGBA{R: 0x00, G: 0x00, B: 0x00, A: 0x40}
	case theme.ColorNameSeparator:
		return color.NRGBA{R: 0x44, G: 0x44, B: 0x55, A: 0xFF}
	case theme.ColorNameMenuBackground:
		return color.NRGBA{R: 0x24, G: 0x24, B: 0x3E, A: 0xFF}
	case theme.ColorNameHeaderBackground:
		return color.NRGBA{R: 0x2A, G: 0x2A, B: 0x40, A: 0xFF}
	case theme.ColorNameHyperlink:
		return color.NRGBA{R: 0x00, G: 0x8B, B: 0xD2, A: 0xFF}
	case theme.ColorNamePlaceHolder:
		return color.NRGBA{R: 0x88, G: 0x88, B: 0x99, A: 0xFF}
	case theme.ColorNameSelection:
		return color.NRGBA{R: 0x00, G: 0x7B, B: 0xC2, A: 0x50}
	default:
		return theme.DefaultTheme().Color(name, variant)
	}
}

// Color returns the themed color for the light theme.
func (t ScanToolLightTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	switch name {
	case theme.ColorNameBackground:
		return color.NRGBA{R: 0xF5, G: 0xF5, B: 0xFA, A: 0xFF}
	case theme.ColorNameOverlayBackground:
		return color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
	case theme.ColorNameInputBackground:
		return color.NRGBA{R: 0xEA, G: 0xEA, B: 0xF0, A: 0xFF}
	case theme.ColorNameButton:
		return color.NRGBA{R: 0xE0, G: 0xE0, B: 0xE8, A: 0xFF}
	case theme.ColorNameDisabledButton:
		return color.NRGBA{R: 0xDD, G: 0xDD, B: 0xE0, A: 0x80}
	case theme.ColorNameForeground:
		return color.NRGBA{R: 0x1A, G: 0x1A, B: 0x25, A: 0xFF}
	case theme.ColorNameDisabled:
		return color.NRGBA{R: 0x99, G: 0x99, B: 0xAA, A: 0xFF}
	case theme.ColorNamePrimary:
		return color.NRGBA{R: 0x00, G: 0x6B, B: 0xC2, A: 0xFF}
	case theme.ColorNameHover:
		return color.NRGBA{R: 0x00, G: 0x4A, B: 0x8E, A: 0xFF}
	case theme.ColorNameFocus:
		return color.NRGBA{R: 0x00, G: 0x6B, B: 0xC2, A: 0x40}
	case theme.ColorNamePressed:
		return color.NRGBA{R: 0x00, G: 0x3A, B: 0x7E, A: 0xFF}
	case theme.ColorNameScrollBar:
		return color.NRGBA{R: 0xBB, G: 0xBB, B: 0xCC, A: 0x80}
	case theme.ColorNameShadow:
		return color.NRGBA{R: 0x00, G: 0x00, B: 0x00, A: 0x20}
	case theme.ColorNameSeparator:
		return color.NRGBA{R: 0xCC, G: 0xCC, B: 0xD5, A: 0xFF}
	case theme.ColorNameMenuBackground:
		return color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
	case theme.ColorNameHeaderBackground:
		return color.NRGBA{R: 0xE8, G: 0xE8, B: 0xF0, A: 0xFF}
	case theme.ColorNameHyperlink:
		return color.NRGBA{R: 0x00, G: 0x6B, B: 0xC2, A: 0xFF}
	case theme.ColorNamePlaceHolder:
		return color.NRGBA{R: 0x88, G: 0x88, B: 0x99, A: 0xFF}
	case theme.ColorNameSelection:
		return color.NRGBA{R: 0x00, G: 0x5B, B: 0xA2, A: 0x40}
	default:
		return theme.DefaultTheme().Color(name, variant)
	}
}

// Font returns the themed font resource.
func (t ScanToolDarkTheme) Font(style fyne.TextStyle) fyne.Resource {
	return theme.DefaultTheme().Font(style)
}

// Font returns the themed font resource for the light theme.
func (t ScanToolLightTheme) Font(style fyne.TextStyle) fyne.Resource {
	return theme.DefaultTheme().Font(style)
}

// Icon returns the themed icon resource.
func (t ScanToolDarkTheme) Icon(name fyne.ThemeIconName) fyne.Resource {
	return theme.DefaultTheme().Icon(name)
}

// Icon returns the themed icon resource for the light theme.
func (t ScanToolLightTheme) Icon(name fyne.ThemeIconName) fyne.Resource {
	return theme.DefaultTheme().Icon(name)
}

// Size returns the themed size for the given size name.
func (t ScanToolDarkTheme) Size(name fyne.ThemeSizeName) float32 {
	return theme.DefaultTheme().Size(name)
}

// Size returns the themed size for the light theme.
func (t ScanToolLightTheme) Size(name fyne.ThemeSizeName) float32 {
	return theme.DefaultTheme().Size(name)
}

// NewTheme returns the appropriate custom theme based on the name.
func NewTheme(themeName string) fyne.Theme {
	switch themeName {
	case "light":
		return ScanToolLightTheme{}
	case "dark":
		return ScanToolDarkTheme{}
	default:
		return ScanToolDarkTheme{}
	}
}
