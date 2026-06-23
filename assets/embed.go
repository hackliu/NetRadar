// Package assets provides embedded resources (config templates, icons, fonts)
// compiled into the binary using Go's embed package.
package assets

import (
	_ "embed"
)

// DefaultConfigJSON is the default application configuration embedded at build time.
//
//go:embed default_config.json
var DefaultConfigJSON []byte

// DefaultProfileQuick is a pre-built "Quick Scan" profile.
//
//go:embed profiles/quick_scan.json
var DefaultProfileQuick []byte

// DefaultProfileStandard is a pre-built "Standard Scan" profile.
//
//go:embed profiles/standard_scan.json
var DefaultProfileStandard []byte

// DefaultProfileDeep is a pre-built "Deep Scan" profile.
//
//go:embed profiles/deep_scan.json
var DefaultProfileDeep []byte
