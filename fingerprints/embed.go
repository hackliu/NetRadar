// Package fingerprints provides embedded fingerprint databases compiled into the binary.
package fingerprints

import (
	_ "embed"
)

// NmapServiceProbes contains the embedded nmap-service-probes file content.
//
//go:embed nmap-service-probes
var NmapServiceProbes []byte

// RecogXML contains the embedded Rapid7 Recog XML fingerprint data.
//
//go:embed recog.xml
var RecogXML []byte
