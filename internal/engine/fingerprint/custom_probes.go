package fingerprint

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// customProbeFile is the JSON structure for custom probe definitions loaded
// from an external file.
type customProbeFile struct {
	Probes []customProbeDef `json:"probes"`
}

// customProbeDef is a single probe definition in the JSON format.
type customProbeDef struct {
	Name       string            `json:"name"`
	Protocol   string            `json:"protocol"`
	Ports      []int             `json:"ports"`
	SSLPorts   []int             `json:"sslports,omitempty"`
	PayloadHex string            `json:"payload_hex"`
	Payload    string            `json:"payload,omitempty"`
	Rarity     int               `json:"rarity,omitempty"`
	Matches    []customMatchDef  `json:"matches,omitempty"`
	Fallback   string            `json:"fallback,omitempty"`
	TotalWait  int               `json:"totalwaitms,omitempty"`
}

// customMatchDef is a single match definition in the JSON format.
type customMatchDef struct {
	Pattern  string `json:"pattern"`
	Service  string `json:"service"`
	Version  string `json:"version,omitempty"`
	Extra    string `json:"extra,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	OSType   string `json:"os_type,omitempty"`
	Device   string `json:"device_type,omitempty"`
	Soft     bool   `json:"soft,omitempty"`
}

// LoadCustomProbes reads a JSON file containing custom probe definitions and
// returns a slice of Probe values. Custom probes take priority over built-in
// probes during matching when both sets are provided to the engine.
//
// The expected JSON format is:
//
//	{
//	  "probes": [
//	    {
//	      "name": "MyProbe",
//	      "protocol": "tcp",
//	      "ports": [80, 443],
//	      "payload_hex": "474554202f20485454502f312e300d0a",
//	      "matches": [
//	        {
//	          "pattern": "Server: (.+)",
//	          "service": "http",
//	          "version": "$1",
//	          "extra": "",
//	          "soft": false
//	        }
//	      ]
//	    }
//	  ]
//	}
func LoadCustomProbes(path string) ([]Probe, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read custom probes file %s: %w", path, err)
	}

	var file customProbeFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("parse custom probes JSON from %s: %w", path, err)
	}

	probes := make([]Probe, 0, len(file.Probes))
	for i, def := range file.Probes {
		probe, err := convertCustomProbe(def, i)
		if err != nil {
			return nil, fmt.Errorf("custom probe #%d (%q): %w", i, def.Name, err)
		}
		probes = append(probes, probe)
	}

	return probes, nil
}

// convertCustomProbe converts a single JSON probe definition into an internal
// Probe struct, validating required fields and decoding hex payloads.
func convertCustomProbe(def customProbeDef, index int) (Probe, error) {
	if def.Name == "" {
		return Probe{}, fmt.Errorf("probe name is required")
	}
	if def.Protocol == "" {
		return Probe{}, fmt.Errorf("probe protocol is required (tcp or udp)")
	}
	protocol := strings.ToLower(def.Protocol)
	if protocol != "tcp" && protocol != "udp" {
		return Probe{}, fmt.Errorf("protocol must be tcp or udp, got %q", def.Protocol)
	}

	// Decode payload.
	var payload []byte
	if def.PayloadHex != "" {
		decoded, err := hex.DecodeString(def.PayloadHex)
		if err != nil {
			return Probe{}, fmt.Errorf("invalid payload_hex: %w", err)
		}
		payload = decoded
	} else if def.Payload != "" {
		payload = []byte(def.Payload)
	}

	probe := Probe{
		Protocol:   protocol,
		Name:       def.Name,
		Payload:    payload,
		PayloadHex: def.PayloadHex,
		Ports:      def.Ports,
		SSLPorts:   def.SSLPorts,
		Rarity:     def.Rarity,
		Fallback:   def.Fallback,
		TotalWaitMS: def.TotalWait,
	}

	for j, md := range def.Matches {
		if md.Pattern == "" {
			return Probe{}, fmt.Errorf("match #%d: pattern is required", j)
		}
		if md.Service == "" {
			return Probe{}, fmt.Errorf("match #%d: service is required", j)
		}

		m := Match{
			Pattern:         md.Pattern,
			Service:         md.Service,
			VersionTemplate: md.Version,
			ExtraTemplate:   md.Extra,
			HostnameTemplate: md.Hostname,
			OSTypeTemplate:  md.OSType,
			DeviceTypeTemplate: md.Device,
			IsSoft:          md.Soft,
		}

		if md.Soft {
			probe.SoftMatches = append(probe.SoftMatches, m)
		} else {
			probe.Matches = append(probe.Matches, m)
		}
	}

	return probe, nil
}
