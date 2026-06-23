package oui_test

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"scantool/internal/oui"
)

// TestLookupValidMAC verifies that known MAC prefixes resolve to correct vendors.
func TestLookupValidMAC(t *testing.T) {
	db, err := oui.NewDatabase("")
	if err != nil {
		t.Fatalf("NewDatabase: %v", err)
	}

	tests := []struct {
		name   string
		mac    net.HardwareAddr
		vendor string
	}{
		{
			name:   "Cisco 00:00:0C prefix",
			mac:    net.HardwareAddr{0x00, 0x00, 0x0C, 0x12, 0x34, 0x56},
			vendor: "Cisco Systems",
		},
		{
			name:   "Cisco 00:00:0D prefix",
			mac:    net.HardwareAddr{0x00, 0x00, 0x0D, 0xAB, 0xCD, 0xEF},
			vendor: "Cisco Systems",
		},
		{
			name:   "Apple 00:1B:63 prefix",
			mac:    net.HardwareAddr{0x00, 0x1B, 0x63, 0x11, 0x22, 0x33},
			vendor: "Apple Inc.",
		},
		{
			name:   "Intel prefix",
			mac:    net.HardwareAddr{0x00, 0x01, 0xE8, 0x44, 0x55, 0x66},
			vendor: "Intel Corporation",
		},
		{
			name:   "Huawei prefix",
			mac:    net.HardwareAddr{0x00, 0x0E, 0x1E, 0x77, 0x88, 0x99},
			vendor: "Huawei Technologies",
		},
		{
			name:   "Raspberry Pi",
			mac:    net.HardwareAddr{0xB8, 0x27, 0xEB, 0x00, 0x00, 0x01},
			vendor: "Raspberry Pi Foundation",
		},
		{
			name:   "Microsoft prefix",
			mac:    net.HardwareAddr{0x00, 0x03, 0xFF, 0xAA, 0xBB, 0xCC},
			vendor: "Microsoft Corporation",
		},
		{
			name:   "Dell prefix",
			mac:    net.HardwareAddr{0x00, 0x01, 0xF0, 0xDE, 0xAD, 0xBE},
			vendor: "Dell Inc.",
		},
		{
			name:   "VMware prefix",
			mac:    net.HardwareAddr{0x00, 0x05, 0x69, 0x01, 0x02, 0x03},
			vendor: "VMware Inc.",
		},
		{
			name:   "QEMU/KVM prefix",
			mac:    net.HardwareAddr{0x52, 0x54, 0x00, 0x12, 0x34, 0x56},
			vendor: "QEMU/KVM",
		},
		{
			name:   "Docker container prefix",
			mac:    net.HardwareAddr{0xFE, 0x54, 0x00, 0xAA, 0xBB, 0xCC},
			vendor: "Docker Container",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := db.Lookup(tt.mac)
			if got != tt.vendor {
				t.Errorf("Lookup(%v) = %q, want %q", tt.mac, got, tt.vendor)
			}
		})
	}
}

// TestLookupUnknownMAC verifies that unknown MAC returns empty string.
func TestLookupUnknownMAC(t *testing.T) {
	db, err := oui.NewDatabase("")
	if err != nil {
		t.Fatalf("NewDatabase: %v", err)
	}

	// An OUI unlikely to be in any database.
	mac := net.HardwareAddr{0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01}
	got := db.Lookup(mac)
	if got != "" {
		t.Errorf("expected empty string for unknown MAC, got %q", got)
	}
}

// TestLookupShortMAC verifies that MACs with fewer than 3 bytes return empty.
func TestLookupShortMAC(t *testing.T) {
	db, err := oui.NewDatabase("")
	if err != nil {
		t.Fatalf("NewDatabase: %v", err)
	}

	// Only 2 bytes — too short.
	mac := net.HardwareAddr{0x00, 0x00}
	got := db.Lookup(mac)
	if got != "" {
		t.Errorf("expected empty string for short MAC, got %q", got)
	}

	// Nil MAC.
	got = db.Lookup(nil)
	if got != "" {
		t.Errorf("expected empty string for nil MAC, got %q", got)
	}
}

// TestLookupString verifies LookupString with various MAC string formats.
func TestLookupString(t *testing.T) {
	db, err := oui.NewDatabase("")
	if err != nil {
		t.Fatalf("NewDatabase: %v", err)
	}

	tests := []struct {
		name   string
		macStr string
		vendor string
	}{
		{
			name:   "colon-separated Cisco",
			macStr: "00:00:0C:12:34:56",
			vendor: "Cisco Systems",
		},
		{
			name:   "dash-separated Cisco",
			macStr: "00-00-0C-12-34-56",
			vendor: "Cisco Systems",
		},
		{
			name:   "no-separator Cisco",
			macStr: "00000C123456",
			vendor: "Cisco Systems",
		},
		{
			name:   "colon-separated Apple",
			macStr: "00:1B:63:AB:CD:EF",
			vendor: "Apple Inc.",
		},
		{
			name:   "dash-separated Apple",
			macStr: "00-1B-63-AB-CD-EF",
			vendor: "Apple Inc.",
		},
		{
			name:   "no-separator Apple",
			macStr: "001B63ABCDEF",
			vendor: "Apple Inc.",
		},
		{
			name:   "mixed case dash-separated Netgear",
			macStr: "00-0f-b5-12-34-56",
			vendor: "Netgear Inc.",
		},
		{
			name:   "dot-separated Cisco EUI-48",
			macStr: "0000.0C12.3456",
			vendor: "Cisco Systems",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := db.LookupString(tt.macStr)
			if got != tt.vendor {
				t.Errorf("LookupString(%q) = %q, want %q", tt.macStr, got, tt.vendor)
			}
		})
	}
}

// TestLookupStringInvalid verifies that invalid strings return empty.
func TestLookupStringInvalid(t *testing.T) {
	db, err := oui.NewDatabase("")
	if err != nil {
		t.Fatalf("NewDatabase: %v", err)
	}

	tests := []struct {
		name   string
		macStr string
	}{
		{"invalid hex", "XX:YY:ZZ:12:34:56"},
		{"too short", "00:00"},
		{"empty string", ""},
		{"random text", "not-a-mac-address"},
		{"incomplete", "00:00:0C:12"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := db.LookupString(tt.macStr)
			if got != "" {
				t.Errorf("LookupString(%q) = %q, want empty string", tt.macStr, got)
			}
		})
	}
}

// TestBuiltinDatabaseHasEntries verifies the built-in database contains entries.
func TestBuiltinDatabaseHasEntries(t *testing.T) {
	db, err := oui.NewDatabase("")
	if err != nil {
		t.Fatalf("NewDatabase: %v", err)
	}

	if !db.IsLoaded() {
		t.Error("expected database to report loaded=true")
	}

	count := db.Count()
	if count == 0 {
		t.Error("expected non-zero entry count for builtin database")
	}
	if count < 100 {
		t.Errorf("expected at least 100 entries in builtin database, got %d", count)
	}
}

// TestCount verifies the count after loading.
func TestCount(t *testing.T) {
	db, err := oui.NewDatabase("")
	if err != nil {
		t.Fatalf("NewDatabase: %v", err)
	}

	n := db.Count()
	if n == 0 {
		t.Error("Count should be > 0 for builtin database")
	}
	t.Logf("Builtin database has %d entries", n)
}

// TestNewDatabaseEmptyPathLoadsBuiltin verifies empty string path loads builtin.
func TestNewDatabaseEmptyPathLoadsBuiltin(t *testing.T) {
	db, err := oui.NewDatabase("")
	if err != nil {
		t.Fatalf("NewDatabase with empty path: %v", err)
	}

	if !db.IsLoaded() {
		t.Error("expected database to be loaded with builtin entries")
	}

	if db.Count() == 0 {
		t.Error("expected entries when loading builtin database")
	}
}

// TestNewDatabaseNonExistentFile returns error.
func TestNewDatabaseNonExistentFile(t *testing.T) {
	_, err := oui.NewDatabase("/nonexistent/path/oui.txt")
	if err == nil {
		t.Error("expected error for non-existent file path")
	}
}

// TestLoadFileOnExistingDatabase verifies that loading an external OUI file works.
func TestLoadFileOnExistingDatabase(t *testing.T) {
	db, err := oui.NewDatabase("")
	if err != nil {
		t.Fatalf("NewDatabase: %v", err)
	}

	// Create a temporary OUI file.
	content := "00-00-0C\tCisco Systems\nAA-BB-CC\tTestVendor Inc.\n"
	tmpFile := filepath.Join(t.TempDir(), "test_oui.txt")
	if err := os.WriteFile(tmpFile, []byte(content), 0600); err != nil {
		t.Fatalf("write temp OUI file: %v", err)
	}

	if err := db.LoadFile(tmpFile); err != nil {
		t.Fatalf("LoadFile: %v", err)
	}

	// Now the AA-BB-CC prefix should resolve.
	mac := net.HardwareAddr{0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33}
	got := db.Lookup(mac)
	if got != "TestVendor Inc." {
		t.Errorf("after LoadFile, Lookup(AA:BB:CC) = %q, want TestVendor Inc.", got)
	}

	// Original entries should still be there.
	cisco := net.HardwareAddr{0x00, 0x00, 0x0C, 0x12, 0x34, 0x56}
	got = db.Lookup(cisco)
	if got != "Cisco Systems" {
		t.Errorf("original entry should still exist, got %q", got)
	}
}

// TestLookupCaseInsensitive verifies MAC lookup is case-insensitive.
func TestLookupCaseInsensitive(t *testing.T) {
	db, err := oui.NewDatabase("")
	if err != nil {
		t.Fatalf("NewDatabase: %v", err)
	}

	// Lowercase MAC string should still resolve.
	got := db.LookupString("00:00:0c:12:34:56")
	if got != "Cisco Systems" {
		t.Errorf("case-insensitive lookup: got %q, want Cisco Systems", got)
	}
}
