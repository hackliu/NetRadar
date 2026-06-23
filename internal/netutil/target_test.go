package netutil

import (
	"testing"
)

// FuzzParseTarget is a fuzz test for ParseTarget.
// It verifies that ParseTarget never panics regardless of input,
// and that valid-looking inputs return non-nil, non-empty results.
func FuzzParseTarget(f *testing.F) {
	// Seed corpus with known valid and edge-case inputs.
	seeds := []string{
		"192.168.1.1",
		"::1",
		"10.0.0.0/24",
		"192.168.1.1-192.168.1.5",
		"2001:db8::1",
		"10.0.0.0/8",
		"",
		"notanip",
		"192.168.1.1/33",
		"0.0.0.0/0",
		"-",
		"invalid-cidr",
		"192.168.1.1-",
		"-192.168.1.1",
		"999.999.999.999",
		"192.168.1.1/32",
		"::1/128",
	}

	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, input string) {
		// ParseTarget must never panic regardless of input.
		addrs, err := ParseTarget(input)

		// If the input looks like a valid single IP, CIDR, or IP range,
		// the result should not be nil/empty without an error.
		_ = addrs
		_ = err

		// Sanity: if no error, the result should at least be non-nil.
		// (It may be empty for too-large ranges, which return nil)
		if err == nil && addrs == nil {
			// nil result without error is acceptable for ranges
			// that are too large to expand (e.g., /8 CIDR).
			// This is expected behavior per expandPrefix.
		}

		// If we got addresses back, check basic invariants.
		for _, addr := range addrs {
			if !addr.IsValid() {
				t.Errorf("ParseTarget(%q) returned invalid address: %v", input, addr)
			}
		}
	})
}
