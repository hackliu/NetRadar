package netutil

import (
	"net/netip"
	"testing"
)

// ---------------------------------------------------------------------------
// ParseTarget
// ---------------------------------------------------------------------------

func TestParseTarget(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantCount int
		wantErr   bool
		wantNil   bool // true when result slice itself is nil (nil means "too large")
	}{
		// Single IP
		{name: "IPv4 single", input: "192.168.1.1", wantCount: 1, wantErr: false},
		{name: "IPv6 single", input: "::1", wantCount: 1, wantErr: false},
		{name: "IPv6 full", input: "2001:db8::1", wantCount: 1, wantErr: false},

		// CIDR
		{name: "CIDR /24", input: "192.168.1.0/24", wantCount: 256, wantErr: false},
		{name: "CIDR /30", input: "10.0.0.0/30", wantCount: 4, wantErr: false},
		{name: "CIDR /32", input: "10.0.0.1/32", wantCount: 1, wantErr: false},
		{name: "IPv6 CIDR /128", input: "::1/128", wantCount: 1, wantErr: false},
		{name: "IPv6 CIDR /120", input: "2001:db8::/120", wantCount: 256, wantErr: false},

		// Large CIDR -- returns nil (too large)
		{name: "CIDR /8 too large", input: "10.0.0.0/8", wantCount: 0, wantErr: false, wantNil: true},
		{name: "CIDR /0 too large", input: "0.0.0.0/0", wantCount: 0, wantErr: false, wantNil: true},

		// IP range
		{name: "IP range small", input: "192.168.1.1-192.168.1.5", wantCount: 5, wantErr: false},
		{name: "IP range adjacent", input: "10.0.0.1-10.0.0.2", wantCount: 2, wantErr: false},

		// Invalid inputs
		{name: "not an IP", input: "notanip", wantErr: true},
		{name: "invalid CIDR mask", input: "192.168.1.1/33", wantErr: true},
		{name: "empty string", input: "", wantErr: true},
		{name: "whitespace only", input: "   ", wantErr: true},
		{name: "garbage CIDR", input: "invalid-cidr", wantErr: true},
		{name: "reversed range", input: "192.168.1.5-192.168.1.1", wantErr: true},
		{name: "range mixed v4 v6", input: "192.168.1.1-::1", wantErr: true},
		{name: "incomplete range", input: "192.168.1.1-", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseTarget(tt.input)

			if tt.wantErr {
				if err == nil {
					t.Errorf("ParseTarget(%q) expected error, got nil", tt.input)
				}
				return
			}

			if err != nil {
				t.Errorf("ParseTarget(%q) unexpected error: %v", tt.input, err)
				return
			}

			if tt.wantNil {
				if got != nil {
					t.Errorf("ParseTarget(%q) expected nil result (too large), got %d addrs", tt.input, len(got))
				}
				return
			}

			if len(got) != tt.wantCount {
				t.Errorf("ParseTarget(%q) count = %d, want %d", tt.input, len(got), tt.wantCount)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// PortRange
// ---------------------------------------------------------------------------

func TestPortRange(t *testing.T) {
	tests := []struct {
		name    string
		spec    string
		want    []int
		wantErr bool
		wantNil bool // both result and error are nil
	}{
		{
			name: "single port",
			spec: "80",
			want: []int{80},
		},
		{
			name: "comma list",
			spec: "80,443,8080",
			want: []int{80, 443, 8080},
		},
		{
			name: "port range",
			spec: "8000-8080",
			want: func() []int {
				ports := make([]int, 81)
				for i := 0; i < 81; i++ {
					ports[i] = 8000 + i
				}
				return ports
			}(),
		},
		{
			name: "mixed spec",
			spec: "80,443,8000-8080,9000",
			want: nil, // checked separately below
		},
		{
			name:    "empty string",
			spec:    "",
			wantNil: true,
		},
		{
			name:    "invalid port",
			spec:    "abc",
			wantErr: true,
		},
		{
			name:    "port out of range high",
			spec:    "99999",
			wantErr: true,
		},
		{
			name:    "port zero",
			spec:    "0",
			wantErr: true,
		},
		{
			name:    "range invalid",
			spec:    "abc-def",
			wantErr: true,
		},
		{
			name: "reversed range swapped",
			spec: "8080-8000",
			want: func() []int {
				ports := make([]int, 81)
				for i := 0; i < 81; i++ {
					ports[i] = 8000 + i
				}
				return ports
			}(),
		},
		{
			name: "whitespace in spec",
			spec: " 80 , 443 , 8080 ",
			want: []int{80, 443, 8080},
		},
		{
			name: "duplicates removed",
			spec: "80,80,443",
			want: []int{80, 443},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := PortRange(tt.spec)

			if tt.wantNil {
				if got != nil || err != nil {
					t.Errorf("PortRange(%q) = (%v, %v), want (nil, nil)", tt.spec, got, err)
				}
				return
			}

			if tt.wantErr {
				if err == nil {
					t.Errorf("PortRange(%q) expected error, got nil", tt.spec)
				}
				return
			}

			if err != nil {
				t.Errorf("PortRange(%q) unexpected error: %v", tt.spec, err)
				return
			}

			// Handle the "mixed spec" case separately
			if tt.name == "mixed spec" {
				// Expected: 80, 443, and 8000 through 8080, plus 9000 -- all sorted
				expected := []int{80, 443, 9000}
				rangePorts := make([]int, 81)
				for i := 0; i < 81; i++ {
					rangePorts[i] = 8000 + i
				}
				expected = append(expected, rangePorts...)
				sortInts(expected)
				if len(got) != len(expected) {
					t.Errorf("PortRange(%q) len = %d, want %d", tt.spec, len(got), len(expected))
					return
				}
				for i := range expected {
					if got[i] != expected[i] {
						t.Errorf("PortRange(%q) at %d = %d, want %d", tt.spec, i, got[i], expected[i])
						return
					}
				}
				return
			}

			// Verify sorted
			for i := 1; i < len(got); i++ {
				if got[i] < got[i-1] {
					t.Errorf("PortRange(%q) not sorted at index %d: %d < %d", tt.spec, i, got[i], got[i-1])
				}
			}

			if len(got) != len(tt.want) {
				t.Errorf("PortRange(%q) len = %d, want %d", tt.spec, len(got), len(tt.want))
				return
			}
			for i := range tt.want {
				if got[i] != tt.want[i] {
					t.Errorf("PortRange(%q) at %d = %d, want %d", tt.spec, i, got[i], tt.want[i])
				}
			}
		})
	}
}

// sortInts is a local helper to avoid import loops — it sorts in place.
func sortInts(s []int) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// ---------------------------------------------------------------------------
// TargetIterator
// ---------------------------------------------------------------------------

func TestTargetIterator_SingleIP(t *testing.T) {
	ti, err := NewTargetIterator([]string{"192.168.1.1"}, nil)
	if err != nil {
		t.Fatalf("NewTargetIterator failed: %v", err)
	}

	addr, ok := ti.Next()
	if !ok {
		t.Fatal("Next() returned false on first call")
	}
	if addr.String() != "192.168.1.1" {
		t.Errorf("got %s, want 192.168.1.1", addr.String())
	}

	_, ok = ti.Next()
	if ok {
		t.Error("Next() returned true after exhaustion")
	}
}

func TestTargetIterator_CIDR(t *testing.T) {
	ti, err := NewTargetIterator([]string{"10.0.0.0/30"}, nil)
	if err != nil {
		t.Fatalf("NewTargetIterator failed: %v", err)
	}

	count := 0
	for addr, ok := ti.Next(); ok; addr, ok = ti.Next() {
		_ = addr
		count++
	}
	if count != 4 {
		t.Errorf("CIDR /30 yielded %d IPs, want 4", count)
	}
}

func TestTargetIterator_Exclusion_SingleIP(t *testing.T) {
	ti, err := NewTargetIterator(
		[]string{"192.168.1.1", "192.168.1.2", "192.168.1.3"},
		[]string{"192.168.1.2"},
	)
	if err != nil {
		t.Fatalf("NewTargetIterator failed: %v", err)
	}

	var got []string
	for addr, ok := ti.Next(); ok; addr, ok = ti.Next() {
		got = append(got, addr.String())
	}

	if len(got) != 2 {
		t.Fatalf("got %d IPs after exclusion, want 2", len(got))
	}
	for _, a := range got {
		if a == "192.168.1.2" {
			t.Errorf("excluded IP %s was returned", a)
		}
	}
}

func TestTargetIterator_Exclusion_CIDR(t *testing.T) {
	// Full /29 has 8 IPs: 10.0.0.0 - 10.0.0.7
	// Exclude the first 4 via /30 (10.0.0.0 - 10.0.0.3)
	ti, err := NewTargetIterator(
		[]string{"10.0.0.0/29"},
		[]string{"10.0.0.0/30"},
	)
	if err != nil {
		t.Fatalf("NewTargetIterator failed: %v", err)
	}

	var got []string
	for addr, ok := ti.Next(); ok; addr, ok = ti.Next() {
		got = append(got, addr.String())
	}

	if len(got) != 4 {
		t.Fatalf("got %d IPs after /30 exclusion of /29, want 4", len(got))
	}
	for _, a := range got {
		ip, _ := netip.ParseAddr(a)
		prefix, _ := netip.ParsePrefix("10.0.0.0/30")
		if prefix.Contains(ip) {
			t.Errorf("excluded CIDR IP %s was returned", a)
		}
	}
}

func TestTargetIterator_Exclusion_Range(t *testing.T) {
	ti, err := NewTargetIterator(
		[]string{"192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4", "192.168.1.5"},
		[]string{"192.168.1.2-192.168.1.4"},
	)
	if err != nil {
		t.Fatalf("NewTargetIterator failed: %v", err)
	}

	var got []string
	for addr, ok := ti.Next(); ok; addr, ok = ti.Next() {
		got = append(got, addr.String())
	}

	if len(got) != 2 {
		t.Fatalf("got %d IPs after range exclusion, want 2", len(got))
	}
	for _, a := range got {
		if a == "192.168.1.2" || a == "192.168.1.3" || a == "192.168.1.4" {
			t.Errorf("excluded range IP %s was returned", a)
		}
	}
}

func TestTargetIterator_EmptyTargets(t *testing.T) {
	ti, err := NewTargetIterator(nil, nil)
	if err != nil {
		t.Fatalf("NewTargetIterator failed: %v", err)
	}

	_, ok := ti.Next()
	if ok {
		t.Error("Next() returned true with empty targets")
	}
}

func TestTargetIterator_InvalidTargetSkipped(t *testing.T) {
	// Mix valid and invalid; invalid should be skipped silently
	ti, err := NewTargetIterator([]string{"notanip", "192.168.1.1", "garbage"}, nil)
	if err != nil {
		t.Fatalf("NewTargetIterator failed: %v", err)
	}

	addr, ok := ti.Next()
	if !ok {
		t.Fatal("Next() returned false — valid target was skipped")
	}
	if addr.String() != "192.168.1.1" {
		t.Errorf("got %s, want 192.168.1.1", addr.String())
	}

	_, ok = ti.Next()
	if ok {
		t.Error("Next() returned true after exhaustion")
	}
}

func TestTargetIterator_MixedTargets(t *testing.T) {
	ti, err := NewTargetIterator(
		[]string{"10.0.0.1", "10.0.0.0/30", "10.0.0.5-10.0.0.6"},
		[]string{"10.0.0.2"},
	)
	if err != nil {
		t.Fatalf("NewTargetIterator failed: %v", err)
	}

	var got []string
	for addr, ok := ti.Next(); ok; addr, ok = ti.Next() {
		got = append(got, addr.String())
	}

	// The iterator yields IPs from each target independently; it does not
	// deduplicate across targets. Expect:
	//   from "10.0.0.1"       -> 10.0.0.1
	//   from "10.0.0.0/30"    -> 10.0.0.0, 10.0.0.1, 10.0.0.3  (.2 excluded)
	//   from "10.0.0.5-10.0.0.6" -> 10.0.0.5, 10.0.0.6
	//   Total: 6
	if len(got) != 6 {
		t.Errorf("got %d IPs, want 6: %v", len(got), got)
	}
}

func TestTargetIterator_TotalCount(t *testing.T) {
	ti, err := NewTargetIterator(
		[]string{"192.168.1.1", "10.0.0.0/30", "172.16.0.1-172.16.0.3"},
		nil,
	)
	if err != nil {
		t.Fatalf("NewTargetIterator failed: %v", err)
	}

	count := ti.TotalCount()
	// 1 + 4 + 3 = 8
	if count != 8 {
		t.Errorf("TotalCount = %d, want 8", count)
	}
}

func TestTargetIterator_IPv6(t *testing.T) {
	ti, err := NewTargetIterator([]string{"::1", "2001:db8::1"}, nil)
	if err != nil {
		t.Fatalf("NewTargetIterator failed: %v", err)
	}

	count := 0
	seen := make(map[string]bool)
	for addr, ok := ti.Next(); ok; addr, ok = ti.Next() {
		seen[addr.String()] = true
		count++
	}
	if count != 2 {
		t.Errorf("got %d IPv6 addrs, want 2", count)
	}
	if !seen["::1"] {
		t.Error("::1 not seen")
	}
	if !seen["2001:db8::1"] {
		t.Error("2001:db8::1 not seen")
	}
}

// ---------------------------------------------------------------------------
// RateLimiter
// ---------------------------------------------------------------------------

func TestRateLimiter_NewRateLimiter(t *testing.T) {
	rl := NewRateLimiter(100)
	if rl == nil {
		t.Fatal("NewRateLimiter returned nil")
	}
	if rl.limiter == nil {
		t.Fatal("limiter field is nil")
	}
}

func TestRateLimiter_Allow(t *testing.T) {
	rl := NewRateLimiter(100) // 100/sec, burst 100
	if !rl.Allow() {
		t.Error("Allow() should return true initially with large burst")
	}
}

func TestRateLimiter_SetRate(t *testing.T) {
	rl := NewRateLimiter(1) // 1/sec, burst 1
	// Consume the one token
	if !rl.Allow() {
		t.Fatal("first Allow() should be true")
	}
	// Second Allow should be false (token bucket empty)
	if rl.Allow() {
		t.Log("Allow() returned true after empty bucket (timing-dependent)")
	}

	// Now set to infinite
	rl.SetRate(0) // zero -> infinite
	if !rl.Allow() {
		t.Error("Allow() should return true with infinite rate")
	}
	if !rl.Allow() {
		t.Error("Allow() should still return true with infinite rate")
	}
}

func TestRateLimiter_InfiniteRate(t *testing.T) {
	// A zero or negative rate creates an infinite-rate limiter where
	// Allow should always return true.
	rl := NewRateLimiter(0)
	if !rl.Allow() {
		t.Error("Allow() should return true with zero (infinite) rate")
	}
	if !rl.Allow() {
		t.Error("Allow() should still return true with infinite rate")
	}

	// SetRate with zero should keep infinite behavior.
	rl.SetRate(-1)
	if !rl.Allow() {
		t.Error("Allow() should return true after SetRate(-1)")
	}
}

// ---------------------------------------------------------------------------
// TTLToOS
// ---------------------------------------------------------------------------

func TestTTLToOS(t *testing.T) {
	tests := []struct {
		ttl  uint8
		want string
	}{
		{0, "Linux/Unix"},
		{1, "Linux/Unix"},
		{64, "Linux/Unix"},
		{65, "Windows"},
		{100, "Windows"},
		{128, "Windows"},
		{129, "Solaris/AIX"},
		{200, "Solaris/AIX"},
		{255, "Solaris/AIX"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			got := TTLToOS(tt.ttl)
			if got != tt.want {
				t.Errorf("TTLToOS(%d) = %q, want %q", tt.ttl, got, tt.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// HopLimitToOS
// ---------------------------------------------------------------------------

func TestHopLimitToOS(t *testing.T) {
	tests := []struct {
		hl   uint8
		want string
	}{
		{0, "Linux/Unix/macOS"},
		{32, "Linux/Unix/macOS"},
		{64, "Linux/Unix/macOS"},
		{65, "Windows"},
		{100, "Windows"},
		{128, "Windows"},
		{129, "Unknown"},
		{200, "Unknown"},
		{255, "Unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			got := HopLimitToOS(tt.hl)
			if got != tt.want {
				t.Errorf("HopLimitToOS(%d) = %q, want %q", tt.hl, got, tt.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// IsIPv4 / IsIPv6
// ---------------------------------------------------------------------------

func TestIsIPv4(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"192.168.1.1", true},
		{"10.0.0.1", true},
		{"::1", false},
		{"2001:db8::1", false},
		{"::ffff:192.168.1.1", true}, // IPv4-mapped IPv6
	}

	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			addr := netip.MustParseAddr(tt.addr)
			if IsIPv4(addr) != tt.want {
				t.Errorf("IsIPv4(%s) = %v, want %v", tt.addr, !tt.want, tt.want)
			}
		})
	}
}

func TestIsIPv6(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"::1", true},
		{"2001:db8::1", true},
		{"192.168.1.1", false},
		{"10.0.0.1", false},
		{"::ffff:192.168.1.1", false}, // IPv4-mapped, not true IPv6
	}

	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			addr := netip.MustParseAddr(tt.addr)
			if IsIPv6(addr) != tt.want {
				t.Errorf("IsIPv6(%s) = %v, want %v", tt.addr, !tt.want, tt.want)
			}
		})
	}
}
