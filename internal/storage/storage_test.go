package storage_test

import (
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"scantool/internal/model"
	"scantool/internal/storage"
)

func setupTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "scantool-storage-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	t.Cleanup(func() {
		os.RemoveAll(dir)
	})
	return dir
}

func makeTestSession(name string, startTime time.Time) *model.ScanSession {
	return &model.ScanSession{
		ID:        "",
		Name:      name,
		StartTime: startTime,
		EndTime:   startTime.Add(5 * time.Minute),
		Duration:  5 * time.Minute,
		TotalTargets: 256,
		AliveHosts:   10,
		ScannedPorts: 1000,
		OpenPorts:    25,
		IsBaseline:   false,
		Config: model.ScanConfig{
			Targets: []string{"192.168.1.0/24"},
		},
		Hosts: []model.HostInfo{
			{
				IP:        netip.MustParseAddr("192.168.1.1"),
				Hostname:  "router.local",
				OSName:    "Linux",
				OSVersion: "5.15",
				Latency:   1 * time.Millisecond,
			},
			{
				IP:        netip.MustParseAddr("192.168.1.100"),
				Hostname:  "webserver.local",
				OSName:    "Windows Server 2019",
				OSVersion: "10.0",
				Latency:   2 * time.Millisecond,
			},
		},
		Ports: []model.PortResult{
			{
				IP:       netip.MustParseAddr("192.168.1.1"),
				Port:     22,
				Protocol: "tcp",
				State:    model.PortOpen,
				Service:  "ssh",
				Version:  "OpenSSH 8.9",
			},
			{
				IP:       netip.MustParseAddr("192.168.1.100"),
				Port:     443,
				Protocol: "tcp",
				State:    model.PortOpen,
				Service:  "https",
				Version:  "nginx 1.24",
			},
		},
		Status: model.SessionCompleted,
		Tags:   []string{"test", "internal"},
	}
}

// TestSaveLoadRoundTrip verifies that saving a session and loading it back
// preserves all fields correctly.
func TestSaveLoadRoundTrip(t *testing.T) {
	dir := setupTempDir(t)
	mgr, err := storage.NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	startTime := time.Now().Truncate(time.Second)
	session := makeTestSession("roundtrip-test", startTime)

	// Save with empty ID; the manager should assign one.
	if err := mgr.SaveSession(session); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}
	if session.ID == "" {
		t.Fatal("expected session ID to be assigned after save")
	}

	// Load it back.
	loaded, err := mgr.LoadSession(session.ID)
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}

	// Verify metadata.
	if loaded.ID != session.ID {
		t.Errorf("ID: got %q, want %q", loaded.ID, session.ID)
	}
	if loaded.Name != session.Name {
		t.Errorf("Name: got %q, want %q", loaded.Name, session.Name)
	}
	if !loaded.StartTime.Equal(session.StartTime) {
		t.Errorf("StartTime: got %v, want %v", loaded.StartTime, session.StartTime)
	}
	if !loaded.EndTime.Equal(session.EndTime) {
		t.Errorf("EndTime: got %v, want %v", loaded.EndTime, session.EndTime)
	}
	if loaded.Duration != session.Duration {
		t.Errorf("Duration: got %v, want %v", loaded.Duration, session.Duration)
	}
	if loaded.TotalTargets != session.TotalTargets {
		t.Errorf("TotalTargets: got %d, want %d", loaded.TotalTargets, session.TotalTargets)
	}
	if loaded.AliveHosts != session.AliveHosts {
		t.Errorf("AliveHosts: got %d, want %d", loaded.AliveHosts, session.AliveHosts)
	}
	if loaded.ScannedPorts != session.ScannedPorts {
		t.Errorf("ScannedPorts: got %d, want %d", loaded.ScannedPorts, session.ScannedPorts)
	}
	if loaded.OpenPorts != session.OpenPorts {
		t.Errorf("OpenPorts: got %d, want %d", loaded.OpenPorts, session.OpenPorts)
	}
	if loaded.Status != session.Status {
		t.Errorf("Status: got %q, want %q", loaded.Status, session.Status)
	}
	if len(loaded.Tags) != len(session.Tags) {
		t.Errorf("Tags length: got %d, want %d", len(loaded.Tags), len(session.Tags))
	}
	if len(loaded.Config.Targets) != 1 || loaded.Config.Targets[0] != "192.168.1.0/24" {
		t.Errorf("Config.Targets: got %v, want [192.168.1.0/24]", loaded.Config.Targets)
	}

	// Verify Hosts.
	if len(loaded.Hosts) != len(session.Hosts) {
		t.Fatalf("Hosts length: got %d, want %d", len(loaded.Hosts), len(session.Hosts))
	}
	for i, host := range loaded.Hosts {
		want := session.Hosts[i]
		if host.IP != want.IP {
			t.Errorf("Hosts[%d].IP: got %v, want %v", i, host.IP, want.IP)
		}
		if host.Hostname != want.Hostname {
			t.Errorf("Hosts[%d].Hostname: got %q, want %q", i, host.Hostname, want.Hostname)
		}
		if host.OSName != want.OSName {
			t.Errorf("Hosts[%d].OSName: got %q, want %q", i, host.OSName, want.OSName)
		}
	}

	// Verify Ports.
	if len(loaded.Ports) != len(session.Ports) {
		t.Fatalf("Ports length: got %d, want %d", len(loaded.Ports), len(session.Ports))
	}
	for i, port := range loaded.Ports {
		want := session.Ports[i]
		if port.IP != want.IP {
			t.Errorf("Ports[%d].IP: got %v, want %v", i, port.IP, want.IP)
		}
		if port.Port != want.Port {
			t.Errorf("Ports[%d].Port: got %d, want %d", i, port.Port, want.Port)
		}
		if port.Service != want.Service {
			t.Errorf("Ports[%d].Service: got %q, want %q", i, port.Service, want.Service)
		}
		if port.Version != want.Version {
			t.Errorf("Ports[%d].Version: got %q, want %q", i, port.Version, want.Version)
		}
	}
}

// TestListSessions verifies listing sessions with correct ordering and edge cases.
func TestListSessions(t *testing.T) {
	dir := setupTempDir(t)
	mgr, err := storage.NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// List on empty directory should return empty, not error.
	sessions, err := mgr.ListSessions()
	if err != nil {
		t.Fatalf("ListSessions on empty: %v", err)
	}
	if len(sessions) != 0 {
		t.Errorf("expected 0 sessions on empty dir, got %d", len(sessions))
	}

	now := time.Now()
	times := []time.Time{
		now.Add(-3 * time.Hour),
		now.Add(-1 * time.Hour),
		now.Add(-2 * time.Hour), // out of order intentionally
	}

	for i, tm := range times {
		name := "session-" + string(rune('A'+i))
		s := makeTestSession(name, tm)
		// Pre-assign unique IDs to avoid generateSessionID collisions within the same second.
		s.ID = "list-test-" + string(rune('a'+i))
		if err := mgr.SaveSession(s); err != nil {
			t.Fatalf("SaveSession %d: %v", i, err)
		}
	}

	sessions, err = mgr.ListSessions()
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 3 {
		t.Fatalf("expected 3 sessions, got %d", len(sessions))
	}

	// Verify sorted by time descending (most recent first).
	if sessions[0].Name != "session-B" {
		t.Errorf("sessions[0] should be session-B (most recent), got %q", sessions[0].Name)
	}
	if sessions[1].Name != "session-C" {
		t.Errorf("sessions[1] should be session-C, got %q", sessions[1].Name)
	}
	if sessions[2].Name != "session-A" {
		t.Errorf("sessions[2] should be session-A (oldest), got %q", sessions[2].Name)
	}
}

// TestCompareSessions verifies the session diff logic.
func TestCompareSessions(t *testing.T) {
	dir := setupTempDir(t)
	mgr, err := storage.NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	now := time.Now()

	// Session A: two hosts, two ports.
	sessA := &model.ScanSession{
		ID:        "compare-session-a",
		Name:      "baseline",
		StartTime: now.Add(-2 * time.Hour),
		EndTime:   now.Add(-110 * time.Minute),
		Duration:  10 * time.Minute,
		Config:    model.ScanConfig{Targets: []string{"10.0.0.0/24"}},
		Hosts: []model.HostInfo{
			{IP: netip.MustParseAddr("10.0.0.1"), Hostname: "server1", OSName: "Ubuntu 20.04"},
			{IP: netip.MustParseAddr("10.0.0.2"), Hostname: "server2", OSName: "CentOS 7"},
		},
		Ports: []model.PortResult{
			{IP: netip.MustParseAddr("10.0.0.1"), Port: 22, Protocol: "tcp", Service: "ssh", Version: "OpenSSH 7.4"},
			{IP: netip.MustParseAddr("10.0.0.1"), Port: 80, Protocol: "tcp", Service: "http", Version: "Apache 2.4"},
			{IP: netip.MustParseAddr("10.0.0.2"), Port: 443, Protocol: "tcp", Service: "https", Version: "nginx 1.18"},
		},
		Status: model.SessionCompleted,
	}
	if err := mgr.SaveSession(sessA); err != nil {
		t.Fatalf("SaveSession A: %v", err)
	}

	// Session B: one new host, one lost host, one OS change, one service change,
	// one new port, one closed port.
	sessB := &model.ScanSession{
		ID:        "compare-session-b",
		Name:      "followup",
		StartTime: now.Add(-1 * time.Hour),
		EndTime:   now.Add(-50 * time.Minute),
		Duration:  10 * time.Minute,
		Config:    model.ScanConfig{Targets: []string{"10.0.0.0/24"}},
		Hosts: []model.HostInfo{
			{IP: netip.MustParseAddr("10.0.0.1"), Hostname: "server1", OSName: "Ubuntu 22.04"},   // OS changed
			{IP: netip.MustParseAddr("10.0.0.3"), Hostname: "server3", OSName: "Debian 11"},       // New host
		},
		Ports: []model.PortResult{
			{IP: netip.MustParseAddr("10.0.0.1"), Port: 22, Protocol: "tcp", Service: "ssh", Version: "OpenSSH 8.9"}, // service changed (version)
			{IP: netip.MustParseAddr("10.0.0.1"), Port: 80, Protocol: "tcp", Service: "http", Version: "Apache 2.4"}, // unchanged
			{IP: netip.MustParseAddr("10.0.0.3"), Port: 8080, Protocol: "tcp", Service: "http", Version: "Tomcat 9"},  // New port on new host
		},
		Status: model.SessionCompleted,
	}
	if err := mgr.SaveSession(sessB); err != nil {
		t.Fatalf("SaveSession B: %v", err)
	}

	diff, err := mgr.CompareSessions(sessA.ID, sessB.ID)
	if err != nil {
		t.Fatalf("CompareSessions: %v", err)
	}

	// NewHosts: 10.0.0.3 is new.
	if len(diff.NewHosts) != 1 {
		t.Fatalf("NewHosts: expected 1, got %d", len(diff.NewHosts))
	}
	if diff.NewHosts[0].IP != netip.MustParseAddr("10.0.0.3") {
		t.Errorf("NewHosts[0].IP: got %v, want 10.0.0.3", diff.NewHosts[0].IP)
	}

	// LostHosts: 10.0.0.2 was lost.
	if len(diff.LostHosts) != 1 {
		t.Fatalf("LostHosts: expected 1, got %d", len(diff.LostHosts))
	}
	if diff.LostHosts[0].IP != netip.MustParseAddr("10.0.0.2") {
		t.Errorf("LostHosts[0].IP: got %v, want 10.0.0.2", diff.LostHosts[0].IP)
	}

	// NewPorts: 10.0.0.3:8080/tcp is new.
	if len(diff.NewPorts) != 1 {
		t.Fatalf("NewPorts: expected 1, got %d", len(diff.NewPorts))
	}
	if diff.NewPorts[0].Port != 8080 {
		t.Errorf("NewPorts[0].Port: got %d, want 8080", diff.NewPorts[0].Port)
	}

	// ClosedPorts: 10.0.0.2:443/tcp was closed.
	if len(diff.ClosedPorts) != 1 {
		t.Fatalf("ClosedPorts: expected 1, got %d", len(diff.ClosedPorts))
	}
	if diff.ClosedPorts[0].Port != 443 {
		t.Errorf("ClosedPorts[0].Port: got %d, want 443", diff.ClosedPorts[0].Port)
	}

	// ServiceChanges: 10.0.0.1:22/tcp SSH version changed.
	if len(diff.ServiceChanges) != 1 {
		t.Fatalf("ServiceChanges: expected 1, got %d", len(diff.ServiceChanges))
	}
	sc := diff.ServiceChanges[0]
	if sc.OldService != "ssh" || sc.NewService != "ssh" {
		t.Errorf("ServiceChange: expected ssh->ssh, got %s->%s", sc.OldService, sc.NewService)
	}
	if sc.OldVersion != "OpenSSH 7.4" || sc.NewVersion != "OpenSSH 8.9" {
		t.Errorf("ServiceChange version: expected 7.4->8.9, got %s->%s", sc.OldVersion, sc.NewVersion)
	}
	if sc.ChangeType != "modified" {
		t.Errorf("ServiceChange type: got %q, want modified", sc.ChangeType)
	}

	// OSChanges: 10.0.0.1 OS changed from Ubuntu 20.04 to Ubuntu 22.04.
	if len(diff.OSChanges) != 1 {
		t.Fatalf("OSChanges: expected 1, got %d", len(diff.OSChanges))
	}
	osc := diff.OSChanges[0]
	if osc.OldOS != "Ubuntu 20.04" || osc.NewOS != "Ubuntu 22.04" {
		t.Errorf("OSChange: expected Ubuntu 20.04->22.04, got %s->%s", osc.OldOS, osc.NewOS)
	}
}

// TestAutoClean verifies that old sessions are cleaned up and recent ones kept.
func TestAutoClean(t *testing.T) {
	dir := setupTempDir(t)
	mgr, err := storage.NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	now := time.Now()

	// Old session: 10 days ago.
	oldSession := makeTestSession("old-session", now.AddDate(0, 0, -10))
	oldSession.ID = "autoclean-old"
	oldSession.StartTime = now.AddDate(0, 0, -10)
	oldSession.EndTime = now.AddDate(0, 0, -10).Add(5 * time.Minute)
	if err := mgr.SaveSession(oldSession); err != nil {
		t.Fatalf("SaveSession old: %v", err)
	}

	// Recent session: 1 day ago.
	recentSession := makeTestSession("recent-session", now.AddDate(0, 0, -1))
	recentSession.ID = "autoclean-recent"
	recentSession.StartTime = now.AddDate(0, 0, -1)
	recentSession.EndTime = now.AddDate(0, 0, -1).Add(5 * time.Minute)
	if err := mgr.SaveSession(recentSession); err != nil {
		t.Fatalf("SaveSession recent: %v", err)
	}

	// Clean sessions older than 5 days.
	if err := mgr.AutoClean(5); err != nil {
		t.Fatalf("AutoClean: %v", err)
	}

	// Old session should be gone.
	_, err = mgr.LoadSession(oldSession.ID)
	if err == nil {
		t.Error("expected old session to be deleted, but LoadSession succeeded")
	}

	// Recent session should still exist.
	loaded, err := mgr.LoadSession(recentSession.ID)
	if err != nil {
		t.Fatalf("expected recent session to exist, but LoadSession failed: %v", err)
	}
	if loaded.Name != "recent-session" {
		t.Errorf("expected recent-session, got %q", loaded.Name)
	}
}

// TestDeleteSession verifies that deleting a session works.
func TestDeleteSession(t *testing.T) {
	dir := setupTempDir(t)
	mgr, err := storage.NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	session := makeTestSession("delete-test", time.Now())
	if err := mgr.SaveSession(session); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}

	// Verify it exists.
	_, err = mgr.LoadSession(session.ID)
	if err != nil {
		t.Fatalf("LoadSession before delete: %v", err)
	}

	// Delete it.
	if err := mgr.DeleteSession(session.ID); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}

	// Should be gone.
	_, err = mgr.LoadSession(session.ID)
	if err == nil {
		t.Error("expected LoadSession to fail after delete")
	}
}

// TestLoadSessionMeta verifies metadata loading without full results.
func TestLoadSessionMeta(t *testing.T) {
	dir := setupTempDir(t)
	mgr, err := storage.NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	session := makeTestSession("meta-test", time.Now())
	session.Tags = []string{"important", "baseline-candidate"}
	if err := mgr.SaveSession(session); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}

	meta, err := mgr.LoadSessionMeta(session.ID)
	if err != nil {
		t.Fatalf("LoadSessionMeta: %v", err)
	}

	if meta.ID != session.ID {
		t.Errorf("ID: got %q, want %q", meta.ID, session.ID)
	}
	if meta.Name != session.Name {
		t.Errorf("Name: got %q, want %q", meta.Name, session.Name)
	}
	if len(meta.Tags) != 2 {
		t.Errorf("Tags length: got %d, want 2", len(meta.Tags))
	}

	// Non-existent session should fail.
	_, err = mgr.LoadSessionMeta("nonexistent")
	if err == nil {
		t.Error("expected LoadSessionMeta to fail for nonexistent session")
	}
}

// TestSetBaselineGetBaseline verifies baseline marking and retrieval.
func TestSetBaselineGetBaseline(t *testing.T) {
	dir := setupTempDir(t)
	mgr, err := storage.NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// GetBaseline with no baseline should fail.
	_, err = mgr.GetBaseline()
	if err == nil {
		t.Error("expected GetBaseline to fail when no baseline exists")
	}

	session := makeTestSession("baseline-test", time.Now())
	if err := mgr.SaveSession(session); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}

	// Set it as baseline.
	if err := mgr.SetBaseline(session.ID); err != nil {
		t.Fatalf("SetBaseline: %v", err)
	}

	// GetBaseline should return it.
	baseline, err := mgr.GetBaseline()
	if err != nil {
		t.Fatalf("GetBaseline: %v", err)
	}
	if baseline.ID != session.ID {
		t.Errorf("baseline ID: got %q, want %q", baseline.ID, session.ID)
	}
	if !baseline.IsBaseline {
		t.Error("expected baseline session to have IsBaseline=true")
	}

	// Setting baseline for non-existent session should fail.
	err = mgr.SetBaseline("nonexistent")
	if err == nil {
		t.Error("expected SetBaseline to fail for nonexistent session")
	}
}

// TestSaveSessionPreservesID verifies that an already-assigned ID is preserved.
func TestSaveSessionPreservesID(t *testing.T) {
	dir := setupTempDir(t)
	mgr, err := storage.NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	session := makeTestSession("preserve-id", time.Now())
	session.ID = "custom-manual-id"

	if err := mgr.SaveSession(session); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}
	if session.ID != "custom-manual-id" {
		t.Errorf("expected ID to be preserved, got %q", session.ID)
	}

	loaded, err := mgr.LoadSession("custom-manual-id")
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if loaded.ID != "custom-manual-id" {
		t.Errorf("loaded ID: got %q, want custom-manual-id", loaded.ID)
	}
}

// TestCompareSessionsNoChanges verifies diff when sessions are identical.
func TestCompareSessionsNoChanges(t *testing.T) {
	dir := setupTempDir(t)
	mgr, err := storage.NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	now := time.Now()
	sess := &model.ScanSession{
		Name:      "identical",
		StartTime: now,
		EndTime:   now.Add(5 * time.Minute),
		Duration:  5 * time.Minute,
		Config:    model.ScanConfig{Targets: []string{"10.0.0.0/24"}},
		Hosts: []model.HostInfo{
			{IP: netip.MustParseAddr("10.0.0.1"), Hostname: "srv1", OSName: "Linux"},
		},
		Ports: []model.PortResult{
			{IP: netip.MustParseAddr("10.0.0.1"), Port: 22, Protocol: "tcp", Service: "ssh", Version: "8.0"},
		},
		Status: model.SessionCompleted,
	}
	if err := mgr.SaveSession(sess); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}

	diff, err := mgr.CompareSessions(sess.ID, sess.ID)
	if err != nil {
		t.Fatalf("CompareSessions: %v", err)
	}

	if len(diff.NewHosts) != 0 {
		t.Errorf("NewHosts: expected 0, got %d", len(diff.NewHosts))
	}
	if len(diff.LostHosts) != 0 {
		t.Errorf("LostHosts: expected 0, got %d", len(diff.LostHosts))
	}
	if len(diff.NewPorts) != 0 {
		t.Errorf("NewPorts: expected 0, got %d", len(diff.NewPorts))
	}
	if len(diff.ClosedPorts) != 0 {
		t.Errorf("ClosedPorts: expected 0, got %d", len(diff.ClosedPorts))
	}
	if len(diff.ServiceChanges) != 0 {
		t.Errorf("ServiceChanges: expected 0, got %d", len(diff.ServiceChanges))
	}
	if len(diff.OSChanges) != 0 {
		t.Errorf("OSChanges: expected 0, got %d", len(diff.OSChanges))
	}
}

// TestLoadSessionNonExistent verifies error on loading a session that does not exist.
func TestLoadSessionNonExistent(t *testing.T) {
	dir := setupTempDir(t)
	mgr, err := storage.NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	_, err = mgr.LoadSession("does-not-exist")
	if err == nil {
		t.Error("expected error for non-existent session")
	}

	var noEnt interface{ IsNotExist() bool }
	if !errors.As(err, &noEnt) {
		// Error could be from stat or read; either way it should be non-nil.
		if err == nil {
			t.Error("expected non-nil error")
		}
	}
}

// TestCompareSessionsServiceChangeDetectsServiceSwitch verifies that changing
// the service name (not just version) is detected.
func TestCompareSessionsServiceChangeDetectsServiceSwitch(t *testing.T) {
	dir := setupTempDir(t)
	mgr, err := storage.NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	now := time.Now()

	sessA := &model.ScanSession{
		ID:        "service-switch-a",
		Name:      "before-switch",
		StartTime: now.Add(-1 * time.Hour),
		Config:    model.ScanConfig{Targets: []string{"10.0.0.0/24"}},
		Hosts: []model.HostInfo{
			{IP: netip.MustParseAddr("10.0.0.5"), Hostname: "srv", OSName: "Linux"},
		},
		Ports: []model.PortResult{
			{IP: netip.MustParseAddr("10.0.0.5"), Port: 8080, Protocol: "tcp", Service: "http", Version: "1.0"},
		},
		Status: model.SessionCompleted,
	}
	if err := mgr.SaveSession(sessA); err != nil {
		t.Fatalf("SaveSession A: %v", err)
	}

	sessB := &model.ScanSession{
		ID:        "service-switch-b",
		Name:      "after-switch",
		StartTime: now,
		Config:    model.ScanConfig{Targets: []string{"10.0.0.0/24"}},
		Hosts: []model.HostInfo{
			{IP: netip.MustParseAddr("10.0.0.5"), Hostname: "srv", OSName: "Linux"},
		},
		Ports: []model.PortResult{
			{IP: netip.MustParseAddr("10.0.0.5"), Port: 8080, Protocol: "tcp", Service: "https", Version: "2.0"},
		},
		Status: model.SessionCompleted,
	}
	if err := mgr.SaveSession(sessB); err != nil {
		t.Fatalf("SaveSession B: %v", err)
	}

	diff, err := mgr.CompareSessions(sessA.ID, sessB.ID)
	if err != nil {
		t.Fatalf("CompareSessions: %v", err)
	}

	if len(diff.ServiceChanges) != 1 {
		t.Fatalf("ServiceChanges: expected 1, got %d", len(diff.ServiceChanges))
	}
	sc := diff.ServiceChanges[0]
	if sc.OldService != "http" || sc.NewService != "https" {
		t.Errorf("expected http->https, got %s->%s", sc.OldService, sc.NewService)
	}
}
