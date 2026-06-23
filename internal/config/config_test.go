package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"scantool/internal/model"
)

// setupTestEnv sets environment variables to redirect config/data storage
// to a temporary directory. Returns the temp dir and a cleanup function.
func setupTestEnv(t *testing.T) (tmpDir string, cleanup func()) {
	t.Helper()

	tmpDir, err := os.MkdirTemp("", "scantool-config-test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}

	switch runtime.GOOS {
	case "windows":
		os.Setenv("APPDATA", tmpDir)
	case "darwin":
		os.Setenv("HOME", tmpDir)
	default: // linux and others
		os.Setenv("HOME", tmpDir)
	}

	// Ensure the temp dir exists (APPDATA may not create automatically)
	if err := os.MkdirAll(tmpDir, 0700); err != nil {
		os.RemoveAll(tmpDir)
		t.Fatalf("failed to create temp dir structure: %v", err)
	}

	cleanup = func() {
		os.RemoveAll(tmpDir)
	}
	return tmpDir, cleanup
}

// newTestManager creates a Manager with a temporary data directory.
func newTestManager(t *testing.T) (*Manager, func()) {
	t.Helper()
	_, cleanup := setupTestEnv(t)
	mgr, err := NewManager()
	if err != nil {
		cleanup()
		t.Fatalf("NewManager() failed: %v", err)
	}
	return mgr, cleanup
}

// =============================================================================
// 1. NewManager tests
// =============================================================================

func TestNewManager_Creation(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	if mgr == nil {
		t.Fatal("NewManager() returned nil")
	}
}

func TestNewManager_AppConfig_ReturnsDefaults(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	cfg := mgr.AppConfig()

	// Verify default theme
	if cfg.Theme != "dark" {
		t.Errorf("expected Theme 'dark', got '%s'", cfg.Theme)
	}
	if cfg.Language != "zh-CN" {
		t.Errorf("expected Language 'zh-CN', got '%s'", cfg.Language)
	}
	if cfg.MaxConcurrency != 1000 {
		t.Errorf("expected MaxConcurrency 1000, got %d", cfg.MaxConcurrency)
	}
	if cfg.DefaultRetries != 2 {
		t.Errorf("expected DefaultRetries 2, got %d", cfg.DefaultRetries)
	}
	if cfg.AutoCleanDays != 90 {
		t.Errorf("expected AutoCleanDays 90, got %d", cfg.AutoCleanDays)
	}
	if cfg.DefaultTimeout != 3*time.Second {
		t.Errorf("expected DefaultTimeout 3s, got %v", cfg.DefaultTimeout)
	}
	if cfg.LockTimeout != 30*time.Minute {
		t.Errorf("expected LockTimeout 30m, got %v", cfg.LockTimeout)
	}
}

func TestNewManager_DataDir_NonEmpty(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	dir := mgr.DataDir()
	if dir == "" {
		t.Error("DataDir() returned empty string")
	}
	// Verify it exists
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Errorf("DataDir() path does not exist or is not a directory: %s", dir)
	}
}

func TestNewManager_ConfigPath_NonEmpty(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	path := mgr.ConfigPath()
	if path == "" {
		t.Error("ConfigPath() returned empty string")
	}
	if !strings.HasSuffix(path, ".json") {
		t.Errorf("ConfigPath() should end with .json, got: %s", path)
	}
}

func TestNewManager_SubDirs(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	tests := []struct {
		name string
		path string
		want string
	}{
		{"SessionsDir", mgr.SessionsDir(), "sessions"},
		{"ProfilesDir", mgr.ProfilesDir(), "profiles"},
		{"FingerprintsDir", mgr.FingerprintsDir(), "fingerprints"},
		{"LogsDir", mgr.LogsDir(), "logs"},
	}

	dataDir := mgr.DataDir()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.path == "" {
				t.Errorf("%s returned empty string", tt.name)
			}
			expected := filepath.Join(dataDir, tt.want)
			if tt.path != expected {
				t.Errorf("%s: expected %s, got %s", tt.name, expected, tt.path)
			}
		})
	}
}

// =============================================================================
// 2. Save/Load Profile round-trip
// =============================================================================

func TestSaveAndLoadProfile_RoundTrip(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	profile := &model.ScanProfile{
		Name:        "test-profile",
		Description: "A test scan profile",
		Config:      model.DefaultScanConfig(),
	}

	// Save
	if err := mgr.SaveProfile(profile); err != nil {
		t.Fatalf("SaveProfile() failed: %v", err)
	}

	// Verify timestamps were set
	if profile.CreatedAt.IsZero() {
		t.Error("CreatedAt should be set after save")
	}
	if profile.UpdatedAt.IsZero() {
		t.Error("UpdatedAt should be set after save")
	}

	// Load
	loaded, err := mgr.LoadProfile("test-profile")
	if err != nil {
		t.Fatalf("LoadProfile() failed: %v", err)
	}

	// Verify fields
	if loaded.Name != profile.Name {
		t.Errorf("Name: expected '%s', got '%s'", profile.Name, loaded.Name)
	}
	if loaded.Description != profile.Description {
		t.Errorf("Description: expected '%s', got '%s'", profile.Description, loaded.Description)
	}
	if !loaded.CreatedAt.Equal(profile.CreatedAt) {
		t.Errorf("CreatedAt: expected %v, got %v", profile.CreatedAt, loaded.CreatedAt)
	}
	if !loaded.UpdatedAt.Equal(profile.UpdatedAt) {
		t.Errorf("UpdatedAt: expected %v, got %v", profile.UpdatedAt, loaded.UpdatedAt)
	}
	if loaded.Config.AliveConfig.ConcurrentHosts != profile.Config.AliveConfig.ConcurrentHosts {
		t.Error("Config.AliveConfig.ConcurrentHosts not preserved")
	}
	if loaded.Config.PortScanConfig.MaxPPS != profile.Config.PortScanConfig.MaxPPS {
		t.Error("Config.PortScanConfig.MaxPPS not preserved")
	}
}

func TestSaveAndLoadProfile_AllFieldsPreserved(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	cfg := model.DefaultScanConfig()
	cfg.Targets = []string{"192.168.1.1", "10.0.0.0/24"}
	cfg.ExcludeTargets = []string{"192.168.1.254"}
	cfg.OutputFormat = model.FormatCSV
	cfg.MaxConcurrency = 500
	cfg.PortScanConfig.ScanType = model.ScanTCPConnect

	profile := &model.ScanProfile{
		Name:        "detailed-profile",
		Description: "Profile with custom settings",
		Config:      cfg,
	}

	if err := mgr.SaveProfile(profile); err != nil {
		t.Fatalf("SaveProfile() failed: %v", err)
	}

	loaded, err := mgr.LoadProfile("detailed-profile")
	if err != nil {
		t.Fatalf("LoadProfile() failed: %v", err)
	}

	// Spot-check nested config fields
	if len(loaded.Config.Targets) != 2 {
		t.Errorf("Targets length: expected 2, got %d", len(loaded.Config.Targets))
	}
	if loaded.Config.Targets[0] != "192.168.1.1" {
		t.Errorf("Targets[0]: expected '192.168.1.1', got '%s'", loaded.Config.Targets[0])
	}
	if len(loaded.Config.ExcludeTargets) != 1 {
		t.Errorf("ExcludeTargets length: expected 1, got %d", len(loaded.Config.ExcludeTargets))
	}
	if loaded.Config.OutputFormat != model.FormatCSV {
		t.Errorf("OutputFormat: expected 'csv', got '%s'", loaded.Config.OutputFormat)
	}
	if loaded.Config.MaxConcurrency != 500 {
		t.Errorf("MaxConcurrency: expected 500, got %d", loaded.Config.MaxConcurrency)
	}
	if loaded.Config.PortScanConfig.ScanType != model.ScanTCPConnect {
		t.Errorf("ScanType: expected 'tcp_connect', got '%s'", loaded.Config.PortScanConfig.ScanType)
	}
}

func TestSaveProfile_UpdatesTimestamp(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	profile := &model.ScanProfile{
		Name:        "timestamp-test",
		Description: "Testing timestamps",
		Config:      model.DefaultScanConfig(),
	}

	// First save
	if err := mgr.SaveProfile(profile); err != nil {
		t.Fatalf("first SaveProfile() failed: %v", err)
	}
	firstUpdated := profile.UpdatedAt

	time.Sleep(10 * time.Millisecond)

	// Second save (should update UpdatedAt but not CreatedAt)
	if err := mgr.SaveProfile(profile); err != nil {
		t.Fatalf("second SaveProfile() failed: %v", err)
	}

	if !profile.UpdatedAt.After(firstUpdated) {
		t.Error("UpdatedAt should be updated on second save")
	}
}

// =============================================================================
// 3. List/Delete Profiles
// =============================================================================

func TestListProfiles_ReturnsSavedProfiles(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	// Start with empty profiles
	profiles, err := mgr.ListProfiles()
	if err != nil {
		t.Fatalf("ListProfiles() failed: %v", err)
	}
	if len(profiles) != 0 {
		t.Errorf("expected 0 profiles initially, got %d", len(profiles))
	}

	// Save a profile
	profile := &model.ScanProfile{
		Name:        "list-test",
		Description: "For list testing",
		Config:      model.DefaultScanConfig(),
	}
	if err := mgr.SaveProfile(profile); err != nil {
		t.Fatalf("SaveProfile() failed: %v", err)
	}

	profiles, err = mgr.ListProfiles()
	if err != nil {
		t.Fatalf("ListProfiles() failed: %v", err)
	}
	if len(profiles) != 1 {
		t.Errorf("expected 1 profile, got %d", len(profiles))
	}
	if profiles[0].Name != "list-test" {
		t.Errorf("expected profile name 'list-test', got '%s'", profiles[0].Name)
	}
}

func TestListProfiles_MultipleProfiles(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	names := []string{"profile-a", "profile-b", "profile-c"}
	for _, name := range names {
		profile := &model.ScanProfile{
			Name:        name,
			Description: "Profile " + name,
			Config:      model.DefaultScanConfig(),
		}
		if err := mgr.SaveProfile(profile); err != nil {
			t.Fatalf("SaveProfile(%s) failed: %v", name, err)
		}
	}

	profiles, err := mgr.ListProfiles()
	if err != nil {
		t.Fatalf("ListProfiles() failed: %v", err)
	}
	if len(profiles) != 3 {
		t.Errorf("expected 3 profiles, got %d", len(profiles))
	}

	// Verify all names are present
	nameSet := make(map[string]bool)
	for _, p := range profiles {
		nameSet[p.Name] = true
	}
	for _, name := range names {
		if !nameSet[name] {
			t.Errorf("profile '%s' not found in list", name)
		}
	}
}

func TestDeleteProfile_RemovesProfile(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	profile := &model.ScanProfile{
		Name:        "delete-test",
		Description: "Will be deleted",
		Config:      model.DefaultScanConfig(),
	}
	if err := mgr.SaveProfile(profile); err != nil {
		t.Fatalf("SaveProfile() failed: %v", err)
	}

	// Verify it exists
	profiles, err := mgr.ListProfiles()
	if err != nil {
		t.Fatalf("ListProfiles() failed: %v", err)
	}
	if len(profiles) != 1 {
		t.Fatalf("expected 1 profile before delete, got %d", len(profiles))
	}

	// Delete
	if err := mgr.DeleteProfile("delete-test"); err != nil {
		t.Fatalf("DeleteProfile() failed: %v", err)
	}

	// Verify it's gone
	profiles, err = mgr.ListProfiles()
	if err != nil {
		t.Fatalf("ListProfiles() after delete failed: %v", err)
	}
	if len(profiles) != 0 {
		t.Errorf("expected 0 profiles after delete, got %d", len(profiles))
	}
}

func TestDeleteProfile_NonExistent(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	// Deleting a non-existent profile should return an error
	err := mgr.DeleteProfile("does-not-exist")
	if err == nil {
		t.Error("DeleteProfile() on non-existent profile should return error")
	}
}

func TestListProfiles_NonExistentDir(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	// Remove the profiles directory
	profilesDir := mgr.ProfilesDir()
	if err := os.RemoveAll(profilesDir); err != nil {
		t.Fatalf("failed to remove profiles dir: %v", err)
	}

	profiles, err := mgr.ListProfiles()
	if err != nil {
		t.Errorf("ListProfiles() on non-existent dir should return nil error, got: %v", err)
	}
	if profiles != nil {
		t.Errorf("ListProfiles() on non-existent dir should return nil, got %v", profiles)
	}
}

// =============================================================================
// 4. AppConfig operations
// =============================================================================

func TestAppConfig_ReturnsCopy(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	cfg1 := mgr.AppConfig()
	cfg2 := mgr.AppConfig()

	// Modify cfg1
	cfg1.Theme = "modified-theme"

	// cfg2 should not be affected
	if cfg2.Theme == "modified-theme" {
		t.Error("AppConfig() should return independent copies; modifying one affected the other")
	}
}

func TestUpdateAppConfig_Works(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	err := mgr.UpdateAppConfig(func(c *model.AppConfig) {
		c.Theme = "light"
		c.Language = "en-US"
	})
	if err != nil {
		t.Fatalf("UpdateAppConfig() failed: %v", err)
	}

	cfg := mgr.AppConfig()
	if cfg.Theme != "light" {
		t.Errorf("expected Theme 'light', got '%s'", cfg.Theme)
	}
	if cfg.Language != "en-US" {
		t.Errorf("expected Language 'en-US', got '%s'", cfg.Language)
	}
}

func TestSetTheme(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	if err := mgr.SetTheme("hacker"); err != nil {
		t.Fatalf("SetTheme() failed: %v", err)
	}

	cfg := mgr.AppConfig()
	if cfg.Theme != "hacker" {
		t.Errorf("expected Theme 'hacker', got '%s'", cfg.Theme)
	}
}

func TestSetLanguage(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	if err := mgr.SetLanguage("ja-JP"); err != nil {
		t.Fatalf("SetLanguage() failed: %v", err)
	}

	cfg := mgr.AppConfig()
	if cfg.Language != "ja-JP" {
		t.Errorf("expected Language 'ja-JP', got '%s'", cfg.Language)
	}
}

func TestAddLastTarget_Deduplicates(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	if err := mgr.AddLastTarget("target1"); err != nil {
		t.Fatalf("AddLastTarget() failed: %v", err)
	}
	if err := mgr.AddLastTarget("target2"); err != nil {
		t.Fatalf("AddLastTarget() failed: %v", err)
	}
	if err := mgr.AddLastTarget("target1"); err != nil {
		t.Fatalf("AddLastTarget() failed: %v", err)
	}

	targets := mgr.GetLastTargets()
	// "target1" should appear first (most recent), "target2" second
	if len(targets) != 2 {
		t.Errorf("expected 2 targets, got %d: %v", len(targets), targets)
	}
	if targets[0] != "target1" {
		t.Errorf("expected first target 'target1', got '%s'", targets[0])
	}
	if targets[1] != "target2" {
		t.Errorf("expected second target 'target2', got '%s'", targets[1])
	}
}

func TestAddLastTarget_LimitsToTwenty(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	// Add 25 unique targets
	for i := 0; i < 25; i++ {
		target := "host-" + string(rune('a'+i%26)) + string(rune('0'+i/26))
		if err := mgr.AddLastTarget(target); err != nil {
			t.Fatalf("AddLastTarget(%d) failed: %v", i, err)
		}
	}

	targets := mgr.GetLastTargets()
	if len(targets) > 20 {
		t.Errorf("expected at most 20 targets, got %d", len(targets))
	}
}

func TestGetLastTargets_ReturnsCopy(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	if err := mgr.AddLastTarget("original"); err != nil {
		t.Fatalf("AddLastTarget() failed: %v", err)
	}

	targets := mgr.GetLastTargets()
	// Modify the returned slice
	targets[0] = "modified"

	// Verify original is unchanged
	actual := mgr.GetLastTargets()
	if actual[0] == "modified" {
		t.Error("GetLastTargets() should return a copy; modifying it affected original")
	}
}

func TestAcceptDisclaimer(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	if err := mgr.AcceptDisclaimer("v1.0"); err != nil {
		t.Fatalf("AcceptDisclaimer() failed: %v", err)
	}

	cfg := mgr.AppConfig()
	if !cfg.DisclaimerAccepted {
		t.Error("DisclaimerAccepted should be true")
	}
	if cfg.DisclaimerVersion != "v1.0" {
		t.Errorf("expected DisclaimerVersion 'v1.0', got '%s'", cfg.DisclaimerVersion)
	}
	if cfg.DisclaimerTime.IsZero() {
		t.Error("DisclaimerTime should be set")
	}
}

func TestRememberWindowState(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	if err := mgr.RememberWindowState(1280, 720, 100, 50); err != nil {
		t.Fatalf("RememberWindowState() failed: %v", err)
	}

	cfg := mgr.AppConfig()
	if cfg.WindowWidth != 1280 {
		t.Errorf("expected WindowWidth 1280, got %d", cfg.WindowWidth)
	}
	if cfg.WindowHeight != 720 {
		t.Errorf("expected WindowHeight 720, got %d", cfg.WindowHeight)
	}
	if cfg.WindowX != 100 {
		t.Errorf("expected WindowX 100, got %d", cfg.WindowX)
	}
	if cfg.WindowY != 50 {
		t.Errorf("expected WindowY 50, got %d", cfg.WindowY)
	}
}

func TestUpdateProxy(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	if err := mgr.UpdateProxy("http://127.0.0.1:8080"); err != nil {
		t.Fatalf("UpdateProxy() failed: %v", err)
	}

	cfg := mgr.AppConfig()
	if cfg.Proxy != "http://127.0.0.1:8080" {
		t.Errorf("expected Proxy 'http://127.0.0.1:8080', got '%s'", cfg.Proxy)
	}
}

// =============================================================================
// 5. Sanitize filename (tested indirectly via SaveProfile/LoadProfile)
// =============================================================================

func TestSanitizeFilename_Spaces(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	profile := &model.ScanProfile{
		Name:        "my scan profile with spaces",
		Description: "Has spaces in name",
		Config:      model.DefaultScanConfig(),
	}

	if err := mgr.SaveProfile(profile); err != nil {
		t.Fatalf("SaveProfile() failed: %v", err)
	}

	// Verify file exists with sanitized name (spaces become _)
	profilesDir := mgr.ProfilesDir()
	entries, err := os.ReadDir(profilesDir)
	if err != nil {
		t.Fatalf("failed to read profiles dir: %v", err)
	}

	found := false
	for _, entry := range entries {
		if strings.Contains(entry.Name(), "my_scan_profile_with_spaces") {
			found = true
			// Verify no spaces in filename
			if strings.Contains(entry.Name(), " ") {
				t.Errorf("filename contains spaces: %s", entry.Name())
			}
			break
		}
	}
	if !found {
		t.Error("profile file with sanitized name not found")
	}

	// Load back using original name
	loaded, err := mgr.LoadProfile("my scan profile with spaces")
	if err != nil {
		t.Fatalf("LoadProfile() failed: %v", err)
	}
	if loaded.Name != "my scan profile with spaces" {
		t.Errorf("expected name preserved, got '%s'", loaded.Name)
	}
}

func TestSanitizeFilename_ChineseCharacters(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	name := "扫描配置文件"
	profile := &model.ScanProfile{
		Name:        name,
		Description: "Chinese name test",
		Config:      model.DefaultScanConfig(),
	}

	if err := mgr.SaveProfile(profile); err != nil {
		t.Fatalf("SaveProfile() failed: %v", err)
	}

	// Chinese characters are multi-byte in UTF-8; sanitizeFilename iterates
	// over bytes, so each byte becomes an underscore. "扫描配置文件" is 6
	// characters = 18 UTF-8 bytes = 18 underscores.
	profilesDir := mgr.ProfilesDir()
	entries, err := os.ReadDir(profilesDir)
	if err != nil {
		t.Fatalf("failed to read profiles dir: %v", err)
	}

	found := false
	for _, entry := range entries {
		// The sanitized filename should consist only of underscores, a dot, and "profile.json"
		if strings.HasSuffix(entry.Name(), ".profile.json") {
			base := strings.TrimSuffix(entry.Name(), ".profile.json")
			// All chars in the base name should be underscores
			allUnderscores := true
			for _, c := range base {
				if c != '_' {
					allUnderscores = false
					break
				}
			}
			if allUnderscores && len(base) > 0 {
				found = true
			}
			break
		}
	}
	if !found {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("expected sanitized filename with all underscores not found in: %v", names)
	}

	// Load back using original Chinese name
	loaded, err := mgr.LoadProfile(name)
	if err != nil {
		t.Fatalf("LoadProfile() with Chinese name failed: %v", err)
	}
	if loaded.Name != name {
		t.Errorf("expected name '%s', got '%s'", name, loaded.Name)
	}
}

func TestSanitizeFilename_SpecialCharacters(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	name := "scan!@#$%^&*()+={}[]|\\:;\"'<>,.?/~`profile"
	profile := &model.ScanProfile{
		Name:        name,
		Description: "Special chars test",
		Config:      model.DefaultScanConfig(),
	}

	if err := mgr.SaveProfile(profile); err != nil {
		t.Fatalf("SaveProfile() failed: %v", err)
	}

	// Load back using original name (with special characters)
	loaded, err := mgr.LoadProfile(name)
	if err != nil {
		t.Fatalf("LoadProfile() with special chars failed: %v", err)
	}
	if loaded.Name != name {
		t.Errorf("expected name '%s', got '%s'", name, loaded.Name)
	}

	// Verify the actual filename contains no special characters
	profilesDir := mgr.ProfilesDir()
	entries, err := os.ReadDir(profilesDir)
	if err != nil {
		t.Fatalf("failed to read profiles dir: %v", err)
	}

	for _, entry := range entries {
		name := entry.Name()
		for _, ch := range name {
			if (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') &&
				(ch < '0' || ch > '9') && ch != '_' && ch != '.' {
				t.Errorf("unexpected character '%c' in sanitized filename: %s", ch, name)
			}
		}
	}
}

func TestSanitizeFilename_Hyphens(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	// Hyphens should become underscores
	profile := &model.ScanProfile{
		Name:        "test-profile-name",
		Description: "Hyphen test",
		Config:      model.DefaultScanConfig(),
	}

	if err := mgr.SaveProfile(profile); err != nil {
		t.Fatalf("SaveProfile() failed: %v", err)
	}

	profilesDir := mgr.ProfilesDir()
	entries, err := os.ReadDir(profilesDir)
	if err != nil {
		t.Fatalf("failed to read profiles dir: %v", err)
	}

	found := false
	for _, entry := range entries {
		if entry.Name() == "test_profile_name.profile.json" {
			found = true
			break
		}
	}
	if !found {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("expected 'test_profile_name.profile.json' not found, got: %v", names)
	}
}

// =============================================================================
// 6. Config persistence: reload verifies disk persistence
// =============================================================================

func TestConfigPersistence_AcrossManagers(t *testing.T) {
	_, cleanup := setupTestEnv(t)
	defer cleanup()

	// Create first manager and update config
	mgr1, err := NewManager()
	if err != nil {
		t.Fatalf("first NewManager() failed: %v", err)
	}

	if err := mgr1.SetTheme("midnight"); err != nil {
		t.Fatalf("SetTheme() failed: %v", err)
	}
	if err := mgr1.AddLastTarget("persist-test.local"); err != nil {
		t.Fatalf("AddLastTarget() failed: %v", err)
	}

	// Create second manager using same temp dir (APPDATA still set)
	mgr2, err := NewManager()
	if err != nil {
		t.Fatalf("second NewManager() failed: %v", err)
	}

	cfg := mgr2.AppConfig()
	if cfg.Theme != "midnight" {
		t.Errorf("theme should persist: expected 'midnight', got '%s'", cfg.Theme)
	}

	targets := mgr2.GetLastTargets()
	if len(targets) != 1 || targets[0] != "persist-test.local" {
		t.Errorf("last targets should persist: got %v", targets)
	}

}

// =============================================================================
// 7. JSON serialization formats
// =============================================================================

func TestConfigJSON_PrettyPrinted(t *testing.T) {
	_, cleanup := setupTestEnv(t)
	defer cleanup()

	mgr, err := NewManager()
	if err != nil {
		t.Fatalf("NewManager() failed: %v", err)
	}

	// Read the raw config file
	data, err := os.ReadFile(mgr.ConfigPath())
	if err != nil {
		t.Fatalf("failed to read config file: %v", err)
	}

	// Verify it's valid JSON
	var cfg model.AppConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("config file is not valid JSON: %v", err)
	}

	// Check that marshaling used indentation (contains newlines)
	if len(data) == 0 {
		t.Error("config file is empty")
	}
	if !strings.Contains(string(data), "\n") {
		t.Error("config file does not contain newlines (not pretty-printed)")
	}
}

func TestProfileJSON_PrettyPrinted(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	profile := &model.ScanProfile{
		Name:        "format-test",
		Description: "Check formatting",
		Config:      model.DefaultScanConfig(),
	}
	if err := mgr.SaveProfile(profile); err != nil {
		t.Fatalf("SaveProfile() failed: %v", err)
	}

	profilesDir := mgr.ProfilesDir()
	entries, err := os.ReadDir(profilesDir)
	if err != nil {
		t.Fatalf("failed to read profiles dir: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("no profile files found")
	}

	filePath := filepath.Join(profilesDir, entries[0].Name())
	data, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("failed to read profile file: %v", err)
	}

	if !strings.Contains(string(data), "\n") {
		t.Error("profile file does not contain newlines (not pretty-printed)")
	}
}

// =============================================================================
// 8. Edge cases
// =============================================================================

func TestSaveProfile_EmptyName(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	profile := &model.ScanProfile{
		Name:        "",
		Description: "Empty name",
		Config:      model.DefaultScanConfig(),
	}

	err := mgr.SaveProfile(profile)
	if err != nil {
		t.Fatalf("SaveProfile() with empty name failed: %v", err)
	}

	// sanitizeFilename on empty string returns "unnamed"
	loaded, err := mgr.LoadProfile("")
	if err != nil {
		t.Fatalf("LoadProfile() with empty name failed: %v", err)
	}
	if loaded.Name != "" {
		t.Errorf("expected empty name, got '%s'", loaded.Name)
	}
}

func TestImportProfile(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	// Create a profile file externally
	externalPath := filepath.Join(os.TempDir(), "import-test.profile.json")
	profile := &model.ScanProfile{
		Name:        "imported-profile",
		Description: "Imported from external file",
		Config:      model.DefaultScanConfig(),
	}
	data, err := json.MarshalIndent(profile, "", "  ")
	if err != nil {
		t.Fatalf("failed to marshal external profile: %v", err)
	}
	if err := os.WriteFile(externalPath, data, 0600); err != nil {
		t.Fatalf("failed to write external profile: %v", err)
	}
	defer os.Remove(externalPath)

	imported, err := mgr.ImportProfile(externalPath)
	if err != nil {
		t.Fatalf("ImportProfile() failed: %v", err)
	}
	if imported.Name != "imported-profile" {
		t.Errorf("expected name 'imported-profile', got '%s'", imported.Name)
	}

	// Verify it appears in ListProfiles
	profiles, err := mgr.ListProfiles()
	if err != nil {
		t.Fatalf("ListProfiles() failed: %v", err)
	}
	found := false
	for _, p := range profiles {
		if p.Name == "imported-profile" {
			found = true
			break
		}
	}
	if !found {
		t.Error("imported profile not found in list")
	}
}

func TestExportProfile(t *testing.T) {
	mgr, cleanup := newTestManager(t)
	defer cleanup()

	profile := &model.ScanProfile{
		Name:        "export-test",
		Description: "For export testing",
		Config:      model.DefaultScanConfig(),
	}
	if err := mgr.SaveProfile(profile); err != nil {
		t.Fatalf("SaveProfile() failed: %v", err)
	}

	exportPath := filepath.Join(os.TempDir(), "export-test.profile.json")
	defer os.Remove(exportPath)

	if err := mgr.ExportProfile("export-test", exportPath); err != nil {
		t.Fatalf("ExportProfile() failed: %v", err)
	}

	// Verify exported file exists and is valid
	data, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatalf("failed to read exported file: %v", err)
	}
	var exported model.ScanProfile
	if err := json.Unmarshal(data, &exported); err != nil {
		t.Fatalf("exported file is not valid JSON: %v", err)
	}
	if exported.Name != "export-test" {
		t.Errorf("exported profile name: expected 'export-test', got '%s'", exported.Name)
	}
}
