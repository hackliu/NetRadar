// Package config manages application configuration, scan profiles,
// and persistent user settings stored as local JSON files.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"scantool/internal/model"
)

// Manager handles loading, saving, and accessing application configuration.
type Manager struct {
	mu      sync.RWMutex
	appCfg  model.AppConfig
	cfgPath string
	dataDir string
}

// NewManager creates a new configuration manager, loading existing config or
// initializing defaults. The config and data directories are determined based
// on the current operating system.
func NewManager() (*Manager, error) {
	m := &Manager{}
	m.determinePaths()

	if err := os.MkdirAll(m.dataDir, 0700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(m.cfgPath), 0700); err != nil {
		return nil, fmt.Errorf("create config directory: %w", err)
	}

	if err := m.load(); err != nil {
		m.appCfg = model.DefaultAppConfig()
		if saveErr := m.save(); saveErr != nil {
			return nil, fmt.Errorf("save default config: %w", saveErr)
		}
	}
	return m, nil
}

// determinePaths sets the config and data directory paths based on the OS.
func (m *Manager) determinePaths() {
	var configBase, dataBase string
	switch runtime.GOOS {
	case "windows":
		appData := os.Getenv("APPDATA")
		if appData == "" {
			appData = filepath.Join(os.Getenv("USERPROFILE"), "AppData", "Roaming")
		}
		configBase = filepath.Join(appData, "scantool")
		dataBase = configBase
	case "darwin":
		home := os.Getenv("HOME")
		configBase = filepath.Join(home, "Library", "Application Support", "scantool")
		dataBase = configBase
	default:
		configBase = filepath.Join(os.Getenv("HOME"), ".config", "scantool")
		dataBase = filepath.Join(os.Getenv("HOME"), ".local", "share", "scantool")
	}
	m.cfgPath = filepath.Join(configBase, "config.json")
	m.dataDir = dataBase
}

// load reads the application config from disk.
func (m *Manager) load() error {
	data, err := os.ReadFile(m.cfgPath)
	if err != nil {
		return err
	}
	cfg := model.DefaultAppConfig()
	if err := json.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("parse config: %w", err)
	}
	m.appCfg = cfg
	return nil
}

// save writes the current application config to disk.
func (m *Manager) save() error {
	data, err := json.MarshalIndent(m.appCfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	if err := os.WriteFile(m.cfgPath, data, 0600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	return nil
}

// AppConfig returns a copy of the current application configuration.
func (m *Manager) AppConfig() model.AppConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.appCfg
}

// UpdateAppConfig applies changes to the application configuration and persists them.
func (m *Manager) UpdateAppConfig(updater func(*model.AppConfig)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	updater(&m.appCfg)
	return m.save()
}

// SetTheme updates the UI theme.
func (m *Manager) SetTheme(theme string) error {
	return m.UpdateAppConfig(func(c *model.AppConfig) {
		c.Theme = theme
	})
}

// SetLanguage updates the interface language.
func (m *Manager) SetLanguage(lang string) error {
	return m.UpdateAppConfig(func(c *model.AppConfig) {
		c.Language = lang
	})
}

// AcceptDisclaimer records the user's acceptance of the disclaimer agreement.
func (m *Manager) AcceptDisclaimer(version string) error {
	return m.UpdateAppConfig(func(c *model.AppConfig) {
		c.DisclaimerAccepted = true
		c.DisclaimerVersion = version
		c.DisclaimerTime = time.Now()
	})
}

// RememberWindowState saves window geometry for restoration on next launch.
func (m *Manager) RememberWindowState(width, height, x, y int) error {
	return m.UpdateAppConfig(func(c *model.AppConfig) {
		c.WindowWidth = width
		c.WindowHeight = height
		c.WindowX = x
		c.WindowY = y
	})
}

// AddLastTarget adds a target string to the recent targets history, keeping at most 20 entries.
func (m *Manager) AddLastTarget(target string) error {
	return m.UpdateAppConfig(func(c *model.AppConfig) {
		seen := make(map[string]bool)
		var deduped []string
		for _, t := range c.LastTargets {
			if t != target && !seen[t] {
				seen[t] = true
				deduped = append(deduped, t)
			}
		}
		c.LastTargets = append([]string{target}, deduped...)
		if len(c.LastTargets) > 20 {
			c.LastTargets = c.LastTargets[:20]
		}
	})
}

// GetLastTargets returns the most recent target strings.
func (m *Manager) GetLastTargets() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]string, len(m.appCfg.LastTargets))
	copy(result, m.appCfg.LastTargets)
	return result
}

// DataDir returns the path to the application data directory.
func (m *Manager) DataDir() string { return m.dataDir }

// ConfigPath returns the path to the application config file.
func (m *Manager) ConfigPath() string { return m.cfgPath }

// SessionsDir returns the path where scan sessions are stored.
func (m *Manager) SessionsDir() string {
	return filepath.Join(m.dataDir, "sessions")
}

// ProfilesDir returns the path where scan profiles are stored.
func (m *Manager) ProfilesDir() string {
	return filepath.Join(m.dataDir, "profiles")
}

// FingerprintsDir returns the path where fingerprint databases are stored.
func (m *Manager) FingerprintsDir() string {
	return filepath.Join(m.dataDir, "fingerprints")
}

// LogsDir returns the path for log file output.
func (m *Manager) LogsDir() string {
	return filepath.Join(m.dataDir, "logs")
}

// SaveProfile persists a scan profile to the profiles directory.
func (m *Manager) SaveProfile(profile *model.ScanProfile) error {
	dir := m.ProfilesDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create profiles directory: %w", err)
	}
	profile.UpdatedAt = time.Now()
	if profile.CreatedAt.IsZero() {
		profile.CreatedAt = profile.UpdatedAt
	}
	data, err := json.MarshalIndent(profile, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal profile: %w", err)
	}
	filename := fmt.Sprintf("%s.profile.json", sanitizeFilename(profile.Name))
	return os.WriteFile(filepath.Join(dir, filename), data, 0600)
}

// LoadProfile reads a scan profile by name from the profiles directory.
func (m *Manager) LoadProfile(name string) (*model.ScanProfile, error) {
	filename := fmt.Sprintf("%s.profile.json", sanitizeFilename(name))
	return m.loadProfileFile(filepath.Join(m.ProfilesDir(), filename))
}

// ListProfiles returns all saved scan profiles.
func (m *Manager) ListProfiles() ([]*model.ScanProfile, error) {
	dir := m.ProfilesDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var profiles []*model.ScanProfile
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		p, err := m.loadProfileFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		profiles = append(profiles, p)
	}
	return profiles, nil
}

// DeleteProfile removes a saved scan profile by name.
func (m *Manager) DeleteProfile(name string) error {
	filename := fmt.Sprintf("%s.profile.json", sanitizeFilename(name))
	return os.Remove(filepath.Join(m.ProfilesDir(), filename))
}

// ImportProfile reads a profile from an external file and saves it locally.
func (m *Manager) ImportProfile(path string) (*model.ScanProfile, error) {
	p, err := m.loadProfileFile(path)
	if err != nil {
		return nil, err
	}
	return p, m.SaveProfile(p)
}

// ExportProfile writes a profile to an external file.
func (m *Manager) ExportProfile(name, path string) error {
	p, err := m.LoadProfile(name)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal profile: %w", err)
	}
	return os.WriteFile(path, data, 0600)
}

func (m *Manager) loadProfileFile(path string) (*model.ScanProfile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read profile: %w", err)
	}
	var p model.ScanProfile
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse profile: %w", err)
	}
	return &p, nil
}

// UpdateProxy sets the HTTP/HTTPS proxy configuration.
func (m *Manager) UpdateProxy(proxy string) error {
	return m.UpdateAppConfig(func(c *model.AppConfig) {
		c.Proxy = proxy
	})
}

// sanitizeFilename replaces characters unsafe for filenames.
func sanitizeFilename(name string) string {
	result := make([]byte, 0, len(name))
	for _, ch := range []byte(name) {
		switch {
		case ch >= 'a' && ch <= 'z':
			result = append(result, ch)
		case ch >= 'A' && ch <= 'Z':
			result = append(result, ch)
		case ch >= '0' && ch <= '9':
			result = append(result, ch)
		case ch == ' ' || ch == '-':
			result = append(result, '_')
		default:
			result = append(result, '_')
		}
	}
	if len(result) == 0 {
		return "unnamed"
	}
	return string(result)
}
