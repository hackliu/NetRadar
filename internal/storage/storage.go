// Package storage handles persistence of scan sessions, results, and application data.
// Sessions are stored as JSON files in the application data directory, organized by date.
package storage

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"scantool/internal/model"
)

// Manager handles loading, saving, and comparing scan sessions.
type Manager struct {
	mu         sync.RWMutex
	sessionsDir string
	baselinesDir string
}

// NewManager creates a storage manager with the given data directory.
func NewManager(sessionsDir string) (*Manager, error) {
	m := &Manager{
		sessionsDir:  sessionsDir,
		baselinesDir: filepath.Join(sessionsDir, "baselines"),
	}
	if err := os.MkdirAll(m.sessionsDir, 0700); err != nil {
		return nil, fmt.Errorf("create sessions directory: %w", err)
	}
	if err := os.MkdirAll(m.baselinesDir, 0700); err != nil {
		return nil, fmt.Errorf("create baselines directory: %w", err)
	}
	return m, nil
}

// SaveSession persists a scan session to disk.
func (m *Manager) SaveSession(session *model.ScanSession) error {
	if session.ID == "" {
		session.ID = generateSessionID()
	}
	dir := m.sessionDir(session.ID)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create session directory: %w", err)
	}

	meta := model.SessionMeta{
		ID:           session.ID,
		Name:         session.Name,
		StartTime:    session.StartTime,
		EndTime:      session.EndTime,
		Duration:     session.Duration,
		TotalTargets: session.TotalTargets,
		AliveHosts:   session.AliveHosts,
		ScannedPorts: session.ScannedPorts,
		OpenPorts:    session.OpenPorts,
		IsBaseline:   session.IsBaseline,
		Targets:      session.Config.Targets,
		Status:       session.Status,
		Tags:         session.Tags,
	}

	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal meta: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "metadata.json"), metaBytes, 0600); err != nil {
		return fmt.Errorf("write meta: %w", err)
	}

	cfgBytes, err := json.MarshalIndent(session.Config, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), cfgBytes, 0600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}

	hostBytes, err := json.MarshalIndent(session.Hosts, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal hosts: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "alive_results.json"), hostBytes, 0600); err != nil {
		return fmt.Errorf("write hosts: %w", err)
	}

	portBytes, err := json.MarshalIndent(session.Ports, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal ports: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "port_results.json"), portBytes, 0600); err != nil {
		return fmt.Errorf("write ports: %w", err)
	}

	if session.IsBaseline {
		baselinePath := filepath.Join(m.baselinesDir, session.ID+".json")
		metaBytes, _ = json.MarshalIndent(session, "", "  ")
		os.WriteFile(baselinePath, metaBytes, 0600)
	}

	return nil
}

// LoadSession loads a full scan session including all results.
func (m *Manager) LoadSession(sessionID string) (*model.ScanSession, error) {
	dir := m.sessionDir(sessionID)
	return m.loadFromDir(dir)
}

// LoadSessionMeta returns only the metadata for a session without loading all results.
func (m *Manager) LoadSessionMeta(sessionID string) (*model.SessionMeta, error) {
	dir := m.sessionDir(sessionID)
	data, err := os.ReadFile(filepath.Join(dir, "metadata.json"))
	if err != nil {
		return nil, fmt.Errorf("read meta: %w", err)
	}
	var meta model.SessionMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, fmt.Errorf("parse meta: %w", err)
	}
	return &meta, nil
}

// ListSessions returns metadata for all saved sessions, sorted by start time descending.
func (m *Manager) ListSessions() ([]*model.SessionMeta, error) {
	entries, err := os.ReadDir(m.sessionsDir)
	if err != nil {
		return nil, fmt.Errorf("read sessions dir: %w", err)
	}
	var sessions []*model.SessionMeta
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), "baselines") {
			continue
		}
		meta, err := m.LoadSessionMeta(entry.Name())
		if err != nil {
			continue
		}
		sessions = append(sessions, meta)
	}
	sort.Slice(sessions, func(i, j int) bool {
		return sessions[i].StartTime.After(sessions[j].StartTime)
	})
	return sessions, nil
}

// DeleteSession removes a session and all its data from disk.
func (m *Manager) DeleteSession(sessionID string) error {
	dir := m.sessionDir(sessionID)
	return os.RemoveAll(dir)
}

// SetBaseline marks a session as a baseline for future comparisons.
func (m *Manager) SetBaseline(sessionID string) error {
	session, err := m.LoadSession(sessionID)
	if err != nil {
		return err
	}
	session.IsBaseline = true
	return m.SaveSession(session)
}

// GetBaseline returns the current baseline session, if one exists.
func (m *Manager) GetBaseline() (*model.ScanSession, error) {
	entries, err := os.ReadDir(m.baselinesDir)
	if err != nil {
		return nil, fmt.Errorf("read baselines dir: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(m.baselinesDir, entry.Name()))
		if err != nil {
			continue
		}
		var session model.ScanSession
		if err := json.Unmarshal(data, &session); err != nil {
			continue
		}
		return &session, nil
	}
	return nil, fmt.Errorf("no baseline found")
}

// CompareSessions computes the differences between two scan sessions.
func (m *Manager) CompareSessions(sessionAID, sessionBID string) (*model.SessionDiff, error) {
	a, err := m.LoadSession(sessionAID)
	if err != nil {
		return nil, fmt.Errorf("load session A: %w", err)
	}
	b, err := m.LoadSession(sessionBID)
	if err != nil {
		return nil, fmt.Errorf("load session B: %w", err)
	}

	diff := &model.SessionDiff{
		SessionA: model.SessionMeta{
			ID: a.ID, Name: a.Name, StartTime: a.StartTime,
			EndTime: a.EndTime, Duration: a.Duration,
			TotalTargets: a.TotalTargets, AliveHosts: a.AliveHosts,
			ScannedPorts: a.ScannedPorts, OpenPorts: a.OpenPorts,
		},
		SessionB: model.SessionMeta{
			ID: b.ID, Name: b.Name, StartTime: b.StartTime,
			EndTime: b.EndTime, Duration: b.Duration,
			TotalTargets: b.TotalTargets, AliveHosts: b.AliveHosts,
			ScannedPorts: b.ScannedPorts, OpenPorts: b.OpenPorts,
		},
	}

	hostMapA := makeHostMap(a.Hosts)
	hostMapB := makeHostMap(b.Hosts)

	for ip, host := range hostMapB {
		if _, exists := hostMapA[ip]; !exists {
			diff.NewHosts = append(diff.NewHosts, host)
		}
	}
	for ip, host := range hostMapA {
		if _, exists := hostMapB[ip]; !exists {
			diff.LostHosts = append(diff.LostHosts, host)
		}
	}

	portMapA := makePortMap(a.Ports)
	portMapB := makePortMap(b.Ports)

	for key, port := range portMapB {
		if _, exists := portMapA[key]; !exists {
			diff.NewPorts = append(diff.NewPorts, port)
		}
	}
	for key, port := range portMapA {
		if portB, exists := portMapB[key]; exists {
			if port.Service != portB.Service || port.Version != portB.Version {
				diff.ServiceChanges = append(diff.ServiceChanges, model.ServiceChange{
					IP: port.IP, Port: port.Port, Protocol: port.Protocol,
					OldService: port.Service, NewService: portB.Service,
					OldVersion: port.Version, NewVersion: portB.Version,
					ChangeType: "modified",
				})
			}
		} else {
			diff.ClosedPorts = append(diff.ClosedPorts, port)
		}
	}

	for ip, hostA := range hostMapA {
		if hostB, exists := hostMapB[ip]; exists {
			if hostA.OSName != hostB.OSName {
				diff.OSChanges = append(diff.OSChanges, model.OSChange{
					IP: hostA.IP, OldOS: hostA.OSName, NewOS: hostB.OSName,
				})
			}
		}
	}

	return diff, nil
}

// AutoClean removes sessions older than the specified number of days.
func (m *Manager) AutoClean(maxAgeDays int) error {
	cutoff := time.Now().AddDate(0, 0, -maxAgeDays)
	entries, err := os.ReadDir(m.sessionsDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), "baselines") {
			continue
		}
		meta, err := m.LoadSessionMeta(entry.Name())
		if err != nil {
			continue
		}
		if meta.StartTime.Before(cutoff) {
			os.RemoveAll(filepath.Join(m.sessionsDir, entry.Name()))
		}
	}
	return nil
}

func (m *Manager) sessionDir(id string) string {
	return filepath.Join(m.sessionsDir, id)
}

func (m *Manager) loadFromDir(dir string) (*model.ScanSession, error) {
	metaData, err := os.ReadFile(filepath.Join(dir, "metadata.json"))
	if err != nil {
		return nil, fmt.Errorf("read meta: %w", err)
	}
	var session model.ScanSession
	if err := json.Unmarshal(metaData, &session); err != nil {
		return nil, fmt.Errorf("parse meta: %w", err)
	}

	cfgData, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	json.Unmarshal(cfgData, &session.Config)

	hostData, _ := os.ReadFile(filepath.Join(dir, "alive_results.json"))
	json.Unmarshal(hostData, &session.Hosts)

	portData, _ := os.ReadFile(filepath.Join(dir, "port_results.json"))
	json.Unmarshal(portData, &session.Ports)

	return &session, nil
}

func generateSessionID() string {
	now := time.Now()
	return fmt.Sprintf("scan_%s", now.Format("20060102_150405"))
}

func makeHostMap(hosts []model.HostInfo) map[string]model.HostInfo {
	m := make(map[string]model.HostInfo)
	for _, h := range hosts {
		m[h.IP.String()] = h
	}
	return m
}

func makePortMap(ports []model.PortResult) map[string]model.PortResult {
	m := make(map[string]model.PortResult)
	for _, p := range ports {
		key := fmt.Sprintf("%s:%d/%s", p.IP.String(), p.Port, p.Protocol)
		m[key] = p
	}
	return m
}
