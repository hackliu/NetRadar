// Package lock provides application lock/unlock with SHA256 password protection
// and automatic timeout-based locking for the scantool application.
package lock

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"
)

// Manager handles application lock/unlock with password protection.
// When the lock is active, the application cannot be used until the correct
// password is provided. An inactivity timeout can trigger automatic locking.
type Manager struct {
	passwordHash string
	isLocked     bool
	timeout      time.Duration
	lastActivity time.Time
	mu           sync.RWMutex
}

// NewManager creates a lock manager with an optional password hash and
// auto-lock timeout duration. If timeout is zero, auto-lock is disabled.
func NewManager(passwordHash string, timeout time.Duration) *Manager {
	return &Manager{
		passwordHash: passwordHash,
		isLocked:     false,
		timeout:      timeout,
		lastActivity: time.Now(),
	}
}

// ShouldLock checks if enough time has passed since the last recorded activity
// to trigger an automatic lock. Returns true if the timeout has elapsed and
// the manager is not already locked.
func (m *Manager) ShouldLock() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.isLocked {
		return false
	}
	if m.timeout <= 0 {
		return false
	}
	return time.Since(m.lastActivity) >= m.timeout
}

// TryUnlock attempts to unlock the application with the given password.
// Returns true if the password matches the stored hash. If no password
// was set (empty hash), any password is accepted and the lock is released.
func (m *Manager) TryUnlock(password string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.isLocked {
		return true
	}

	// If no password is configured, any input accepts the unlock
	if m.passwordHash == "" {
		m.isLocked = false
		m.lastActivity = time.Now()
		return true
	}

	inputHash := hashPassword(password)
	if inputHash == m.passwordHash {
		m.isLocked = false
		m.lastActivity = time.Now()
		return true
	}
	return false
}

// Lock forces the application to lock immediately, regardless of the
// current lock state or activity timer.
func (m *Manager) Lock() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.isLocked = true
}

// RecordActivity updates the last activity timestamp to the current time,
// resetting the inactivity timer.
func (m *Manager) RecordActivity() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastActivity = time.Now()
}

// IsLocked returns whether the application is currently locked.
func (m *Manager) IsLocked() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.isLocked
}

// SetPassword changes the lock password by storing its SHA256 hash.
// If newPassword is empty, password protection is removed.
func (m *Manager) SetPassword(newPassword string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if newPassword == "" {
		m.passwordHash = ""
		return
	}
	m.passwordHash = hashPassword(newPassword)
}

// hashPassword creates a SHA256 hash of a password and returns the
// hex-encoded string representation.
func hashPassword(password string) string {
	h := sha256.Sum256([]byte(password))
	return hex.EncodeToString(h[:])
}
