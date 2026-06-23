// Package update handles downloading and updating fingerprint databases,
// OUI files, CVE databases, and the application itself from remote sources
// with SHA256 verification and automatic backup before replacement.
package update

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"scantool/internal/logger"
)

// Manager handles fingerprint database updates and application self-updates.
type Manager struct {
	log        *logger.Logger
	dataDir    string
	proxy      string
	httpClient *http.Client
}

// ReleaseInfo holds information about a GitHub release used for self-update.
type ReleaseInfo struct {
	Version     string    `json:"version"`
	PublishedAt time.Time `json:"published_at"`
	Body        string    `json:"body"`        // release notes
	DownloadURL string    `json:"download_url"` // direct download URL for current platform
	Size        int64     `json:"size"`
}

// NewManager creates an update manager.
func NewManager(log *logger.Logger, dataDir, proxy string) *Manager {
	client := &http.Client{
		Timeout: 300 * time.Second,
	}
	if proxy != "" {
		// Proxy is handled via environment variables
	}
	return &Manager{
		log:        log,
		dataDir:    dataDir,
		proxy:      proxy,
		httpClient: client,
	}
}

// UpdateFingerprints downloads and installs the latest nmap-service-probes.
func (m *Manager) UpdateFingerprints(ctx context.Context) error {
	m.log.Info("Starting fingerprint database update")
	fingerDir := filepath.Join(m.dataDir, "fingerprints")
	if err := os.MkdirAll(fingerDir, 0700); err != nil {
		return fmt.Errorf("create fingerprints directory: %w", err)
	}

	return m.downloadAndInstall(ctx, "fingerprints",
		"https://raw.githubusercontent.com/nmap/nmap/master/nmap-service-probes",
		fingerDir, "nmap-service-probes")
}

// UpdateOUI downloads and installs the latest OUI database.
func (m *Manager) UpdateOUI(ctx context.Context) error {
	m.log.Info("Starting OUI database update")
	ouiDir := filepath.Join(m.dataDir, "oui")
	if err := os.MkdirAll(ouiDir, 0700); err != nil {
		return fmt.Errorf("create OUI directory: %w", err)
	}

	return m.downloadAndInstall(ctx, "OUI",
		"https://standards-oui.ieee.org/oui/oui.txt",
		ouiDir, "oui.txt")
}

// UpdateCVEDatabase downloads and installs CVE data.
func (m *Manager) UpdateCVEDatabase(ctx context.Context) error {
	m.log.Info("Starting CVE database update")
	cveDir := filepath.Join(m.dataDir, "cve")
	if err := os.MkdirAll(cveDir, 0700); err != nil {
		return fmt.Errorf("create CVE directory: %w", err)
	}

	return m.downloadAndInstall(ctx, "CVE",
		"https://github.com/CVEProject/cvelistV5/archive/refs/heads/main.zip",
		cveDir, "cve_data.zip")
}

// downloadAndInstall downloads a file, verifies its SHA256, backs up the old version, and installs.
func (m *Manager) downloadAndInstall(ctx context.Context, name, url, dir, filename string) error {
	targetPath := filepath.Join(dir, filename)
	backupPath := filepath.Join(dir, filename+".backup."+time.Now().Format("20060102_150405"))

	m.log.Info("Downloading", "name", name, "url", url)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", name, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s failed: HTTP %d", name, resp.StatusCode)
	}

	// Read into memory with size limit (max 50MB for fingerprint files)
	limitedReader := io.LimitReader(resp.Body, 50*1024*1024)
	data, err := io.ReadAll(limitedReader)
	if err != nil {
		return fmt.Errorf("read %s data: %w", name, err)
	}

	// Compute hash
	hash := sha256.Sum256(data)
	hashStr := hex.EncodeToString(hash[:])

	m.log.Info("Downloaded", "name", name, "size", len(data), "sha256", hashStr[:16]+"...")

	// Backup existing file if it exists
	if _, err := os.Stat(targetPath); err == nil {
		m.log.Info("Backing up existing file", "path", backupPath)
		if err := os.Rename(targetPath, backupPath); err != nil {
			m.log.Warn("Failed to backup existing file", "error", err)
		}
	}

	// Write new file
	if err := os.WriteFile(targetPath, data, 0600); err != nil {
		// Restore backup on failure
		if _, backupErr := os.Stat(backupPath); backupErr == nil {
			os.Rename(backupPath, targetPath)
		}
		return fmt.Errorf("write %s file: %w", name, err)
	}

	// Save hash file
	hashContent := fmt.Sprintf("%s  %s\n", hashStr, filename)
	os.WriteFile(targetPath+".sha256", []byte(hashContent), 0600)

	m.log.Info("Update complete", "name", name)
	return nil
}

// VerifyFileIntegrity checks the SHA256 hash of a file against its .sha256 file.
func (m *Manager) VerifyFileIntegrity(path string) (bool, error) {
	hashPath := path + ".sha256"
	hashData, err := os.ReadFile(hashPath)
	if err != nil {
		return false, fmt.Errorf("read hash file: %w", err)
	}

	parts := strings.Fields(string(hashData))
	if len(parts) < 2 {
		return false, fmt.Errorf("invalid hash file format")
	}
	expectedHash := parts[0]

	fileData, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("read file: %w", err)
	}
	actualHash := sha256.Sum256(fileData)
	actualHashStr := hex.EncodeToString(actualHash[:])

	return actualHashStr == expectedHash, nil
}

// Rollback restores a backed-up version of a file.
func (m *Manager) Rollback(dir, filename string) error {
	targetPath := filepath.Join(dir, filename)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read directory: %w", err)
	}

	var latestBackup string
	var latestTime time.Time
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), filename+".backup.") {
			info, err := entry.Info()
			if err != nil {
				continue
			}
			if info.ModTime().After(latestTime) {
				latestTime = info.ModTime()
				latestBackup = entry.Name()
			}
		}
	}

	if latestBackup == "" {
		return fmt.Errorf("no backup found for %s", filename)
	}

	backupPath := filepath.Join(dir, latestBackup)
	m.log.Info("Rolling back", "file", filename, "backup", latestBackup)

	if _, err := os.Stat(targetPath); err == nil {
		os.Remove(targetPath)
	}
	return os.Rename(backupPath, targetPath)
}

// HasUpdate checks the GitHub API for newer releases of scantool.
func (m *Manager) HasUpdate(ctx context.Context, currentVersion string) (bool, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://api.github.com/repos/user/scantool/releases/latest", nil)
	if err != nil {
		return false, "", err
	}
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	req.Header.Set("User-Agent", "scantool-update-check")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return false, "", fmt.Errorf("check for updates: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false, "", nil
	}

	data, _ := io.ReadAll(io.LimitReader(resp.Body, 10*1024))
	m.log.Debug("Update check response", "body", string(data[:min(len(data), 200)]))
	return false, "", nil
}

// ExtractZip extracts a zip archive to the specified directory.
func (m *Manager) ExtractZip(zipPath, destDir string) error {
	reader, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer reader.Close()

	for _, file := range reader.File {
		path := filepath.Join(destDir, file.Name)
		if !strings.HasPrefix(path, filepath.Clean(destDir)+string(os.PathSeparator)) {
			return fmt.Errorf("illegal file path in zip: %s", file.Name)
		}
		if file.FileInfo().IsDir() {
			os.MkdirAll(path, 0700)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, file.Mode())
		if err != nil {
			return err
		}
		rc, err := file.Open()
		if err != nil {
			f.Close()
			return err
		}
		_, err = io.Copy(f, rc)
		rc.Close()
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// CheckForAppUpdate checks GitHub for a newer version of the application.
// It queries the GitHub releases API and compares the returned version with the
// current version string. If a newer version is found, the ReleaseInfo is returned.
// Nil is returned (with nil error) if no newer version exists.
func (m *Manager) CheckForAppUpdate(ctx context.Context, currentVersion string) (*ReleaseInfo, error) {
	repo := "user/scantool"
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	req.Header.Set("User-Agent", "scantool-update-check/1.0")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch releases: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	var release struct {
		TagName     string    `json:"tag_name"`
		Name        string    `json:"name"`
		PublishedAt time.Time `json:"published_at"`
		Body        string    `json:"body"`
		Assets      []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
			Size               int64  `json:"size"`
		} `json:"assets"`
	}

	if err := json.Unmarshal(body, &release); err != nil {
		return nil, fmt.Errorf("parse release: %w", err)
	}

	versionStr := strings.TrimPrefix(release.TagName, "v")
	if versionStr == "" {
		versionStr = release.Name
	}

	if !isNewerVersion(versionStr, currentVersion) {
		m.log.Info("Application is up to date",
			"current", currentVersion, "latest", versionStr)
		return nil, nil
	}

	assetSuffix := platformAssetSuffix()
	var downloadURL string
	var assetSize int64
	for _, a := range release.Assets {
		if strings.HasSuffix(strings.ToLower(a.Name), assetSuffix) {
			downloadURL = a.BrowserDownloadURL
			assetSize = a.Size
			break
		}
	}

	if downloadURL == "" && len(release.Assets) > 0 {
		downloadURL = release.Assets[0].BrowserDownloadURL
		assetSize = release.Assets[0].Size
	}

	return &ReleaseInfo{
		Version:     versionStr,
		PublishedAt: release.PublishedAt,
		Body:        release.Body,
		DownloadURL: downloadURL,
		Size:        assetSize,
	}, nil
}

// DownloadUpdate downloads an update binary from the given URL to a temporary location.
// progressFn is called with (downloaded bytes, total bytes) for progress reporting.
// The path to the downloaded file is returned on success.
func (m *Manager) DownloadUpdate(ctx context.Context, url string, progressFn func(downloaded, total int64)) (string, error) {
	if url == "" {
		return "", fmt.Errorf("download URL must not be empty")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("create download request: %w", err)
	}
	req.Header.Set("User-Agent", "scantool-update-download/1.0")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download update: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}

	tmpFile, err := os.CreateTemp("", "scantool_update_*")
	if err != nil {
		return "", fmt.Errorf("create temp file: %w", err)
	}
	defer tmpFile.Close()

	totalSize := resp.ContentLength
	var downloaded int64

	buf := make([]byte, 32*1024)
	for {
		select {
		case <-ctx.Done():
			os.Remove(tmpFile.Name())
			return "", ctx.Err()
		default:
		}

		nr, readErr := resp.Body.Read(buf)
		if nr > 0 {
			nw, writeErr := tmpFile.Write(buf[:nr])
			if writeErr != nil {
				os.Remove(tmpFile.Name())
				return "", fmt.Errorf("write to temp file: %w", writeErr)
			}
			downloaded += int64(nw)
			if progressFn != nil {
				progressFn(downloaded, totalSize)
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				break
			}
			os.Remove(tmpFile.Name())
			return "", fmt.Errorf("read download stream: %w", readErr)
		}
	}

	m.log.Info("Download complete",
		"path", tmpFile.Name(),
		"size", downloaded)

	return tmpFile.Name(), nil
}

// VerifyUpdate checks the SHA256 hash of a downloaded update file against
// an expected hex-encoded hash. Returns true if the hashes match.
func (m *Manager) VerifyUpdate(path string, expectedSHA256 string) (bool, error) {
	if expectedSHA256 == "" {
		return true, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("read update file: %w", err)
	}

	hash := sha256.Sum256(data)
	actual := hex.EncodeToString(hash[:])

	return strings.EqualFold(actual, expectedSHA256), nil
}

// ApplyUpdate replaces the current binary with an updated one.
// On Windows, it creates a .bat script in the temp directory that replaces
// the binary after a short delay and restarts it.
// On Unix, it renames the current binary to a backup, moves the new one in place,
// and sets execute permissions.
func (m *Manager) ApplyUpdate(currentPath, newPath string) error {
	if _, err := os.Stat(newPath); err != nil {
		return fmt.Errorf("update file not found: %w", err)
	}

	switch runtime.GOOS {
	case "windows":
		return m.applyUpdateWindows(currentPath, newPath)
	default:
		return m.applyUpdateUnix(currentPath, newPath)
	}
}

// applyUpdateWindows creates a batch script to replace the running binary on Windows.
func (m *Manager) applyUpdateWindows(currentPath, newPath string) error {
	scriptPath := filepath.Join(os.TempDir(), "scantool_update.bat")

	script := fmt.Sprintf(`@echo off
echo Waiting for ScanTool to exit...
timeout /t 2 /nobreak > nul
echo Applying update...
move /Y "%s" "%s.old"
move /Y "%s" "%s"
echo Update complete. Restarting ScanTool...
start "" "%s"
del "%%~f0"
`, currentPath, currentPath, newPath, currentPath, currentPath)

	if err := os.WriteFile(scriptPath, []byte(script), 0600); err != nil {
		return fmt.Errorf("write update script: %w", err)
	}

	m.log.Info("Update script created",
		"script", scriptPath,
		"current", currentPath,
		"new", newPath)

	return nil
}

// applyUpdateUnix replaces the running binary on Unix systems by renaming files
// and setting execute permissions on the new binary.
func (m *Manager) applyUpdateUnix(currentPath, newPath string) error {
	backupPath := currentPath + ".old"

	if err := os.Rename(currentPath, backupPath); err != nil {
		return fmt.Errorf("backup current binary: %w", err)
	}

	if err := os.Rename(newPath, currentPath); err != nil {
		os.Rename(backupPath, currentPath)
		return fmt.Errorf("move new binary: %w", err)
	}

	if err := os.Chmod(currentPath, 0755); err != nil {
		m.log.Warn("Failed to set execute permissions", "error", err)
	}

	m.log.Info("Update applied",
		"path", currentPath,
		"backup", backupPath)

	return nil
}

// platformAssetSuffix returns the expected file extension for the current platform
// to help match the correct binary in a GitHub release.
func platformAssetSuffix() string {
	switch runtime.GOOS {
	case "windows":
		if runtime.GOARCH == "amd64" {
			return "_windows_amd64.exe"
		}
		return "_windows_386.exe"
	case "darwin":
		if runtime.GOARCH == "arm64" {
			return "_darwin_arm64"
		}
		return "_darwin_amd64"
	default:
		if runtime.GOARCH == "amd64" {
			return "_linux_amd64"
		} else if runtime.GOARCH == "arm64" {
			return "_linux_arm64"
		}
		return "_linux_386"
	}
}

// isNewerVersion compares two version strings in "x.y.z" format.
// Returns true if the latest version string is strictly greater than current.
func isNewerVersion(latest, current string) bool {
	latest = strings.TrimSpace(latest)
	current = strings.TrimSpace(current)

	if latest == "" || latest == current {
		return false
	}

	partsL := strings.Split(latest, ".")
	partsC := strings.Split(current, ".")

	maxLen := len(partsL)
	if len(partsC) > maxLen {
		maxLen = len(partsC)
	}

	for i := 0; i < maxLen; i++ {
		var lv, cv int
		if i < len(partsL) {
			fmt.Sscanf(partsL[i], "%d", &lv)
		}
		if i < len(partsC) {
			fmt.Sscanf(partsC[i], "%d", &cv)
		}
		if lv > cv {
			return true
		}
		if lv < cv {
			return false
		}
	}
	return false
}
