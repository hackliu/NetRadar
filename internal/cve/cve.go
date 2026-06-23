// Package cve provides offline CVE vulnerability lookup based on service name and version.
// It uses a local SQLite database containing a curated set of high-severity CVEs.
package cve

import (
	"database/sql"
	"fmt"
	"sync"

	"scantool/internal/model"
)

// Database provides CVE lookups for identified services.
type Database struct {
	mu   sync.RWMutex
	db   *sql.DB
	path string
}

// NewDatabase opens or creates the CVE database at the given path.
func NewDatabase(path string) (*Database, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open CVE database: %w", err)
	}
	cveDB := &Database{db: db, path: path}
	if err := cveDB.migrate(); err != nil {
		return nil, fmt.Errorf("migrate CVE database: %w", err)
	}
	return cveDB, nil
}

// migrate creates the database schema if it doesn't exist.
func (d *Database) migrate() error {
	query := `
	CREATE TABLE IF NOT EXISTS cve_entries (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		cve_id TEXT NOT NULL UNIQUE,
		cpe TEXT NOT NULL,
		description TEXT NOT NULL,
		cvss_score REAL NOT NULL DEFAULT 0,
		severity TEXT NOT NULL DEFAULT 'medium',
		product TEXT NOT NULL,
		vendor TEXT NOT NULL,
		version_range TEXT NOT NULL DEFAULT '*',
		published_date TEXT NOT NULL,
		last_modified TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_cve_product ON cve_entries(product);
	CREATE INDEX IF NOT EXISTS idx_cve_vendor ON cve_entries(vendor);
	CREATE INDEX IF NOT EXISTS idx_cve_severity ON cve_entries(severity);
	`
	_, err := d.db.Exec(query)
	return err
}

// Lookup searches for CVEs matching the given service and version.
func (d *Database) Lookup(service, version string) ([]model.CVEReference, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	// Map common service names to CPE product names
	product := mapServiceToCPE(service)

	query := `SELECT cve_id, description, cvss_score, severity, cpe
		FROM cve_entries
		WHERE product = ? AND cvss_score >= 7.0
		ORDER BY cvss_score DESC
		LIMIT 20`
	rows, err := d.db.Query(query, product)
	if err != nil {
		return nil, fmt.Errorf("query CVEs: %w", err)
	}
	defer rows.Close()

	var cves []model.CVEReference
	for rows.Next() {
		var cve model.CVEReference
		if err := rows.Scan(&cve.CVEID, &cve.Description, &cve.CVSSScore, &cve.Severity, &cve.CPE); err != nil {
			continue
		}
		cves = append(cves, cve)
	}
	return cves, nil
}

// BulkLoad inserts or replaces CVE entries in bulk.
func (d *Database) BulkLoad(entries []model.CVEReference) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	tx, err := d.db.Begin()
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(`INSERT OR REPLACE INTO cve_entries
		(cve_id, cpe, description, cvss_score, severity, product, vendor, version_range, published_date, last_modified)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))`)
	if err != nil {
		return fmt.Errorf("prepare statement: %w", err)
	}
	defer stmt.Close()

	for _, entry := range entries {
		severity := severityFromScore(entry.CVSSScore)
		product := mapServiceToCPE(entry.CPE)
		vendor := extractVendor(entry.CPE)
		_, err := stmt.Exec(entry.CVEID, entry.CPE, entry.Description,
			entry.CVSSScore, severity, product, vendor, "*")
		if err != nil {
			continue
		}
	}
	return tx.Commit()
}

// Count returns the total number of CVE entries in the database.
func (d *Database) Count() int {
	var count int
	d.db.QueryRow("SELECT COUNT(*) FROM cve_entries").Scan(&count)
	return count
}

// Close closes the database connection.
func (d *Database) Close() error {
	return d.db.Close()
}

// DatabasePath returns the path to the CVE database file.
func (d *Database) DatabasePath() string {
	return d.path
}

func severityFromScore(score float64) model.RiskLevel {
	switch {
	case score >= 9.0:
		return model.RiskCritical
	case score >= 7.0:
		return model.RiskHigh
	case score >= 4.0:
		return model.RiskMedium
	default:
		return model.RiskLow
	}
}

func mapServiceToCPE(service string) string {
	mapping := map[string]string{
		"http":           "http_server",
		"https":          "http_server",
		"ssh":            "openssh",
		"ftp":            "ftp_server",
		"mysql":          "mysql",
		"mssql":          "microsoft_sql_server",
		"postgresql":     "postgresql",
		"redis":          "redis",
		"mongodb":        "mongodb",
		"elasticsearch":  "elasticsearch",
		"apache":         "apache_http_server",
		"nginx":          "nginx",
		"iis":            "microsoft_iis",
		"tomcat":         "apache_tomcat",
		"smb":            "microsoft_smb",
		"rdp":            "microsoft_rdp",
		"dns":            "dns_server",
		"smtp":           "smtp_server",
		"snmp":           "snmp",
		"telnet":         "telnet_server",
		"vnc":            "vnc_server",
		"docker":         "docker",
		"kubernetes":     "kubernetes",
	}
	if mapped, ok := mapping[service]; ok {
		return mapped
	}
	return service
}

func extractVendor(cpe string) string {
	// CPE format: cpe:2.3:a:vendor:product:version:...
	parts := splitCPE(cpe)
	if len(parts) > 3 {
		return parts[3]
	}
	return "unknown"
}

func splitCPE(cpe string) []string {
	var parts []string
	current := ""
	for _, ch := range cpe {
		if ch == ':' {
			parts = append(parts, current)
			current = ""
		} else {
			current += string(ch)
		}
	}
	if current != "" {
		parts = append(parts, current)
	}
	return parts
}
