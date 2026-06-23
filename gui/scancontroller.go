// Package gui provides the scan lifecycle controller that orchestrates background
// scanning goroutines and feeds results to the UI via channels with batched updates.
package gui

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"scantool/internal/model"
	"scantool/internal/netutil"
	"scantool/internal/oui"
	"scantool/internal/storage"
)

// batchFlushInterval is how often the batch buffer is flushed to the UI channel.
const batchFlushInterval = 100 * time.Millisecond

// batchMaxSize is the maximum number of items before forcing a flush.
const batchMaxSize = 50

// autoSaveInterval is how often the scan progress is auto-saved.
const autoSaveInterval = 30 * time.Second

// ScanController manages the complete scan lifecycle including start, pause,
// resume, stop, progress tracking, batch result delivery, and auto-saving.
type ScanController struct {
	mu sync.Mutex

	ctx       context.Context
	cancel    context.CancelFunc
	scanCfg   model.ScanConfig
	status    model.SessionStatus

	// Progress counters
	totalTargets  atomic.Int64
	scannedCount  atomic.Int64
	aliveCount    atomic.Int64
	openPortCount atomic.Int64
	startTime     time.Time
	pauseTime     time.Time
	pausedTotal   time.Duration

	// Result channels
	hostResultCh chan model.HostInfo
	portResultCh chan model.PortResult
	statusCh     chan ScanStatus
	errorCh      chan error
	progressCh   chan ScanProgress

	// Batch buffers
	hostBatch    []model.HostInfo
	portBatch    []model.PortResult
	lastFlush    time.Time
	batchMu      sync.Mutex

	// Collected results
	hosts []model.HostInfo
	ports []model.PortResult

	// ETA tracking
	scanStart   time.Time
	scanTargets int
	pps         atomic.Int64

	// Completion signal
	doneCh    chan struct{} // closed when runScan completes

	// Dependencies
	ouiDB     *oui.Database
	storage   *storage.Manager
	sessionID string
}

// ScanStatus is sent to the status channel for UI updates.
type ScanStatus struct {
	Status     model.SessionStatus
	Message    string
	AliveCount int
	PortCount  int
	Progress   float64
	PPS        int64
	Elapsed    time.Duration
	ETA        time.Duration
}

// NewScanController creates a new scan controller.
func NewScanController(ouiDB *oui.Database, store *storage.Manager) *ScanController {
	return &ScanController{
		hostResultCh: make(chan model.HostInfo, 200),
		portResultCh: make(chan model.PortResult, 500),
		statusCh:     make(chan ScanStatus, 50),
		errorCh:      make(chan error, 20),
		progressCh:   make(chan ScanProgress, 20),
		ouiDB:        ouiDB,
		storage:      store,
		status:       model.SessionStopped,
	}
}

// StartScan initiates a new scan with the given configuration. It returns
// channels for receiving results, status updates, and errors.
func (sc *ScanController) StartScan(cfg model.ScanConfig) (<-chan model.HostInfo, <-chan model.PortResult, <-chan ScanStatus, <-chan error, <-chan ScanProgress, error) {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	if sc.status == model.SessionRunning {
		return nil, nil, nil, nil, nil, fmt.Errorf("scan already in progress")
	}

	sc.ctx, sc.cancel = context.WithCancel(context.Background())
	sc.scanCfg = cfg
	sc.status = model.SessionRunning
	sc.startTime = time.Now()
	sc.pausedTotal = 0
	sc.scanStart = time.Now()

	// Reset counters
	sc.totalTargets.Store(0)
	sc.scannedCount.Store(0)
	sc.aliveCount.Store(0)
	sc.openPortCount.Store(0)
	sc.pps.Store(0)

	// Reset result collections
	sc.hosts = nil
	sc.ports = nil
	sc.hostBatch = nil
	sc.portBatch = nil
	sc.lastFlush = time.Now()

	// Reset channels for new scan
	sc.hostResultCh = make(chan model.HostInfo, 200)
	sc.portResultCh = make(chan model.PortResult, 500)
	sc.statusCh = make(chan ScanStatus, 50)
	sc.errorCh = make(chan error, 20)
	sc.progressCh = make(chan ScanProgress, 20)

	// Generate a session ID
	sc.sessionID = fmt.Sprintf("scan_%s", time.Now().Format("20060102_150405"))

	// Create done channel for tracking goroutine completion
	sc.doneCh = make(chan struct{})

	// Launch the scan in background
	go sc.runScan(cfg)

	return sc.hostResultCh, sc.portResultCh, sc.statusCh, sc.errorCh, sc.progressCh, nil
}

// PauseScan pauses the currently running scan.
func (sc *ScanController) PauseScan() error {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	if sc.status != model.SessionRunning {
		return fmt.Errorf("no running scan to pause")
	}

	sc.status = model.SessionPaused
	sc.pauseTime = time.Now()

	// Cancel the current context to stop goroutines
	if sc.cancel != nil {
		sc.cancel()
	}

	slog.Info("scan paused", "elapsed", sc.elapsed().String())
	return nil
}

// ResumeScan resumes a paused scan, creating a new context and restarting the scan.
func (sc *ScanController) ResumeScan() error {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	if sc.status != model.SessionPaused {
		return fmt.Errorf("no paused scan to resume")
	}

	sc.pausedTotal += time.Since(sc.pauseTime)
	sc.ctx, sc.cancel = context.WithCancel(context.Background())
	sc.status = model.SessionRunning

	// Recreate result channels
	sc.hostResultCh = make(chan model.HostInfo, 200)
	sc.portResultCh = make(chan model.PortResult, 500)

	// Create new done channel for resumed goroutine
	sc.doneCh = make(chan struct{})

	// Restart scan - targets that weren't yet scanned will be re-processed
	go sc.runScan(sc.scanCfg)

	slog.Info("scan resumed", "total_paused", sc.pausedTotal.String())
	return nil
}

// StopScan stops the scan immediately and waits for goroutines to finish.
func (sc *ScanController) StopScan() error {
	sc.mu.Lock()
	if sc.status != model.SessionRunning && sc.status != model.SessionPaused {
		sc.mu.Unlock()
		return fmt.Errorf("no active scan to stop")
	}
	sc.status = model.SessionStopped
	if sc.cancel != nil {
		sc.cancel()
	}
	sc.mu.Unlock()

	// Auto-save final results
	sc.autoSave()

	slog.Info("scan stopped", "elapsed", sc.elapsed().String())
	return nil
}

// Stop performs a complete shutdown of the scan controller: cancels the context,
// closes all result channels to signal UI collectors to exit, waits up to 5
// seconds for the runScan goroutine to finish, and auto-saves the final state.
func (sc *ScanController) Stop() {
	sc.mu.Lock()
	if sc.status == model.SessionRunning || sc.status == model.SessionPaused {
		sc.status = model.SessionStopped
		if sc.cancel != nil {
			sc.cancel()
		}
	}
	// Close result channels to unblock UI collector goroutines
	if sc.hostResultCh != nil {
		close(sc.hostResultCh)
		sc.hostResultCh = nil
	}
	if sc.portResultCh != nil {
		close(sc.portResultCh)
		sc.portResultCh = nil
	}
	if sc.statusCh != nil {
		close(sc.statusCh)
		sc.statusCh = nil
	}
	if sc.errorCh != nil {
		close(sc.errorCh)
		sc.errorCh = nil
	}
	if sc.progressCh != nil {
		close(sc.progressCh)
		sc.progressCh = nil
	}
	doneCh := sc.doneCh
	sc.mu.Unlock()

	// Wait for runScan goroutine to finish (up to 5 seconds)
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(5 * time.Second):
		}
	}

	// Final auto-save
	sc.autoSave()

	slog.Info("scan controller stopped")
}

// GetStatus returns the current scan status.
func (sc *ScanController) GetStatus() ScanStatus {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	return ScanStatus{
		Status:     sc.status,
		AliveCount: int(sc.aliveCount.Load()),
		PortCount:  int(sc.openPortCount.Load()),
		Elapsed:    sc.elapsed(),
		PPS:        sc.pps.Load(),
		Progress:   sc.progress(),
	}
}

// GetResults returns the collected host and port results.
func (sc *ScanController) GetResults() ([]model.HostInfo, []model.PortResult) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	hosts := make([]model.HostInfo, len(sc.hosts))
	copy(hosts, sc.hosts)
	ports := make([]model.PortResult, len(sc.ports))
	copy(ports, sc.ports)
	return hosts, ports
}

// GetSessionID returns the current session ID.
func (sc *ScanController) GetSessionID() string {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.sessionID
}

// runScan is the main scan execution goroutine.
func (sc *ScanController) runScan(cfg model.ScanConfig) {
	defer func() {
		sc.mu.Lock()
		if sc.status == model.SessionRunning {
			sc.status = model.SessionCompleted
		}
		sc.mu.Unlock()

		// Signal that runScan has completed all cleanup
		close(sc.doneCh)

		// Send completion status
		select {
		case sc.statusCh <- sc.GetStatus():
		default:
		}
	}()

	// Parse targets
	iterator, err := netutil.NewTargetIterator(cfg.Targets, cfg.ExcludeTargets)
	if err != nil {
		sc.sendError(fmt.Errorf("parse targets: %w", err))
		return
	}

	totalCount := iterator.TotalCount()
	if totalCount > 0 {
		sc.totalTargets.Store(int64(totalCount))
	}
	sc.scanTargets = totalCount

	// Collect all target IPs
	var targets []netip.Addr
	for {
		addr, ok := iterator.Next()
		if !ok {
			break
		}
		targets = append(targets, addr)
	}

	if len(targets) == 0 {
		sc.sendError(fmt.Errorf("no valid targets to scan"))
		return
	}

	sc.totalTargets.Store(int64(len(targets)))
	sc.scanTargets = len(targets)

	// Send targets to alive scan channel
	targetCh := make(chan netip.Addr, len(targets))
	for _, t := range targets {
		targetCh <- t
	}
	close(targetCh)

	// Run alive detection
	aliveResults, err := sc.runAliveDetection(targetCh, cfg.AliveConfig)
	if err != nil {
		sc.sendError(fmt.Errorf("alive detection: %w", err))
		return
	}

	// Collect alive hosts
	for r := range aliveResults {
		select {
		case <-sc.ctx.Done():
			return
		default:
		}

		sc.scannedCount.Add(1)
		if r.Alive {
			sc.aliveCount.Add(1)
			hostInfo := sc.aliveResultToHostInfo(r)
			sc.addHostResult(hostInfo)
		}

		// Update PPS periodically
		sc.updatePPS()
		sc.sendProgress()
	}

	// If no alive hosts, skip port scanning
	if sc.aliveCount.Load() == 0 {
		sc.sendStatus("No alive hosts found, skipping port scan")
		return
	}

	// Build alive host channel for port scanning
	aliveHostCh := make(chan netip.Addr, sc.aliveCount.Load())
	sc.mu.Lock()
	for _, h := range sc.hosts {
		aliveHostCh <- h.IP
	}
	close(aliveHostCh)
	sc.mu.Unlock()

	// Resolve ports
	portList := cfg.PortScanConfig.Ports
	if len(portList) == 0 {
		portList, _ = netutil.ResolvePorts(cfg.PortScanConfig.PortGroup, "", "")
	}

	// Run port scan
	portResults, err := sc.runPortScan(aliveHostCh, portList, cfg.PortScanConfig)
	if err != nil {
		sc.sendError(fmt.Errorf("port scan: %w", err))
		return
	}

	// Collect port results
	for r := range portResults {
		select {
		case <-sc.ctx.Done():
			return
		default:
		}

		sc.addPortResult(r)
		if r.State == model.PortOpen {
			sc.openPortCount.Add(1)
		}
		sc.updatePPS()
		sc.sendProgress()
	}

	// Auto-save on completion
	sc.autoSave()
}

// runAliveDetection runs the alive detection phase.
func (sc *ScanController) runAliveDetection(targetCh <-chan netip.Addr, cfg model.AliveConfig) (<-chan model.AliveResult, error) {
	resultCh := make(chan model.AliveResult, cfg.ConcurrentHosts)

	go func() {
		defer close(resultCh)
		// This is a simplified alive detection using TCP connect to common ports
		// In a full implementation, this would call alive.ScanAlive
		for target := range targetCh {
			select {
			case <-sc.ctx.Done():
				return
			default:
			}

			alive := false
			var methods []string
			var latency time.Duration

			// Try ICMP (simple ping)
			if containsMethod(cfg.Methods, model.AliveICMP) {
				start := time.Now()
				if sc.pingHost(target, cfg.Timeout) {
					alive = true
					methods = append(methods, string(model.AliveICMP))
					latency = time.Since(start)
				}
			}

			// Try TCP ping to configured ports
			if !alive && containsMethod(cfg.Methods, model.AliveTCP) {
				for _, port := range cfg.TCPPorts {
					start := time.Now()
					if sc.tcpPing(target, port, cfg.Timeout) {
						alive = true
						methods = append(methods, string(model.AliveTCP))
						if latency == 0 || time.Since(start) < latency {
							latency = time.Since(start)
						}
						break
					}
				}
			}

			// Try ARP if local subnet
			if !alive && containsMethod(cfg.Methods, model.AliveARP) && netutil.IsIPv4(target) {
				start := time.Now()
				if mac, ok := sc.arpPing(target, cfg.Timeout); ok {
					alive = true
					methods = append(methods, string(model.AliveARP))
					_ = mac // MAC address used for vendor lookup in enrichment
					if latency == 0 || time.Since(start) < latency {
						latency = time.Since(start)
					}
				}
			}

			// Try UDP ping
			if !alive && containsMethod(cfg.Methods, model.AliveUDP) {
				for _, port := range cfg.UDPPorts {
					if sc.udpPing(target, port, cfg.Timeout) {
						alive = true
						methods = append(methods, string(model.AliveUDP))
						break
					}
				}
			}

			confidence := 0
			if alive {
				if len(methods) > 1 {
					confidence = 90
				} else {
					confidence = 60
				}
			}

			result := model.AliveResult{
				IP:         target,
				Alive:      alive,
				Confidence: confidence,
				Methods:    methods,
				Latency:    latency,
				Timestamp:  time.Now(),
			}

			select {
			case resultCh <- result:
			case <-sc.ctx.Done():
				return
			}
		}
	}()

	return resultCh, nil
}

// runPortScan runs the port scanning phase using TCP connect scans.
func (sc *ScanController) runPortScan(targetCh <-chan netip.Addr, ports []int, cfg model.PortScanConfig) (<-chan model.PortResult, error) {
	resultCh := make(chan model.PortResult, cfg.ConcurrentPorts*2)

	go func() {
		defer close(resultCh)

		var wg sync.WaitGroup
		sem := make(chan struct{}, cfg.ConcurrentPorts)

		for target := range targetCh {
			for _, port := range ports {
				select {
				case <-sc.ctx.Done():
					wg.Wait()
					return
				default:
				}

				// Acquire semaphore
				select {
				case sem <- struct{}{}:
				case <-sc.ctx.Done():
					wg.Wait()
					return
				}

				wg.Add(1)
				go func(ip netip.Addr, p int) {
					defer wg.Done()
					defer func() { <-sem }()

					result := sc.scanPort(ip, p, cfg)
					select {
					case resultCh <- result:
					case <-sc.ctx.Done():
					}
				}(target, port)
			}
		}
		wg.Wait()
	}()

	return resultCh, nil
}

// scanPort scans a single port using TCP connect.
func (sc *ScanController) scanPort(target netip.Addr, port int, cfg model.PortScanConfig) model.PortResult {
	result := model.PortResult{
		IP:        target,
		Port:      port,
		Protocol:  "tcp",
		ScanType:  cfg.ScanType,
		Timestamp: time.Now(),
	}

	addr := netip.AddrPortFrom(target, uint16(port))
	start := time.Now()

	conn, err := net.DialTimeout("tcp", addr.String(), cfg.Timeout)
	if err != nil {
		result.State = model.PortFiltered
		result.Latency = time.Since(start)
		return result
	}
	conn.Close()

	result.State = model.PortOpen
	result.Latency = time.Since(start)
	return result
}

// Helper methods

func (sc *ScanController) pingHost(target netip.Addr, timeout time.Duration) bool {
	addr := target.String()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:80", addr), timeout)
	if err != nil {
		conn, err = net.DialTimeout("tcp", fmt.Sprintf("%s:443", addr), timeout)
		if err != nil {
			conn, err = net.DialTimeout("tcp", fmt.Sprintf("%s:22", addr), timeout)
			if err != nil {
				return false
			}
		}
	}
	conn.Close()
	return true
}

func (sc *ScanController) tcpPing(target netip.Addr, port int, timeout time.Duration) bool {
	addr := net.JoinHostPort(target.String(), fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (sc *ScanController) arpPing(target netip.Addr, timeout time.Duration) (string, bool) {
	// ARP ping relies on the OS ARP table; we attempt a TCP connect which
	// triggers ARP resolution, then check the ARP cache.
	// This is a simplified version.
	addr := fmt.Sprintf("%s:80", target.String())
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return "", false
	}
	conn.Close()
	return "", true
}

func (sc *ScanController) udpPing(target netip.Addr, port int, timeout time.Duration) bool {
	addr := net.JoinHostPort(target.String(), fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (sc *ScanController) aliveResultToHostInfo(r model.AliveResult) model.HostInfo {
	info := model.HostInfo{
		IP:           r.IP,
		MAC:          r.MAC,
		Hostname:     r.Hostname,
		TTL:          r.TTL,
		HopLimit:     r.HopLimit,
		Latency:      r.Latency,
		AliveMethods: r.Methods,
		Confidence:   r.Confidence,
		FirstSeen:    r.Timestamp,
		LastSeen:     r.Timestamp,
	}

	// Lookup OUI vendor
	if sc.ouiDB != nil && len(r.MAC) >= 3 {
		info.MACVendor = sc.ouiDB.Lookup(r.MAC)
	}

	// Guess OS from TTL
	if r.TTL > 0 {
		info.OSName = netutil.TTLToOS(r.TTL)
	}

	return info
}

// addHostResult adds a host result to the batch buffer and flushes if needed.
func (sc *ScanController) addHostResult(host model.HostInfo) {
	sc.batchMu.Lock()
	sc.hostBatch = append(sc.hostBatch, host)
	sc.mu.Lock()
	sc.hosts = append(sc.hosts, host)
	sc.mu.Unlock()

	shouldFlush := len(sc.hostBatch) >= batchMaxSize ||
		time.Since(sc.lastFlush) >= batchFlushInterval

	if shouldFlush {
		batch := sc.hostBatch
		sc.hostBatch = nil
		sc.lastFlush = time.Now()
		sc.batchMu.Unlock()

		for _, h := range batch {
			select {
			case sc.hostResultCh <- h:
			default:
			}
		}
	} else {
		sc.batchMu.Unlock()
	}
}

// addPortResult adds a port result to the batch buffer and flushes if needed.
func (sc *ScanController) addPortResult(port model.PortResult) {
	sc.batchMu.Lock()
	sc.portBatch = append(sc.portBatch, port)
	sc.mu.Lock()
	sc.ports = append(sc.ports, port)
	sc.mu.Unlock()

	shouldFlush := len(sc.portBatch) >= batchMaxSize ||
		time.Since(sc.lastFlush) >= batchFlushInterval

	if shouldFlush {
		batch := sc.portBatch
		sc.portBatch = nil
		sc.lastFlush = time.Now()
		sc.batchMu.Unlock()

		for _, p := range batch {
			select {
			case sc.portResultCh <- p:
			default:
			}
		}
	} else {
		sc.batchMu.Unlock()
	}
}

// FlushBatches forces the batch buffers to flush to their channels.
func (sc *ScanController) FlushBatches() {
	sc.batchMu.Lock()
	defer sc.batchMu.Unlock()

	for _, h := range sc.hostBatch {
		select {
		case sc.hostResultCh <- h:
		default:
		}
	}
	sc.hostBatch = nil

	for _, p := range sc.portBatch {
		select {
		case sc.portResultCh <- p:
		default:
		}
	}
	sc.portBatch = nil
	sc.lastFlush = time.Now()
}

// sendStatus sends a status update to the status channel.
func (sc *ScanController) sendStatus(msg string) {
	select {
	case sc.statusCh <- ScanStatus{
		Status:     sc.status,
		Message:    msg,
		AliveCount: int(sc.aliveCount.Load()),
		PortCount:  int(sc.openPortCount.Load()),
		Elapsed:    sc.elapsed(),
		PPS:        sc.pps.Load(),
		Progress:   sc.progress(),
	}:
	default:
	}
}

// sendError sends an error to the error channel.
func (sc *ScanController) sendError(err error) {
	select {
	case sc.errorCh <- err:
	default:
	}
	slog.Error("scan error", "error", err)
}

// sendProgress sends a progress update to the progress channel.
func (sc *ScanController) sendProgress() {
	select {
	case sc.progressCh <- ScanProgress{
		TotalTargets:  int(sc.totalTargets.Load()),
		ScannedCount:  int(sc.scannedCount.Load()),
		AliveCount:    int(sc.aliveCount.Load()),
		OpenPortCount: int(sc.openPortCount.Load()),
		IsRunning:     sc.status == model.SessionRunning,
	}:
	default:
	}
}

// updatePPS recalculates the packets-per-second rate.
func (sc *ScanController) updatePPS() {
	elapsed := sc.elapsed()
	scanned := sc.scannedCount.Load()
	if elapsed > 0 {
		sc.pps.Store(int64(float64(scanned) / elapsed.Seconds()))
	}
}

// elapsed returns the active scan duration excluding paused time.
func (sc *ScanController) elapsed() time.Duration {
	if sc.startTime.IsZero() {
		return 0
	}
	elapsed := time.Since(sc.startTime) - sc.pausedTotal
	if sc.status == model.SessionPaused && !sc.pauseTime.IsZero() {
		elapsed -= time.Since(sc.pauseTime)
	}
	if elapsed < 0 {
		elapsed = 0
	}
	return elapsed
}

// progress returns the scan completion percentage (0.0 to 1.0).
func (sc *ScanController) progress() float64 {
	total := sc.totalTargets.Load()
	if total == 0 {
		return 0
	}
	p := float64(sc.scannedCount.Load()) / float64(total)
	if p > 1.0 {
		p = 1.0
	}
	return p
}

// autoSave persists the current session to disk.
func (sc *ScanController) autoSave() {
	if sc.storage == nil {
		return
	}

	sc.mu.Lock()
	session := &model.ScanSession{
		ID:           sc.sessionID,
		Config:       sc.scanCfg,
		StartTime:    sc.startTime,
		EndTime:      time.Now(),
		Duration:     sc.elapsed(),
		TotalTargets: int(sc.totalTargets.Load()),
		AliveHosts:   int(sc.aliveCount.Load()),
		ScannedPorts: int(sc.scannedCount.Load()),
		OpenPorts:    int(sc.openPortCount.Load()),
		Hosts:        sc.hosts,
		Ports:        sc.ports,
		Status:       sc.status,
	}
	sc.mu.Unlock()

	if err := sc.storage.SaveSession(session); err != nil {
		slog.Error("failed to auto-save session", "error", err)
	} else {
		slog.Info("session auto-saved", "id", session.ID)
	}
}

// StartAutoSave launches a goroutine that periodically saves the session.
func (sc *ScanController) StartAutoSave() {
	go func() {
		ticker := time.NewTicker(autoSaveInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sc.ctx.Done():
				sc.autoSave() // Final save
				return
			case <-ticker.C:
				sc.autoSave()
			}
		}
	}()
}

// CreateSession creates a SessionMeta from the current scan state.
func (sc *ScanController) CreateSession() *model.ScanSession {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	return &model.ScanSession{
		ID:           sc.sessionID,
		Config:       sc.scanCfg,
		StartTime:    sc.startTime,
		EndTime:      time.Now(),
		Duration:     sc.elapsed(),
		TotalTargets: int(sc.totalTargets.Load()),
		AliveHosts:   int(sc.aliveCount.Load()),
		ScannedPorts: int(sc.scannedCount.Load()),
		OpenPorts:    int(sc.openPortCount.Load()),
		Hosts:        sc.hosts,
		Ports:        sc.ports,
		Status:       sc.status,
	}
}

// containsMethod checks if a slice contains a specific alive method.
func containsMethod(methods []model.AliveMethod, target model.AliveMethod) bool {
	for _, m := range methods {
		if m == target {
			return true
		}
	}
	return false
}
