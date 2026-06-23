// Package portscan implements a comprehensive network port scanning engine
// supporting TCP, UDP, and SCTP scan techniques with adaptive rate control,
// worker pool concurrency, and automatic segment splitting for large target sets.
//
// The engine is designed around a producer-consumer model: targets are fed
// through a channel, and results are emitted on an output channel. The caller
// controls target production and result consumption independently.
//
// Basic usage:
//
//	results := portscan.ScanPorts(ctx, targetCh, ports, model.ScanTCPSYN, cfg)
//	for r := range results {
//	    fmt.Printf("%s:%d %s\n", r.IP, r.Port, r.State)
//	}
package portscan

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"scantool/internal/model"
)

// ---------------------------------------------------------------------------
// Scan orchestrator.
// ---------------------------------------------------------------------------

// ScanPorts executes a port scan against target IPs received from targetCh
// using the specified scan type and configuration. Results are emitted on
// the returned channel, which is closed when all scanning is complete.
//
// The function performs the following steps:
//  1. Resolve the scanner function for the given ScanType.
//  2. If warmup is enabled, send probe packets to assess network quality.
//  3. Segment large target sets (> SegmentThreshold IPs) into batches.
//  4. Launch a worker pool with semaphore-based concurrency control.
//  5. Each worker pairs IPs with ports and runs the scanner function.
//  6. Results are collected and emitted on the output channel.
//
// The caller MUST drain the output channel to avoid blocking workers.
func ScanPorts(ctx context.Context, targetCh <-chan netip.Addr, ports []int, scanType model.ScanType, cfg model.PortScanConfig) <-chan model.PortResult {
	resultCh := make(chan model.PortResult, cfg.ConcurrentPorts*2)
	if cfg.ConcurrentPorts <= 0 {
		cfg.ConcurrentPorts = 1000
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 1
	}
	if cfg.SegmentThreshold <= 0 {
		cfg.SegmentThreshold = 1000
	}
	if cfg.MaxPPS <= 0 {
		cfg.MaxPPS = 10000
	}

	// Copy and optionally randomize ports.
	scanPorts := make([]int, len(ports))
	copy(scanPorts, ports)
	if cfg.RandomizePorts {
		rand.Shuffle(len(scanPorts), func(i, j int) {
			scanPorts[i], scanPorts[j] = scanPorts[j], scanPorts[i]
		})
	}
	// Sort for locality (randomize + sort gives a balance of cache locality
	// and reduced network congestion from sequential scans).
	if !cfg.RandomizePorts {
		sort.Ints(scanPorts)
	}

	go func() {
		defer close(resultCh)

		// Create rate controller.
		rateCtrl := NewRateController(cfg)

		// Warmup phase: send probe packets to gauge network conditions
		// before starting the full scan.
		if cfg.EnableWarmup {
			runWarmup(ctx, scanType, cfg, rateCtrl)
		}

		// Collect targets into segments if needed.
		// For very large target sets, auto-split into segments to avoid
		// exhausting file descriptors and to improve progress granularity.
		segmentThreshold := cfg.SegmentThreshold
		if segmentThreshold <= 0 {
			segmentThreshold = 1000
		}

		// Use a semaphore channel for concurrency control.
		sem := make(chan struct{}, cfg.ConcurrentPorts)

		// Determine the scanner function.
		scanFunc, err := resolveScanner(scanType)
		if err != nil {
			slog.Error("portscan: cannot resolve scanner",
				"scan_type", scanType,
				"error", err,
			)
			return
		}

		// Collect all targets into segments.
		var allTargets []netip.Addr
		for t := range targetCh {
			allTargets = append(allTargets, t)
		}

		// If no targets, return empty.
		if len(allTargets) == 0 {
			return
		}

		// Split into segments.
		segments := splitTargets(allTargets, segmentThreshold)

		var wg sync.WaitGroup
		var scannedCount atomic.Int64

		for segIdx, segment := range segments {
			select {
			case <-ctx.Done():
				wg.Wait()
				return
			default:
			}

			slog.Debug("portscan: scanning segment",
				"segment", segIdx+1,
				"total_segments", len(segments),
				"hosts_in_segment", len(segment),
			)

			// Enqueue all (ip × port) pairs for this segment.
			for _, ip := range segment {
				for _, port := range scanPorts {
					select {
					case <-ctx.Done():
						wg.Wait()
						return
					default:
					}

					// Rate-limit before acquiring a worker slot.
					if err := rateCtrl.Wait(ctx); err != nil {
						wg.Wait()
						return
					}

					// Acquire semaphore slot.
					select {
					case sem <- struct{}{}:
					case <-ctx.Done():
						wg.Wait()
						return
					}

					wg.Add(1)
					ip := ip
					port := port

					go func() {
						defer wg.Done()
						defer func() { <-sem }()

						start := time.Now()
						result := scanSingle(ctx, scanFunc, ip, port, scanType, cfg, rateCtrl)
						latency := time.Since(start)

						result.Latency = latency
						scannedCount.Add(1)

						// Record result for adaptive control.
						switch result.State {
						case model.PortOpen:
							rateCtrl.RecordSuccess()
						case model.PortClosed:
							rateCtrl.RecordSuccess() // closed means we got a response
						case model.PortFiltered, model.PortOpenFiltered:
							rateCtrl.RecordLoss() // no response or ambiguous
						default:
							rateCtrl.RecordSent()
						}

						select {
						case resultCh <- result:
						case <-ctx.Done():
						}
					}()
				}
			}

			// Wait for segment to complete before starting next segment.
			wg.Wait()

			slog.Info("portscan: segment complete",
				"segment", segIdx+1,
				"total_segments", len(segments),
				"scanned", scannedCount.Load(),
			)
		}
	}()

	return resultCh
}

// ---------------------------------------------------------------------------
// Scanner resolution.
// ---------------------------------------------------------------------------

// resolveScanner returns the appropriate scan function for the given ScanType.
func resolveScanner(scanType model.ScanType) (scanFunc, error) {
	switch scanType {
	case model.ScanTCPConnect:
		return tcpConnectScanFunc, nil
	case model.ScanTCPSYN:
		return tcpSYNScanFunc, nil
	case model.ScanTCPACK:
		return tcpACKScanFunc, nil
	case model.ScanTCPNull:
		return tcpNullScanFunc, nil
	case model.ScanTCPFIN:
		return tcpFINScanFunc, nil
	case model.ScanTCPXmas:
		return tcpXmasScanFunc, nil
	case model.ScanTCPWindow:
		return tcpWindowScanFunc, nil
	case model.ScanTCPMaimon:
		return tcpMaimonScanFunc, nil
	case model.ScanUDP:
		return udpScanFunc, nil
	case model.ScanSCTPINIT:
		return sctpScanFunc, nil
	default:
		return nil, fmt.Errorf("unknown scan type: %s", scanType)
	}
}

// scanFunc is the unified function signature for all scan techniques.
// It scans a single IP:port pair and returns a PortResult.
type scanFunc func(ctx context.Context, ip netip.Addr, port int, timeout time.Duration, maxRetries int) model.PortResult

// Adapters that convert each scanner's specific signature to the unified scanFunc.

func tcpConnectScanFunc(ctx context.Context, ip netip.Addr, port int, timeout time.Duration, _ int) model.PortResult {
	return tcpConnectScan(ctx, ip, port, timeout)
}

func tcpSYNScanFunc(ctx context.Context, ip netip.Addr, port int, timeout time.Duration, _ int) model.PortResult {
	return tcpSYNScan(ctx, ip, port, timeout)
}

func tcpACKScanFunc(ctx context.Context, ip netip.Addr, port int, timeout time.Duration, _ int) model.PortResult {
	return tcpACKScan(ctx, ip, port, timeout)
}

func tcpNullScanFunc(ctx context.Context, ip netip.Addr, port int, timeout time.Duration, _ int) model.PortResult {
	return tcpNullScan(ctx, ip, port, timeout)
}

func tcpFINScanFunc(ctx context.Context, ip netip.Addr, port int, timeout time.Duration, _ int) model.PortResult {
	return tcpFINScan(ctx, ip, port, timeout)
}

func tcpXmasScanFunc(ctx context.Context, ip netip.Addr, port int, timeout time.Duration, _ int) model.PortResult {
	return tcpXmasScan(ctx, ip, port, timeout)
}

func tcpWindowScanFunc(ctx context.Context, ip netip.Addr, port int, timeout time.Duration, _ int) model.PortResult {
	return tcpWindowScan(ctx, ip, port, timeout)
}

func tcpMaimonScanFunc(ctx context.Context, ip netip.Addr, port int, timeout time.Duration, _ int) model.PortResult {
	return tcpMaimonScan(ctx, ip, port, timeout)
}

func udpScanFunc(ctx context.Context, ip netip.Addr, port int, timeout time.Duration, maxRetries int) model.PortResult {
	return udpScan(ctx, ip, port, timeout, maxRetries, false)
}

func sctpScanFunc(ctx context.Context, ip netip.Addr, port int, timeout time.Duration, maxRetries int) model.PortResult {
	return sctpScanner(ctx, ip, port, timeout, maxRetries)
}

// ---------------------------------------------------------------------------
// Single scan execution.
// ---------------------------------------------------------------------------

// scanSingle runs a single scan operation with per-attempt retry logic.
// It feeds the result through the rate controller for adaptive adjustment.
func scanSingle(
	ctx context.Context,
	fn scanFunc,
	ip netip.Addr,
	port int,
	scanType model.ScanType,
	cfg model.PortScanConfig,
	rateCtrl *RateController,
) model.PortResult {
	var bestResult model.PortResult

	attempts := cfg.MaxRetries + 1
	if attempts < 1 {
		attempts = 1
	}

	for attempt := 0; attempt < attempts; attempt++ {
		select {
		case <-ctx.Done():
			return model.PortResult{
				IP:        ip,
				Port:      port,
				Protocol:  protocolFromScanType(scanType),
				State:     model.PortFiltered,
				ScanType:  scanType,
				ExtraInfo: "cancelled",
				Timestamp: time.Now(),
			}
		default:
		}

		result := fn(ctx, ip, port, cfg.Timeout, cfg.MaxRetries)

		// Track best result: prefer definitive states.
		if isMoreDefinitive(result.State, bestResult.State) {
			bestResult = result
		} else if bestResult.State == "" && result.State != "" {
			bestResult = result
		}

		// If we got a definitive result, stop retrying.
		if result.State == model.PortOpen || result.State == model.PortClosed {
			return result
		}

		// Small delay between retries to avoid overwhelming the target.
		if attempt < attempts-1 {
			select {
			case <-ctx.Done():
				return bestResult
			case <-time.After(time.Duration(25+rand.Intn(75)) * time.Millisecond):
			}
		}
	}

	return bestResult
}

// isMoreDefinitive reports whether 'a' is a more definitive port state than 'b'.
// Open and Closed are equally definitive and more so than ambiguous states.
func isMoreDefinitive(a, b model.PortState) bool {
	if b == "" {
		return true
	}
	order := map[model.PortState]int{
		model.PortOpen:         4,
		model.PortClosed:       4,
		model.PortUnfiltered:   3,
		model.PortOpenFiltered: 2,
		model.PortFiltered:     1,
		"":                     0,
	}
	return order[a] > order[b]
}

// protocolFromScanType returns "tcp", "udp", or "sctp" based on the scan type.
func protocolFromScanType(st model.ScanType) string {
	switch st {
	case model.ScanUDP:
		return "udp"
	case model.ScanSCTPINIT:
		return "sctp"
	default:
		return "tcp"
	}
}

// ---------------------------------------------------------------------------
// Warmup phase.
// ---------------------------------------------------------------------------

// warmupProbeCount is the number of probe packets sent during the warmup phase.
const warmupProbeCount = 20

// runWarmup sends a small number of probes before the main scan to assess
// network quality and allow the adaptive rate controller to find a stable
// operating point. The warmup targets a few common ports on well-known
// public IPs to avoid biasing results against the actual targets.
func runWarmup(ctx context.Context, scanType model.ScanType, cfg model.PortScanConfig, rateCtrl *RateController) {
	// Use well-known public DNS servers as warmup targets.
	// These are chosen for high availability and global reachability.
	warmupTargets := []netip.Addr{
		netip.MustParseAddr("8.8.8.8"),       // Google DNS
		netip.MustParseAddr("8.8.4.4"),       // Google DNS
		netip.MustParseAddr("1.1.1.1"),       // Cloudflare DNS
		netip.MustParseAddr("208.67.222.222"), // OpenDNS
		netip.MustParseAddr("9.9.9.9"),       // Quad9
	}

	// Warmup ports: well-known services that are almost always open.
	warmupPorts := []int{53, 443, 80, 22}

	slog.Debug("portscan: starting warmup phase",
		"probe_count", warmupProbeCount,
	)

	var wg sync.WaitGroup
	scanFn, err := resolveScanner(scanType)
	if err != nil {
		slog.Warn("portscan: warmup skipped, cannot resolve scanner", "error", err)
		return
	}

	// Use a shorter timeout for warmup.
	warmupTimeout := cfg.Timeout / 2
	if warmupTimeout < 500*time.Millisecond {
		warmupTimeout = 500 * time.Millisecond
	}

	sent := 0
	for sent < warmupProbeCount {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		default:
		}

		ip := warmupTargets[sent%len(warmupTargets)]
		port := warmupPorts[sent%len(warmupPorts)]

		if err := rateCtrl.Wait(ctx); err != nil {
			wg.Wait()
			return
		}

		wg.Add(1)
		sent++

		go func(ipAddr netip.Addr, p int) {
			defer wg.Done()
			result := scanFn(ctx, ipAddr, p, warmupTimeout, 0)

			switch result.State {
			case model.PortOpen, model.PortClosed:
				rateCtrl.RecordSuccess()
			default:
				rateCtrl.RecordLoss()
			}
		}(ip, port)
	}

	wg.Wait()

	// Mark warmup as complete.
	rateCtrl.warmupComplete = true

	metrics := rateCtrl.Metrics()
	slog.Debug("portscan: warmup complete",
		"current_pps", metrics.CurrentPPS,
		"loss_rate", metrics.LossRate,
	)
}

// ---------------------------------------------------------------------------
// Segment splitting.
// ---------------------------------------------------------------------------

// splitTargets divides a large target list into segments of at most maxSize
// IPs each. This prevents exhausting file descriptors and allows progress
// reporting at segment boundaries.
func splitTargets(targets []netip.Addr, maxSize int) [][]netip.Addr {
	if maxSize <= 0 {
		maxSize = 1000
	}
	if len(targets) <= maxSize {
		return [][]netip.Addr{targets}
	}

	segments := make([][]netip.Addr, 0, (len(targets)+maxSize-1)/maxSize)
	for i := 0; i < len(targets); i += maxSize {
		end := i + maxSize
		if end > len(targets) {
			end = len(targets)
		}
		segment := make([]netip.Addr, end-i)
		copy(segment, targets[i:end])
		segments = append(segments, segment)
	}
	return segments
}

// ---------------------------------------------------------------------------
// Collect helper.
// ---------------------------------------------------------------------------

// Collect reads all results from a result channel into a slice, closing
// the channel's producer when ctx is done. Returns the collected results
// and any context error.
func Collect(ctx context.Context, ch <-chan model.PortResult) ([]model.PortResult, error) {
	var results []model.PortResult
	for {
		select {
		case <-ctx.Done():
			return results, ctx.Err()
		case r, ok := <-ch:
			if !ok {
				return results, nil
			}
			results = append(results, r)
		}
	}
}
