// Package portscan implements a comprehensive network port scanning engine
// supporting TCP, UDP, and SCTP scan techniques with adaptive rate control.
package portscan

import (
	"context"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"scantool/internal/model"
)

// RateController manages packet transmission rate with token-bucket limiting
// and adaptive adjustment based on packet loss feedback. It replaces simple
// fixed-rate limiting with a feedback loop that responds to network conditions.
type RateController struct {
	limiter *rate.Limiter

	// Adaptive control fields.
	mu             sync.Mutex
	currentPPS     int64
	minPPS         int64
	maxPPS         int64
	basePPS        int64
	adaptiveMode   bool
	warmupComplete bool

	// Packet loss tracking for adaptive control.
	lostPackets   int64
	sentPackets   int64
	windowSize    int64
	lastAdjustAt  time.Time
	adjustMinWait time.Duration

	// Real-time PPS tracking.
	recentCounts  []int64
	recentMu      sync.Mutex
	recentIdx     int
	recentBuckets int
	lastBucketTS  time.Time
	bucketDur     time.Duration
}

// RateMetrics exposes current rate control statistics for monitoring.
type RateMetrics struct {
	CurrentPPS int64   `json:"current_pps"`
	BurstLimit int     `json:"burst_limit"`
	LossRate   float64 `json:"loss_rate"`
	SentTotal  int64   `json:"sent_total"`
	LostTotal  int64   `json:"lost_total"`
	Adaptive   bool    `json:"adaptive"`
	WarmupDone bool    `json:"warmup_done"`
}

// NewRateController creates a rate controller with the given configuration.
// When adaptiveMode is true the controller dynamically adjusts PPS within
// the range [minPPS, maxPPS] based on measured packet loss.
func NewRateController(cfg model.PortScanConfig) *RateController {
	pps := int64(cfg.MaxPPS)
	if pps <= 0 {
		pps = 10000
	}

	burst := int(pps)
	if burst > 100000 {
		burst = 100000
	}
	if burst < 1 {
		burst = 1
	}

	rc := &RateController{
		limiter:       rate.NewLimiter(rate.Limit(pps), burst),
		currentPPS:    pps,
		minPPS:        max64(10, pps/20), // floor at 5% of max
		maxPPS:        pps,
		basePPS:       pps,
		adaptiveMode:  cfg.AdaptiveBackoff,
		windowSize:    200,
		adjustMinWait: 500 * time.Millisecond,
		lastAdjustAt:  time.Now(),
		recentBuckets: 10,
		bucketDur:     100 * time.Millisecond,
		lastBucketTS:  time.Now(),
		recentCounts:  make([]int64, 10),
	}

	return rc
}

// Wait blocks until a single packet transmission is permitted under the
// current rate limit. Returns an error if the context is cancelled.
func (rc *RateController) Wait(ctx context.Context) error {
	return rc.limiter.Wait(ctx)
}

// Allow reports whether a packet may be sent immediately without blocking.
func (rc *RateController) Allow() bool {
	return rc.limiter.Allow()
}

// AllowN reports whether n packets may be sent immediately.
func (rc *RateController) AllowN(n int) bool {
	return rc.limiter.AllowN(time.Now(), n)
}

// ReserveN returns a Reservation that allows the caller to wait for n events.
func (rc *RateController) ReserveN(n int) *rate.Reservation {
	return rc.limiter.ReserveN(time.Now(), n)
}

// RecordSent records that a single packet was sent. This feeds the real-time
// PPS tracking and the adaptive adjustment window.
func (rc *RateController) RecordSent() {
	atomic.AddInt64(&rc.sentPackets, 1)
	rc.recordRecent()
}

// RecordSentN records that n packets were sent.
func (rc *RateController) RecordSentN(n int64) {
	atomic.AddInt64(&rc.sentPackets, n)
	for i := int64(0); i < n; i++ {
		rc.recordRecent()
	}
}

// RecordLoss records that a single packet is considered lost (no response).
func (rc *RateController) RecordLoss() {
	atomic.AddInt64(&rc.lostPackets, 1)
	atomic.AddInt64(&rc.sentPackets, 1)
	rc.recordRecent()
	rc.maybeAdjust()
}

// RecordSuccess records a successful probe (response received). It resets
// the loss window since successful probes indicate healthy connectivity.
func (rc *RateController) RecordSuccess() {
	atomic.AddInt64(&rc.sentPackets, 1)
	rc.recordRecent()
	rc.maybeAdjust()
}

// maybeAdjust checks whether the adaptive window has accumulated enough
// samples and adjusts the PPS rate accordingly.
func (rc *RateController) maybeAdjust() {
	if !rc.adaptiveMode {
		return
	}

	rc.mu.Lock()
	defer rc.mu.Unlock()

	if time.Since(rc.lastAdjustAt) < rc.adjustMinWait {
		return
	}

	sent := atomic.LoadInt64(&rc.sentPackets)
	lost := atomic.LoadInt64(&rc.lostPackets)

	if sent < rc.windowSize {
		return
	}

	lossRate := float64(lost) / float64(sent)

	switch {
	case lossRate > 0.05:
		// Loss exceeds 5% — back off to 70% of current PPS.
		newPPS := max64(rc.minPPS, int64(float64(rc.currentPPS)*0.70))
		rc.setRateLocked(newPPS)
	case lossRate < 0.01 && rc.currentPPS < rc.maxPPS:
		// Loss below 1% — increase by 10%.
		newPPS := min64(rc.maxPPS, int64(float64(rc.currentPPS)*1.10)+1)
		rc.setRateLocked(newPPS)
	}

	// Reset window counters.
	atomic.StoreInt64(&rc.sentPackets, 0)
	atomic.StoreInt64(&rc.lostPackets, 0)
	rc.lastAdjustAt = time.Now()
	rc.warmupComplete = true
}

// setRateLocked updates the limiter's rate while holding rc.mu.
func (rc *RateController) setRateLocked(newPPS int64) {
	if newPPS == rc.currentPPS {
		return
	}
	rc.currentPPS = newPPS
	burst := int(newPPS)
	if burst < 1 {
		burst = 1
	}
	rc.limiter.SetLimit(rate.Limit(newPPS))
	rc.limiter.SetBurst(burst)
}

// SetRate directly sets the PPS rate, bypassing the adaptive logic.
func (rc *RateController) SetRate(pps int64) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	newPPS := clamp64(pps, rc.minPPS, rc.maxPPS)
	rc.setRateLocked(newPPS)
}

// CurrentPPS returns the current packet-per-second rate.
func (rc *RateController) CurrentPPS() int64 {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.currentPPS
}

// SetAdaptive enables or disables adaptive rate control.
func (rc *RateController) SetAdaptive(enabled bool) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.adaptiveMode = enabled
}

// Metrics returns a snapshot of the current rate control statistics.
func (rc *RateController) Metrics() RateMetrics {
	rc.mu.Lock()
	currentPPS := rc.currentPPS
	adaptive := rc.adaptiveMode
	warmupDone := rc.warmupComplete
	rc.mu.Unlock()

	sent := atomic.LoadInt64(&rc.sentPackets)
	lost := atomic.LoadInt64(&rc.lostPackets)

	var lossRate float64
	if sent > 0 {
		lossRate = float64(lost) / float64(sent)
	}

	return RateMetrics{
		CurrentPPS: currentPPS,
		BurstLimit: rc.limiter.Burst(),
		LossRate:   math.Round(lossRate*10000) / 10000,
		SentTotal:  sent,
		LostTotal:  lost,
		Adaptive:   adaptive,
		WarmupDone: warmupDone,
	}
}

// InstantPPS estimates the current packet-per-second rate based on recent
// buckets stored in the rolling window.
func (rc *RateController) InstantPPS() float64 {
	rc.recentMu.Lock()
	defer rc.recentMu.Unlock()

	var total int64
	for _, c := range rc.recentCounts {
		total += c
	}
	if total == 0 {
		return 0
	}
	windowSec := float64(rc.recentBuckets) * rc.bucketDur.Seconds()
	return float64(total) / windowSec
}

// recordRecent adds a sent packet to the current time bucket.
func (rc *RateController) recordRecent() {
	rc.recentMu.Lock()
	defer rc.recentMu.Unlock()

	now := time.Now()
	elapsed := now.Sub(rc.lastBucketTS)

	// Advance buckets based on elapsed time.
	if elapsed >= rc.bucketDur {
		steps := int(elapsed / rc.bucketDur)
		if steps > rc.recentBuckets {
			steps = rc.recentBuckets
		}
		for i := 0; i < steps; i++ {
			rc.recentIdx = (rc.recentIdx + 1) % rc.recentBuckets
			rc.recentCounts[rc.recentIdx] = 0
		}
		rc.lastBucketTS = now
	}
	rc.recentCounts[rc.recentIdx]++
}

// WaitWarmup blocks until the warmup phase completes or ctx is cancelled.
// During warmup a burst of packets is sent to assess network quality before
// the main scan begins.
func (rc *RateController) WaitWarmup(ctx context.Context) error {
	if rc.warmupComplete {
		return nil
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if rc.warmupComplete {
				return nil
			}
		}
	}
}

// Reset clears all counters and resets the rate to the base configuration.
func (rc *RateController) Reset() {
	rc.mu.Lock()
	defer rc.mu.Unlock()

	atomic.StoreInt64(&rc.sentPackets, 0)
	atomic.StoreInt64(&rc.lostPackets, 0)
	rc.setRateLocked(rc.basePPS)
	rc.warmupComplete = false

	rc.recentMu.Lock()
	for i := range rc.recentCounts {
		rc.recentCounts[i] = 0
	}
	rc.recentIdx = 0
	rc.recentMu.Unlock()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

func clamp64(v, lo, hi int64) int64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
