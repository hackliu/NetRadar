// Package scheduler provides a cron-based scheduling engine for recurring
// network scans. It parses standard 5-field cron expressions, maintains a
// ticker to fire tasks on schedule, executes scans in background goroutines,
// and supports auto-save, notifications, idle detection, and missed-task
// recovery.
package scheduler

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"scantool/internal/config"
	"scantool/internal/logger"
	"scantool/internal/model"
)

// NotificationCallback is invoked when a scheduled scan finishes.
// The callback receives the task name, alive host count, and open port count.
type NotificationCallback func(taskName string, aliveHosts, openPorts int, duration time.Duration)

// IdleChecker is an optional function that returns true when the system
// is considered idle (no user activity for the configured threshold).
type IdleChecker func(idleThreshold time.Duration) bool

// Scheduler manages recurring scan tasks using cron expressions.
type Scheduler struct {
	tasks  map[string]*model.ScheduledTask
	cfgMgr *config.Manager
	scanCtrl interface {
		StartScan(cfg model.ScanConfig) error
		StopScan() error
	}
	log    *logger.Logger
	mu     sync.RWMutex
	stopCh chan struct{}

	// Optional callbacks
	onComplete NotificationCallback
	idleCheck  IdleChecker

	// Configuration
	checkIdle       bool
	idleThreshold   time.Duration
	missedTaskMode  string // "run" or "skip"
	tickerInterval  time.Duration

	// Data directory for persistence
	dataDir string
}

// NewScheduler creates a new scheduler.
func NewScheduler(cfgMgr *config.Manager, log *logger.Logger, scanCtrl interface {
	StartScan(cfg model.ScanConfig) error
	StopScan() error
}) *Scheduler {
	return &Scheduler{
		tasks:          make(map[string]*model.ScheduledTask),
		cfgMgr:         cfgMgr,
		scanCtrl:       scanCtrl,
		log:            log,
		stopCh:         make(chan struct{}),
		checkIdle:      false,
		idleThreshold:  5 * time.Minute,
		missedTaskMode: "run",
		tickerInterval: 30 * time.Second,
		dataDir:        cfgMgr.DataDir(),
	}
}

// SetNotificationCallback registers a function to be called when a scheduled
// scan completes. Set to nil to disable notifications.
func (s *Scheduler) SetNotificationCallback(cb NotificationCallback) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onComplete = cb
}

// SetIdleChecker registers a platform-specific idle detection function.
// Set to nil to disable idle checking.
func (s *Scheduler) SetIdleChecker(checker IdleChecker) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.idleCheck = checker
}

// SetIdleChecking enables or disables system idle checking before running
// scheduled tasks. When enabled and an IdleChecker is registered, tasks
// will only fire if the system has been idle for at least idleThreshold.
func (s *Scheduler) SetIdleChecking(enabled bool, threshold time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checkIdle = enabled
	if threshold > 0 {
		s.idleThreshold = threshold
	}
}

// SetMissedTaskMode controls behavior when a scheduled task's fire time
// was missed (e.g., system was off or scheduler was stopped).
// Mode "run" runs the task immediately; mode "skip" ignores missed fires.
func (s *Scheduler) SetMissedTaskMode(mode string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if mode == "run" || mode == "skip" {
		s.missedTaskMode = mode
	}
}

// SetTickerInterval sets the interval at which the scheduler checks for
// tasks that need to fire. Default is 30 seconds. Must be at least 1 second.
func (s *Scheduler) SetTickerInterval(interval time.Duration) {
	if interval < time.Second {
		interval = time.Second
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tickerInterval = interval
}

// AddTask adds or updates a scheduled scan task. If a task with the same ID
// already exists it is replaced. The NextRun time is computed from the cron
// expression.
func (s *Scheduler) AddTask(task *model.ScheduledTask) error {
	if task.ID == "" {
		return fmt.Errorf("task ID cannot be empty")
	}
	if task.Name == "" {
		return fmt.Errorf("task name cannot be empty")
	}
	if task.CronExpr == "" {
		return fmt.Errorf("cron expression cannot be empty")
	}

	// Validate the cron expression
	next, err := nextCronTime(task.CronExpr, time.Now())
	if err != nil {
		return fmt.Errorf("invalid cron expression %q: %w", task.CronExpr, err)
	}
	task.NextRun = next
	if task.CreatedAt.IsZero() {
		task.CreatedAt = time.Now()
	}

	s.mu.Lock()
	s.tasks[task.ID] = task
	s.mu.Unlock()

	s.log.Info("scheduler task added", "id", task.ID, "name", task.Name, "next_run", task.NextRun.Format(time.RFC3339))
	return nil
}

// RemoveTask removes a scheduled task by ID.
func (s *Scheduler) RemoveTask(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.tasks[id]; !exists {
		return fmt.Errorf("task %q not found", id)
	}
	delete(s.tasks, id)
	s.log.Info("scheduler task removed", "id", id)
	return nil
}

// ListTasks returns all scheduled tasks. The returned slice is a copy;
// modifying it does not affect the scheduler.
func (s *Scheduler) ListTasks() []*model.ScheduledTask {
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make([]*model.ScheduledTask, 0, len(s.tasks))
	for _, t := range s.tasks {
		copyTask := *t
		// Deep copy the config targets
		copyTask.Config.Targets = make([]string, len(t.Config.Targets))
		copy(copyTask.Config.Targets, t.Config.Targets)
		copyTask.Config.ExcludeTargets = make([]string, len(t.Config.ExcludeTargets))
		copy(copyTask.Config.ExcludeTargets, t.Config.ExcludeTargets)
		result = append(result, &copyTask)
	}
	return result
}

// EnableTask enables or disables a task. Disabled tasks do not fire but
// their NextRun is still updated to avoid burst fires on re-enable.
func (s *Scheduler) EnableTask(id string, enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	task, exists := s.tasks[id]
	if !exists {
		return fmt.Errorf("task %q not found", id)
	}
	task.Enabled = enabled
	if enabled {
		// Recompute next run from now to avoid immediate stale fire
		next, err := nextCronTime(task.CronExpr, time.Now())
		if err == nil {
			task.NextRun = next
		}
	}
	s.log.Info("scheduler task toggled", "id", id, "enabled", enabled)
	return nil
}

// RunNow triggers a task immediately regardless of its schedule.
// The task's NextRun is updated to the next cron time after the immediate
// run. If the task is not found or not enabled, it still runs.
func (s *Scheduler) RunNow(id string) error {
	s.mu.RLock()
	task, exists := s.tasks[id]
	s.mu.RUnlock()

	if !exists {
		return fmt.Errorf("task %q not found", id)
	}

	s.log.Info("scheduler running task now", "id", id, "name", task.Name)
	go s.executeTask(task)
	return nil
}

// Start begins the scheduler loop. It runs in a background goroutine and
// periodically checks for tasks that need to fire.
func (s *Scheduler) Start() {
	s.log.Info("scheduler started", "interval", s.tickerInterval.String())

	go func() {
		ticker := time.NewTicker(s.tickerInterval)
		defer ticker.Stop()

		// On start, check for missed tasks
		s.handleMissedTasks()

		for {
			select {
			case <-s.stopCh:
				s.log.Info("scheduler stopped")
				return
			case <-ticker.C:
				s.checkAndFire()
			}
		}
	}()
}

// Stop stops the scheduler. Running tasks are allowed to complete, but
// no new tasks will be fired.
func (s *Scheduler) Stop() {
	select {
	case <-s.stopCh:
		// Already stopped
	default:
		close(s.stopCh)
	}
}

// IsRunning reports whether the scheduler loop is active.
func (s *Scheduler) IsRunning() bool {
	select {
	case <-s.stopCh:
		return false
	default:
		return true
	}
}

// Save persists all scheduled tasks to a JSON file at the given path.
func (s *Scheduler) Save(path string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()

	tasks := make([]*model.ScheduledTask, 0, len(s.tasks))
	for _, t := range s.tasks {
		tasks = append(tasks, t)
	}

	data, err := json.MarshalIndent(tasks, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal tasks: %w", err)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create schedule directory: %w", err)
	}

	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("write tasks: %w", err)
	}

	s.log.Info("scheduler tasks saved", "path", path, "count", len(tasks))
	return nil
}

// Load loads scheduled tasks from a JSON file at the given path.
// Existing tasks are replaced.
func (s *Scheduler) Load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // Nothing to load
		}
		return fmt.Errorf("read tasks: %w", err)
	}

	var tasks []*model.ScheduledTask
	if err := json.Unmarshal(data, &tasks); err != nil {
		return fmt.Errorf("parse tasks: %w", err)
	}

	s.mu.Lock()
	// Clear existing and populate
	s.tasks = make(map[string]*model.ScheduledTask)
	for _, t := range tasks {
		// Recompute next run time
		next, err := nextCronTime(t.CronExpr, time.Now())
		if err != nil {
			s.log.Warn("invalid cron expression for loaded task", "id", t.ID, "cron", t.CronExpr, "error", err)
			next = time.Now().Add(24 * time.Hour) // Default to tomorrow
		}
		t.NextRun = next
		s.tasks[t.ID] = t
	}
	s.mu.Unlock()

	s.log.Info("scheduler tasks loaded", "path", path, "count", len(tasks))
	return nil
}

// DefaultSavePath returns the default path for the schedules JSON file
// inside the data directory.
func (s *Scheduler) DefaultSavePath() string {
	return filepath.Join(s.dataDir, "schedules.json")
}

// checkAndFire iterates all enabled tasks and fires those whose NextRun
// has passed.
func (s *Scheduler) checkAndFire() {
	s.mu.Lock()
	now := time.Now()
	var toFire []*model.ScheduledTask

	for _, task := range s.tasks {
		if !task.Enabled {
			continue
		}
		if !now.Before(task.NextRun) {
			// Task is due
			toFire = append(toFire, task)
			// Compute the next run time after this fire
			next, err := nextCronTime(task.CronExpr, now)
			if err != nil {
				s.log.Warn("failed to compute next cron time", "id", task.ID, "error", err)
				next = now.Add(24 * time.Hour)
			}
			task.NextRun = next
		}
	}
	s.mu.Unlock()

	for _, task := range toFire {
		s.log.Info("scheduler firing task", "id", task.ID, "name", task.Name)
		go s.executeTask(task)
	}
}

// handleMissedTasks checks for tasks that were missed while the scheduler
// was not running, and either runs them or skips them based on configuration.
func (s *Scheduler) handleMissedTasks() {
	s.mu.RLock()
	mode := s.missedTaskMode
	tasks := make([]*model.ScheduledTask, 0, len(s.tasks))
	for _, t := range s.tasks {
		if t.Enabled {
			tasks = append(tasks, t)
		}
	}
	s.mu.RUnlock()

	if mode == "skip" || len(tasks) == 0 {
		// Just update next run times without firing
		s.mu.Lock()
		now := time.Now()
		for _, t := range s.tasks {
			if !t.Enabled {
				continue
			}
			if !now.Before(t.NextRun) {
				next, err := nextCronTime(t.CronExpr, now)
				if err == nil {
					t.NextRun = next
				}
			}
		}
		s.mu.Unlock()
		return
	}

	// Mode "run": fire missed tasks
	now := time.Now()
	var missed []*model.ScheduledTask
	s.mu.Lock()
	for _, t := range s.tasks {
		if !t.Enabled {
			continue
		}
		if !now.Before(t.NextRun) {
			missed = append(missed, t)
			next, err := nextCronTime(t.CronExpr, now)
			if err == nil {
				t.NextRun = next
			}
		}
	}
	s.mu.Unlock()

	for _, task := range missed {
		s.log.Info("scheduler running missed task", "id", task.ID, "name", task.Name)
		go s.executeTask(task)
	}
}

// executeTask runs a single scheduled task's scan configuration.
func (s *Scheduler) executeTask(task *model.ScheduledTask) {
	// Check system idle if configured
	s.mu.RLock()
	checkIdle := s.checkIdle
	idleCheckFn := s.idleCheck
	idleThreshold := s.idleThreshold
	s.mu.RUnlock()

	if checkIdle && idleCheckFn != nil {
		if !idleCheckFn(idleThreshold) {
			s.log.Info("scheduler skipping task due to system activity", "id", task.ID, "name", task.Name)
			return
		}
	}

	s.log.Info("scheduler executing task", "id", task.ID, "name", task.Name, "targets", task.Config.Targets)

	start := time.Now()
	err := s.scanCtrl.StartScan(task.Config)
	if err != nil {
		s.log.Error("scheduled scan failed to start", "task", task.Name, "error", err)
		return
	}

	s.mu.Lock()
	task.LastRun = start
	s.mu.Unlock()

	duration := time.Since(start)
	s.log.Info("scheduled scan completed", "task", task.Name, "duration", duration.String())

	// Auto-save if configured
	if task.AutoSave {
		savePath := s.DefaultSavePath()
		if err := s.Save(savePath); err != nil {
			s.log.Warn("failed to auto-save schedules", "error", err)
		}
	}

	// Notify on completion
	s.mu.RLock()
	cb := s.onComplete
	s.mu.RUnlock()
	if task.NotifyOnComplete && cb != nil {
		cb(task.Name, 0, 0, duration)
	}
}

// ---- Cron expression parser ----

// cronField represents a parsed cron field with expanded values.
type cronField struct {
	values map[int]bool
}

// parseCronField parses a single cron field (minute, hour, dom, month, dow).
// Supports:
//   - "*" (every value)
//   - "5" (specific value)
//   - "1-5" (range inclusive)
//   - "1,3,5" (list)
//   - "*/5" or "1-10/2" (step)
func parseCronField(field string, min, max int) (*cronField, error) {
	cf := &cronField{values: make(map[int]bool)}

	if field == "*" {
		for i := min; i <= max; i++ {
			cf.values[i] = true
		}
		return cf, nil
	}

	// Split by comma for lists
	parts := strings.Split(field, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)

		// Check for step syntax
		var step int
		var base string
		if idx := strings.Index(part, "/"); idx >= 0 {
			base = strings.TrimSpace(part[:idx])
			var err error
			step, err = strconv.Atoi(strings.TrimSpace(part[idx+1:]))
			if err != nil {
				return nil, fmt.Errorf("invalid step value in %q", part)
			}
			if step <= 0 {
				return nil, fmt.Errorf("step must be positive in %q", part)
			}
		} else {
			base = part
			step = 1
		}

		// Parse the base (either a range or a single value)
		if base == "*" || base == "" {
			for i := min; i <= max; i += step {
				cf.values[i] = true
			}
		} else if idx := strings.Index(base, "-"); idx >= 0 {
			// Range: start-end
			startStr := strings.TrimSpace(base[:idx])
			endStr := strings.TrimSpace(base[idx+1:])
			start, err := strconv.Atoi(startStr)
			if err != nil {
				return nil, fmt.Errorf("invalid range start in %q", base)
			}
			end, err := strconv.Atoi(endStr)
			if err != nil {
				return nil, fmt.Errorf("invalid range end in %q", base)
			}
			if start < min || end > max || start > end {
				return nil, fmt.Errorf("range %d-%d out of bounds [%d,%d]", start, end, min, max)
			}
			for i := start; i <= end; i += step {
				cf.values[i] = true
			}
		} else {
			// Single value
			val, err := strconv.Atoi(base)
			if err != nil {
				return nil, fmt.Errorf("invalid cron value %q", base)
			}
			if val < min || val > max {
				return nil, fmt.Errorf("value %d out of bounds [%d,%d]", val, min, max)
			}
			cf.values[val] = true
		}
	}

	return cf, nil
}

// matches checks if the given value is in the parsed cron field.
func (cf *cronField) matches(val int) bool {
	return cf.values[val]
}

// nextCronTime computes the next time after 'after' that matches the given
// 5-field cron expression (minute hour dom month dow).
func nextCronTime(expr string, after time.Time) (time.Time, error) {
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return time.Time{}, fmt.Errorf("cron expression must have 5 fields, got %d", len(fields))
	}

	minField, err := parseCronField(fields[0], 0, 59)
	if err != nil {
		return time.Time{}, fmt.Errorf("minute field: %w", err)
	}
	hourField, err := parseCronField(fields[1], 0, 23)
	if err != nil {
		return time.Time{}, fmt.Errorf("hour field: %w", err)
	}
	domField, err := parseCronField(fields[2], 1, 31)
	if err != nil {
		return time.Time{}, fmt.Errorf("day-of-month field: %w", err)
	}
	monthField, err := parseCronField(fields[3], 1, 12)
	if err != nil {
		return time.Time{}, fmt.Errorf("month field: %w", err)
	}
	dowField, err := parseCronField(fields[4], 0, 7) // 0 and 7 both represent Sunday
	if err != nil {
		return time.Time{}, fmt.Errorf("day-of-week field: %w", err)
	}

	// Normalize: if dow includes 7, also include 0
	if dowField.matches(7) {
		dowField.values[0] = true
	}

	// Start searching from the next minute
	candidate := after.Truncate(time.Minute).Add(time.Minute)

	// Search up to 10 years ahead to avoid infinite loop
	deadline := after.AddDate(10, 0, 0)
	for candidate.Before(deadline) {
		month := int(candidate.Month())
		dom := candidate.Day()
		dow := int(candidate.Weekday()) // Sunday = 0
		hour := candidate.Hour()
		minute := candidate.Minute()

		if monthField.matches(month) &&
			minField.matches(minute) &&
			hourField.matches(hour) {
			// Day-of-week and day-of-month are OR'd in standard cron
			domMatch := domField.matches(dom)
			dowMatch := dowField.matches(dow)

			// Check if both dom and dow are restricted (not "*")
			// In standard cron, if both are specified (non-*), they are OR'd
			// We need to check if the fields were "*" in the original expression
			domIsStar := strings.TrimSpace(fields[2]) == "*"
			dowIsStar := strings.TrimSpace(fields[4]) == "*"

			if domIsStar && dowIsStar {
				// Both unrestricted, always match
				return candidate, nil
			} else if !domIsStar && !dowIsStar {
				// Both restricted: OR logic
				if domMatch || dowMatch {
					return candidate, nil
				}
			} else if !domIsStar {
				// Only dom restricted
				if domMatch {
					return candidate, nil
				}
			} else {
				// Only dow restricted
				if dowMatch {
					return candidate, nil
				}
			}
		}

		candidate = candidate.Add(time.Minute)
	}

	return time.Time{}, fmt.Errorf("no matching time within 10 years for expression %q", expr)
}
