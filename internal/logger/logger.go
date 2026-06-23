// Package logger provides structured logging functionality using Go's log/slog
// with support for log levels, file rotation, and configurable output destinations.
package logger

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"scantool/internal/model"
)

// Logger wraps slog.Logger with additional functionality for scan logging.
type Logger struct {
	*slog.Logger
	mu       sync.Mutex
	cfg      model.LogConfig
	logFile  *os.File
	logDir   string
	listeners []LogListener
}

// LogListener receives log entries for display in the GUI log panel.
type LogListener interface {
	OnLogEntry(entry LogEntry)
}

// LogEntry represents a single structured log entry for GUI display.
type LogEntry struct {
	Time    time.Time      `json:"time"`
	Level   model.LogLevel `json:"level"`
	Message string         `json:"message"`
	Attrs   map[string]string `json:"attrs,omitempty"`
}

// LogEntryFunc is a function type that implements LogListener.
type LogEntryFunc func(entry LogEntry)

// OnLogEntry calls the function itself.
func (f LogEntryFunc) OnLogEntry(entry LogEntry) {
	f(entry)
}

// New creates a new Logger with the given configuration.
func New(cfg model.LogConfig, dataDir string) (*Logger, error) {
	l := &Logger{
		cfg:    cfg,
		logDir: dataDir,
	}

	var writers []io.Writer

	switch strings.ToLower(cfg.Output) {
	case "file", "both":
		if cfg.FilePath != "" {
			l.logDir = filepath.Dir(cfg.FilePath)
		}
		if err := os.MkdirAll(l.logDir, 0700); err != nil {
			return nil, fmt.Errorf("create log directory: %w", err)
		}
		logPath := cfg.FilePath
		if logPath == "" {
			logPath = filepath.Join(l.logDir, "scantool.log")
		}
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return nil, fmt.Errorf("open log file: %w", err)
		}
		l.logFile = f
		writers = append(writers, f)
	}

	if cfg.Output != "file" {
		writers = append(writers, os.Stderr)
	}

	var w io.Writer
	switch len(writers) {
	case 0:
		w = io.Discard
	case 1:
		w = writers[0]
	default:
		w = io.MultiWriter(writers...)
	}

	var level slog.Level
	switch cfg.Level {
	case model.LogDebug:
		level = slog.LevelDebug
	case model.LogInfo:
		level = slog.LevelInfo
	case model.LogWarn:
		level = slog.LevelWarn
	case model.LogError:
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}

	handler := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})
	l.Logger = slog.New(handler)

	return l, nil
}

// NewDefault creates a logger with default configuration.
func NewDefault() *Logger {
	l := &Logger{cfg: model.DefaultLogConfig()}
	handler := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})
	l.Logger = slog.New(handler)
	return l
}

// AddListener registers a LogListener that receives log entries for GUI display.
func (l *Logger) AddListener(listener LogListener) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.listeners = append(l.listeners, listener)
}

// RemoveListener unregisters a previously registered LogListener.
func (l *Logger) RemoveListener(listener LogListener) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, lst := range l.listeners {
		if lst == listener {
			l.listeners = append(l.listeners[:i], l.listeners[i+1:]...)
			return
		}
	}
}

// LogWithGUI logs a message at the given level and notifies GUI listeners.
func (l *Logger) LogWithGUI(level model.LogLevel, msg string, attrs ...slog.Attr) {
	entry := LogEntry{
		Time:    time.Now(),
		Level:   level,
		Message: msg,
		Attrs:   make(map[string]string),
	}
	for _, a := range attrs {
		entry.Attrs[a.Key] = a.Value.String()
	}

	l.mu.Lock()
	listeners := make([]LogListener, len(l.listeners))
	copy(listeners, l.listeners)
	l.mu.Unlock()

	for _, lst := range listeners {
		lst.OnLogEntry(entry)
	}

	var args []any
	for _, a := range attrs {
		args = append(args, a)
	}
	switch level {
	case model.LogDebug:
		l.Debug(msg, args...)
	case model.LogInfo:
		l.Info(msg, args...)
	case model.LogWarn:
		l.Warn(msg, args...)
	case model.LogError:
		l.Error(msg, args...)
	}
}

// Close flushes and closes the log file if one is open.
func (l *Logger) Close() error {
	if l.logFile != nil {
		return l.logFile.Close()
	}
	return nil
}

// RotateLogIfNeeded checks log file size and rotates if it exceeds the limit.
func (l *Logger) RotateLogIfNeeded() error {
	if l.logFile == nil {
		return nil
	}
	stat, err := l.logFile.Stat()
	if err != nil {
		return err
	}
	maxBytes := int64(l.cfg.MaxSizeMB) * 1024 * 1024
	if stat.Size() < maxBytes {
		return nil
	}
	l.logFile.Close()

	logPath := l.cfg.FilePath
	if logPath == "" {
		logPath = filepath.Join(l.logDir, "scantool.log")
	}
	rotated := logPath + "." + time.Now().Format("20060102_150405")
	if err := os.Rename(logPath, rotated); err != nil {
		return fmt.Errorf("rotate log: %w", err)
	}

	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("reopen log: %w", err)
	}
	l.logFile = f

	// Clean old logs
	l.cleanOldLogs()
	return nil
}

func (l *Logger) cleanOldLogs() {
	dir := l.logDir
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().AddDate(0, 0, -l.cfg.MaxAgeDays)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), "scantool.log.") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			os.Remove(filepath.Join(dir, entry.Name()))
		}
	}
}
