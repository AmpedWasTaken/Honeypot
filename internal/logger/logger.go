package logger

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"honeypot/internal/config"

	"github.com/sirupsen/logrus"
)

type Logger struct {
	*logrus.Logger
	config *config.LoggingConfig
}

type LogEntry struct {
	Timestamp time.Time              `json:"timestamp"`
	Level     string                 `json:"level"`
	Message   string                 `json:"message"`
	SessionID string                 `json:"session_id,omitempty"`
	ClientIP  string                 `json:"client_ip,omitempty"`
	Username  string                 `json:"username,omitempty"`
	Command   string                 `json:"command,omitempty"`
	FilePath  string                 `json:"file_path,omitempty"`
	FileSize  int64                  `json:"file_size,omitempty"`
	Operation string                 `json:"operation,omitempty"`
	Success   bool                   `json:"success"`
	Error     string                 `json:"error,omitempty"`
	Metadata  map[string]interface{} `json:"metadata,omitempty"`
}

func New(cfg *config.LoggingConfig) (*Logger, error) {
	logger := logrus.New()

	// Set log level
	level, err := logrus.ParseLevel(cfg.Level)
	if err != nil {
		return nil, fmt.Errorf("invalid log level: %v", err)
	}
	logger.SetLevel(level)

	// Set formatter
	if cfg.JSONFormat {
		logger.SetFormatter(&logrus.JSONFormatter{
			TimestampFormat: time.RFC3339,
		})
	} else {
		logger.SetFormatter(&logrus.TextFormatter{
			TimestampFormat: time.RFC3339,
			FullTimestamp:   true,
		})
	}

	// Set output
	if cfg.File != "" {
		// Ensure log directory exists
		if err := os.MkdirAll(filepath.Dir(cfg.File), 0755); err != nil {
			return nil, fmt.Errorf("failed to create log directory: %v", err)
		}

		file, err := os.OpenFile(cfg.File, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
		if err != nil {
			return nil, fmt.Errorf("failed to open log file: %v", err)
		}

		// Write to both file and stdout
		multiWriter := io.MultiWriter(os.Stdout, file)
		logger.SetOutput(multiWriter)
	}

	return &Logger{
		Logger: logger,
		config: cfg,
	}, nil
}

func (l *Logger) LogSession(sessionID, clientIP, username string, event string, success bool, metadata map[string]interface{}) {
	entry := LogEntry{
		Timestamp: time.Now(),
		Level:     "info",
		Message:   event,
		SessionID: sessionID,
		ClientIP:  clientIP,
		Username:  username,
		Success:   success,
		Metadata:  metadata,
	}

	l.logEntry(entry)
}

func (l *Logger) LogCommand(sessionID, clientIP, username, command string, success bool, metadata map[string]interface{}) {
	if !l.config.LogCommands {
		return
	}

	entry := LogEntry{
		Timestamp: time.Now(),
		Level:     "info",
		Message:   "Command executed",
		SessionID: sessionID,
		ClientIP:  clientIP,
		Username:  username,
		Command:   command,
		Success:   success,
		Metadata:  metadata,
	}

	l.logEntry(entry)
}

func (l *Logger) LogFileOperation(sessionID, clientIP, username, operation, filePath string, fileSize int64, success bool, err error) {
	if !l.config.LogFileOps {
		return
	}

	entry := LogEntry{
		Timestamp: time.Now(),
		Level:     "info",
		Message:   "File operation",
		SessionID: sessionID,
		ClientIP:  clientIP,
		Username:  username,
		Operation: operation,
		FilePath:  filePath,
		FileSize:  fileSize,
		Success:   success,
		Error:     getErrorString(err),
	}

	l.logEntry(entry)
}

func (l *Logger) LogNetworkActivity(sessionID, clientIP, username, activity string, success bool, metadata map[string]interface{}) {
	if !l.config.LogNetworkActivity {
		return
	}

	entry := LogEntry{
		Timestamp: time.Now(),
		Level:     "info",
		Message:   "Network activity",
		SessionID: sessionID,
		ClientIP:  clientIP,
		Username:  username,
		Operation: activity,
		Success:   success,
		Metadata:  metadata,
	}

	l.logEntry(entry)
}

func (l *Logger) LogAuthAttempt(sessionID, clientIP, username, authMethod string, success bool, err error) {
	entry := LogEntry{
		Timestamp: time.Now(),
		Level:     "warn",
		Message:   "Authentication attempt",
		SessionID: sessionID,
		ClientIP:  clientIP,
		Username:  username,
		Operation: authMethod,
		Success:   success,
		Error:     getErrorString(err),
	}

	l.logEntry(entry)
}

func (l *Logger) LogSecurityEvent(sessionID, clientIP, username, event string, severity string, metadata map[string]interface{}) {
	entry := LogEntry{
		Timestamp: time.Now(),
		Level:     severity,
		Message:   "Security event",
		SessionID: sessionID,
		ClientIP:  clientIP,
		Username:  username,
		Operation: event,
		Success:   false,
		Metadata:  metadata,
	}

	l.logEntry(entry)
}

func (l *Logger) logEntry(entry LogEntry) {
	if l.config.JSONFormat {
		jsonData, err := json.Marshal(entry)
		if err != nil {
			l.Error("Failed to marshal log entry: ", err)
			return
		}
		l.Info(string(jsonData))
	} else {
		// Format for human-readable logs
		fields := []string{
			fmt.Sprintf("timestamp=%s", entry.Timestamp.Format(time.RFC3339)),
			fmt.Sprintf("level=%s", entry.Level),
			fmt.Sprintf("message=%s", entry.Message),
		}

		if entry.SessionID != "" {
			fields = append(fields, fmt.Sprintf("session_id=%s", entry.SessionID))
		}
		if entry.ClientIP != "" {
			fields = append(fields, fmt.Sprintf("client_ip=%s", entry.ClientIP))
		}
		if entry.Username != "" {
			fields = append(fields, fmt.Sprintf("username=%s", entry.Username))
		}
		if entry.Command != "" {
			fields = append(fields, fmt.Sprintf("command=%s", entry.Command))
		}
		if entry.Operation != "" {
			fields = append(fields, fmt.Sprintf("operation=%s", entry.Operation))
		}
		if entry.FilePath != "" {
			fields = append(fields, fmt.Sprintf("file_path=%s", entry.FilePath))
		}
		if entry.FileSize > 0 {
			fields = append(fields, fmt.Sprintf("file_size=%d", entry.FileSize))
		}
		fields = append(fields, fmt.Sprintf("success=%t", entry.Success))
		if entry.Error != "" {
			fields = append(fields, fmt.Sprintf("error=%s", entry.Error))
		}

		l.Info(strings.Join(fields, " "))
	}
}

func getErrorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Add missing logger methods
func (l *Logger) Info(args ...interface{}) {
	l.Logger.Info(args...)
}

func (l *Logger) Error(args ...interface{}) {
	l.Logger.Error(args...)
}

func (l *Logger) Fatal(args ...interface{}) {
	l.Logger.Fatal(args...)
}

func (l *Logger) Warn(args ...interface{}) {
	l.Logger.Warn(args...)
}
