package logger

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"honeypot/internal/config"
)

// LoggerInterface defines the common interface for all loggers
type LoggerInterface interface {
	LogSession(sessionID, clientIP, username string, event string, success bool, metadata map[string]interface{})
	LogCommand(sessionID, clientIP, username, command string, success bool, metadata map[string]interface{})
	LogFileOperation(sessionID, clientIP, username, operation, filePath string, fileSize int64, success bool, err error)
	LogAuthAttempt(sessionID, clientIP, username, authMethod string, success bool, err error)
	LogSecurityEvent(sessionID, clientIP, username, event, severity string, metadata map[string]interface{})
	Info(args ...interface{})
	Error(args ...interface{})
	Fatal(args ...interface{})
	Warn(args ...interface{})
}

type EnhancedLogger struct {
	config       *config.LoggingConfig
	authFile     *os.File
	commandFile  *os.File
	fileFile     *os.File
	sessionFile  *os.File
	securityFile *os.File
	mutex        sync.RWMutex
}

func NewEnhancedLogger(cfg *config.LoggingConfig) (*EnhancedLogger, error) {
	// Create logs directory
	if err := os.MkdirAll("logs", 0755); err != nil {
		return nil, fmt.Errorf("failed to create logs directory: %v", err)
	}

	logger := &EnhancedLogger{
		config: cfg,
	}

	// Open log files
	var err error
	logger.authFile, err = os.OpenFile(cfg.AuthLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		return nil, fmt.Errorf("failed to open auth log: %v", err)
	}

	logger.commandFile, err = os.OpenFile(cfg.CommandLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		return nil, fmt.Errorf("failed to open command log: %v", err)
	}

	logger.fileFile, err = os.OpenFile(cfg.FileLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		return nil, fmt.Errorf("failed to open file log: %v", err)
	}

	logger.sessionFile, err = os.OpenFile(cfg.SessionLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		return nil, fmt.Errorf("failed to open session log: %v", err)
	}

	logger.securityFile, err = os.OpenFile(cfg.SecurityLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		return nil, fmt.Errorf("failed to open security log: %v", err)
	}

	return logger, nil
}

func (l *EnhancedLogger) LogAuthAttempt(sessionID, clientIP, username, authMethod string, success bool, err error) {
	entry := LogEntry{
		Timestamp: time.Now(),
		Level:     "info",
		Message:   "Authentication attempt",
		SessionID: sessionID,
		ClientIP:  clientIP,
		Username:  username,
		Operation: authMethod,
		Success:   success,
		Error:     getErrorString(err),
	}

	l.writeToFile(l.authFile, entry)
}

func (l *EnhancedLogger) LogCommand(sessionID, clientIP, username, command string, success bool, metadata map[string]interface{}) {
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

	l.writeToFile(l.commandFile, entry)
}

func (l *EnhancedLogger) LogFileOperation(sessionID, clientIP, username, operation, filePath string, fileSize int64, success bool, err error) {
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

	l.writeToFile(l.fileFile, entry)
}

func (l *EnhancedLogger) LogSession(sessionID, clientIP, username string, event string, success bool, metadata map[string]interface{}) {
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

	l.writeToFile(l.sessionFile, entry)
}

func (l *EnhancedLogger) LogSecurityEvent(sessionID, clientIP, username, event string, severity string, metadata map[string]interface{}) {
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

	l.writeToFile(l.securityFile, entry)
}

func (l *EnhancedLogger) writeToFile(file *os.File, entry LogEntry) {
	l.mutex.Lock()
	defer l.mutex.Unlock()

	jsonData, err := json.Marshal(entry)
	if err != nil {
		return
	}

	file.Write(jsonData)
	file.Write([]byte("\n"))
	file.Sync()
}

func (l *EnhancedLogger) Close() {
	l.mutex.Lock()
	defer l.mutex.Unlock()

	if l.authFile != nil {
		l.authFile.Close()
	}
	if l.commandFile != nil {
		l.commandFile.Close()
	}
	if l.fileFile != nil {
		l.fileFile.Close()
	}
	if l.sessionFile != nil {
		l.sessionFile.Close()
	}
	if l.securityFile != nil {
		l.securityFile.Close()
	}
}

// Add missing logger methods for compatibility
func (l *EnhancedLogger) Info(args ...interface{}) {
	// Write to stdout for general info
	fmt.Println(args...)
}

func (l *EnhancedLogger) Error(args ...interface{}) {
	// Write to stdout for errors
	fmt.Println(args...)
}

func (l *EnhancedLogger) Fatal(args ...interface{}) {
	// Write to stdout for fatal errors
	fmt.Println(args...)
	os.Exit(1)
}

func (l *EnhancedLogger) Warn(args ...interface{}) {
	// Write to stdout for warnings
	fmt.Println(args...)
}

// LogSessionActivity creates a session-specific log entry
func (l *EnhancedLogger) LogSessionActivity(sessionID, clientIP, username, activity string, success bool, metadata map[string]interface{}) {
	entry := LogEntry{
		Timestamp: time.Now(),
		Level:     "info",
		Message:   activity,
		SessionID: sessionID,
		ClientIP:  clientIP,
		Username:  username,
		Success:   success,
		Metadata:  metadata,
	}

	// Write to session log file
	l.writeToFile(l.sessionFile, entry)

	// Also write to a session-specific file if needed
	l.writeToSessionFile(sessionID, entry)
}

// writeToSessionFile writes to a session-specific log file
func (l *EnhancedLogger) writeToSessionFile(sessionID string, entry LogEntry) {
	// Create session-specific log directory
	sessionDir := fmt.Sprintf("logs/sessions/%s", sessionID)
	if err := os.MkdirAll(sessionDir, 0755); err != nil {
		return
	}

	// Create session-specific log file
	sessionLogFile := fmt.Sprintf("%s/activity.log", sessionDir)
	file, err := os.OpenFile(sessionLogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		return
	}
	defer file.Close()

	jsonData, err := json.Marshal(entry)
	if err != nil {
		return
	}

	file.Write(jsonData)
	file.Write([]byte("\n"))
	file.Sync()
}
