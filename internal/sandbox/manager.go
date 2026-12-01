package sandbox

import (
	"context"
	"fmt"
	"sync"
	"time"

	"honeypot/internal/config"
	"honeypot/internal/logger"
)

type Manager struct {
	config   *config.SandboxConfig
	logger   logger.LoggerInterface
	sessions map[string]*Session
	mutex    sync.RWMutex
	done chan struct{}
	closed bool
}

type Session struct {
	ID           string
	ClientIP     string
	Username     string
	StartTime    time.Time
	LastActivity time.Time
	IsActive     bool
	Context      context.Context
	Cancel       context.CancelFunc
	Files        map[string]bool // Track files accessed
	Commands     []string        // Track commands executed
	Metadata     map[string]interface{}
}

func NewManager(cfg *config.SandboxConfig, logger logger.LoggerInterface) *Manager {
	manager := &Manager{
		config:   cfg,
		logger:   logger,
		sessions: make(map[string]*Session),
		done: make(chan struct{}),
	}

	// Start cleanup routine
	go manager.cleanupRoutine()

	return manager
}

func (m *Manager) CreateSession(sessionID, clientIP, username string) (*Session, error) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if m.closed { return nil, fmt.Errorf("session manager stopped") }

	// Check if we've reached max sessions
	if len(m.sessions) >= m.config.MaxSessions {
		return nil, fmt.Errorf("maximum sessions reached (%d)", m.config.MaxSessions)
	}

	// Check if session already exists
	if _, exists := m.sessions[sessionID]; exists {
		return nil, fmt.Errorf("session %s already exists", sessionID)
	}

	ctx, cancel := context.WithCancel(context.Background())

	session := &Session{
		ID:           sessionID,
		ClientIP:     clientIP,
		Username:     username,
		StartTime:    time.Now(),
		LastActivity: time.Now(),
		IsActive:     true,
		Context:      ctx,
		Cancel:       cancel,
		Files:        make(map[string]bool),
		Commands:     make([]string, 0),
		Metadata:     make(map[string]interface{}),
	}

	m.sessions[sessionID] = session

	m.logger.LogSession(sessionID, clientIP, username, "Session created", true, map[string]interface{}{
		"total_sessions": len(m.sessions),
	})

	return session, nil
}

func (m *Manager) GetSession(sessionID string) (*Session, bool) {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	session, exists := m.sessions[sessionID]
	return session, exists
}

func (m *Manager) UpdateSessionActivity(sessionID string) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if session, exists := m.sessions[sessionID]; exists {
		session.LastActivity = time.Now()
	}
}

func (m *Manager) AddFileAccess(sessionID, filePath string) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if session, exists := m.sessions[sessionID]; exists {
		if len(session.Files) < 256 { session.Files[filePath] = true }
		session.LastActivity = time.Now()
	}
}

func (m *Manager) AddCommand(sessionID, command string) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if session, exists := m.sessions[sessionID]; exists {
		if len(session.Commands) < 256 { session.Commands = append(session.Commands, command) }
		session.LastActivity = time.Now()
	}
}

func (m *Manager) SetSessionMetadata(sessionID string, key string, value interface{}) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if session, exists := m.sessions[sessionID]; exists {
		session.Metadata[key] = value
	}
}

func (m *Manager) CloseSession(sessionID string) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if session, exists := m.sessions[sessionID]; exists {
		session.IsActive = false
		session.Cancel()

		// Log session summary
		duration := time.Since(session.StartTime)
		m.logger.LogSession(sessionID, session.ClientIP, session.Username, "Session closed", true, map[string]interface{}{
			"duration_seconds":  duration.Seconds(),
			"files_accessed":    len(session.Files),
			"commands_executed": len(session.Commands),
			"metadata":          session.Metadata,
		})

		delete(m.sessions, sessionID)
	}
}

func (m *Manager) GetActiveSessions() []*Session {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	sessions := make([]*Session, 0, len(m.sessions))
	for _, session := range m.sessions {
		if session.IsActive {
			sessions = append(sessions, session)
		}
	}
	return sessions
}

func (m *Manager) GetSessionCount() int {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	return len(m.sessions)
}

func (m *Manager) cleanupRoutine() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-m.done:
			return
		case <-ticker.C:
			m.cleanupExpiredSessions()
		}
	}
}

func (m *Manager) cleanupExpiredSessions() {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	timeout, err := time.ParseDuration(m.config.SessionTimeout)
	if err != nil {
		m.logger.Error("Invalid session timeout: ", err)
		return
	}

	now := time.Now()
	expiredSessions := make([]string, 0)

	for sessionID, session := range m.sessions {
		if now.Sub(session.LastActivity) > timeout {
			expiredSessions = append(expiredSessions, sessionID)
		}
	}

	for _, sessionID := range expiredSessions {
		session := m.sessions[sessionID]
		session.IsActive = false
		session.Cancel()

		m.logger.LogSession(sessionID, session.ClientIP, session.Username, "Session expired", true, map[string]interface{}{
			"inactive_duration": now.Sub(session.LastActivity).Seconds(),
		})

		delete(m.sessions, sessionID)
	}

	if len(expiredSessions) > 0 {
		m.logger.Info("Cleaned up ", len(expiredSessions), " expired sessions")
	}
}

func (m *Manager) Shutdown() {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.closed { return }
	m.closed = true
	close(m.done)

	for sessionID, session := range m.sessions {
		session.IsActive = false
		session.Cancel()
		m.logger.LogSession(sessionID, session.ClientIP, session.Username, "Session terminated during shutdown", true, nil)
	}

	m.sessions = make(map[string]*Session)
}
