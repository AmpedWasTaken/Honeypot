package ssh

import (
	"context"
	"fmt"
	"strings"
	"time"

	"honeypot/internal/config"
	"honeypot/internal/filesystem"
	"honeypot/internal/logger"
	"honeypot/internal/sandbox"

	"github.com/gliderlabs/ssh"
)

type Server struct {
	config         *config.Config
	logger         logger.LoggerInterface
	sandboxManager *sandbox.Manager
	fakeFS         *filesystem.FakeFS
	server         *ssh.Server
}

func NewServer(cfg *config.Config, logger logger.LoggerInterface, sandboxManager *sandbox.Manager) (*Server, error) {
	// Initialize fake filesystem
	fakeFS, err := filesystem.NewFakeFS(&cfg.Filesystem)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize fake filesystem: %v", err)
	}

	server := &Server{
		config:         cfg,
		logger:         logger,
		sandboxManager: sandboxManager,
		fakeFS:         fakeFS,
	}

	// Configure SSH server
	server.server = &ssh.Server{
		Addr:    fmt.Sprintf("%s:%d", cfg.Server.SSH.Host, cfg.Server.SSH.Port),
		Handler: server.handleSession,
		Version: "OpenSSH_8.2p1 Ubuntu-4ubuntu0.5",
		PasswordHandler: func(ctx ssh.Context, password string) bool {
			return server.handlePasswordAuth(ctx, password)
		},
		PublicKeyHandler: func(ctx ssh.Context, key ssh.PublicKey) bool {
			return server.handlePublicKeyAuth(ctx, key)
		},
	}

	return server, nil
}

func (s *Server) Start(ctx context.Context) error {
	s.logger.Info("Starting SSH server on ", s.server.Addr)

	go func() {
		<-ctx.Done()
		s.logger.Info("Stopping SSH server...")
		if err := s.server.Close(); err != nil {
			s.logger.Error("Error closing SSH server: ", err)
		}
	}()

	return s.server.ListenAndServe()
}

func (s *Server) handlePasswordAuth(ctx ssh.Context, password string) bool {
	username := ctx.User()
	clientIP := ctx.RemoteAddr().String()
	sessionID := generateSessionID()

	// Check for valid credentials using config
	success := s.config.ValidateCredentials(username, password)

	// Log the attempt for analysis
	s.logger.LogAuthAttempt(sessionID, clientIP, username, "password", success, nil)

	if !success {
		return false
	}

	// Create session
	_, err := s.sandboxManager.CreateSession(sessionID, clientIP, username)
	if err != nil {
		s.logger.Error("Failed to create session: ", err)
		return false
	}

	// Store session in context
	ctx.SetValue("sessionID", sessionID)

	return true
}

func (s *Server) handlePublicKeyAuth(ctx ssh.Context, key ssh.PublicKey) bool {
	username := ctx.User()
	clientIP := ctx.RemoteAddr().String()
	sessionID := generateSessionID()

	// For honeypot, we can accept public key auth for valid users
	validUsers := s.config.GetValidUsers()
	validUser := false
	for _, user := range validUsers {
		if username == user {
			validUser = true
			break
		}
	}

	// Log the attempt for analysis
	s.logger.LogAuthAttempt(sessionID, clientIP, username, "public_key", validUser, nil)

	if !validUser {
		return false
	}

	// Create session
	_, err := s.sandboxManager.CreateSession(sessionID, clientIP, username)
	if err != nil {
		s.logger.Error("Failed to create session: ", err)
		return false
	}

	// Store session in context
	ctx.SetValue("sessionID", sessionID)

	return true
}

func (s *Server) handleSession(sess ssh.Session) {
	sessionID := sess.Context().Value("sessionID").(string)
	clientIP := sess.RemoteAddr().String()
	username := sess.User()

	defer func() {
		s.sandboxManager.CloseSession(sessionID)
	}()

	s.logger.LogSession(sessionID, clientIP, username, "SSH session started", true, nil)

	// Create PTY if requested
	if ptyReq, winCh, isPty := sess.Pty(); isPty {
		s.handlePTY(sess, ptyReq, winCh, sessionID, clientIP, username)
	} else {
		s.handleCommand(sess, sessionID, clientIP, username)
	}
}

func (s *Server) handlePTY(sess ssh.Session, ptyReq ssh.Pty, winCh <-chan ssh.Window, sessionID, clientIP, username string) {
	// Simulate a Linux shell
	shell := NewFakeShell(s.fakeFS, s.logger, sessionID, clientIP, username, s.sandboxManager)

	// Set initial window size
	shell.SetWindowSize(ptyReq.Window.Width, ptyReq.Window.Height)

	// Handle window size changes
	go func() {
		for win := range winCh {
			shell.SetWindowSize(win.Width, win.Height)
		}
	}()

	// Start the shell
	shell.Run(sess)
}

func (s *Server) handleCommand(sess ssh.Session, sessionID, clientIP, username string) {
	// Handle single command execution
	command := strings.Join(sess.Command(), " ")
	s.logger.LogCommand(sessionID, clientIP, username, command, true, nil)

	// Execute the command in the fake shell
	shell := NewFakeShell(s.fakeFS, s.logger, sessionID, clientIP, username, s.sandboxManager)
	result := shell.ExecuteCommand(command)

	sess.Write([]byte(result + "\n"))
}

func generateSessionID() string {
	return fmt.Sprintf("ssh_%d", time.Now().UnixNano())
}
