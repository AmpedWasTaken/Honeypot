package ssh

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"honeypot/internal/config"
	"honeypot/internal/filesystem"
	"honeypot/internal/logger"
	"honeypot/internal/sandbox"

	"github.com/gliderlabs/ssh"
	cryptossh "golang.org/x/crypto/ssh"
)

type Server struct {
	config *config.Config
	logger logger.LoggerInterface
	sandboxManager *sandbox.Manager
	fakeFS *filesystem.FakeFS
	server *ssh.Server
}

func NewServer(cfg *config.Config, log logger.LoggerInterface, sessions *sandbox.Manager) (*Server, error) {
	fakeFS, err := filesystem.NewFakeFS(&cfg.Filesystem)
	if err != nil { return nil, err }
	timeout, err := time.ParseDuration(cfg.Sandbox.SessionTimeout)
	if err != nil { return nil, err }
	signer, err := loadOrCreateHostKey(cfg.Server.SSH.HostKeyFile)
	if err != nil { return nil, fmt.Errorf("SSH host key: %w", err) }
	s := &Server{config: cfg, logger: log, sandboxManager: sessions, fakeFS: fakeFS}
	s.server = &ssh.Server{
		Addr: net.JoinHostPort(cfg.Server.SSH.Host, fmt.Sprint(cfg.Server.SSH.Port)),
		Handler: s.handleSession,
		Version: "OpenSSH_8.2p1 Ubuntu-4ubuntu0.5",
		IdleTimeout: timeout,
		MaxTimeout: timeout,
		ServerConfigCallback: func(_ ssh.Context) *cryptossh.ServerConfig {
			return &cryptossh.ServerConfig{MaxAuthTries: cfg.Server.SSH.MaxAuthTries}
		},
		PasswordHandler: func(ctx ssh.Context, password string) bool {
			success := cfg.Server.SSH.PasswordAuth && cfg.ValidateCredentials(ctx.User(), password)
			log.LogAuthAttempt(ctx.SessionID(), ctx.RemoteAddr().String(), ctx.User(), "password", success, nil)
			return success
		},
		PublicKeyHandler: func(ctx ssh.Context, _ ssh.PublicKey) bool {
			success := false
			if cfg.Server.SSH.PublicKeyAuth {
				for _, user := range cfg.GetValidUsers() { if ctx.User() == user { success = true; break } }
			}
			log.LogAuthAttempt(ctx.SessionID(), ctx.RemoteAddr().String(), ctx.User(), "public_key", success, nil)
			return success
		},
	}
	s.server.AddHostKey(signer)
	if !cfg.Server.SSH.PasswordAuth { s.server.PasswordHandler = nil }
	if !cfg.Server.SSH.PublicKeyAuth { s.server.PublicKeyHandler = nil }
	return s, nil
}

func (s *Server) Start(ctx context.Context, listener net.Listener) error {
	done := make(chan struct{})
	defer close(done)
	go func() {
		select { case <-ctx.Done(): _ = s.server.Close(); case <-done: }
	}()
	err := s.server.Serve(listener)
	if ctx.Err() != nil { return nil }
	return err
}

func (s *Server) handleSession(sess ssh.Session) {
	sessionID := fmt.Sprintf("ssh_%s_%d", sess.Context().SessionID(), time.Now().UnixNano())
	clientIP, username := sess.RemoteAddr().String(), sess.User()
	session, err := s.sandboxManager.CreateSession(sessionID, clientIP, username)
	if err != nil { _, _ = sess.Write([]byte("Session capacity reached\n")); _ = sess.Exit(1); return }
	defer s.sandboxManager.CloseSession(sessionID)
	done := make(chan struct{})
	defer close(done)
	go func() {
		select { case <-session.Context.Done(): _ = sess.Close(); case <-done: }
	}()
	s.logger.LogSession(sessionID, clientIP, username, "SSH session started", true, nil)
	shell := NewFakeShell(s.fakeFS, s.logger, sessionID, clientIP, username, s.sandboxManager)
	if _, _, isPty := sess.Pty(); isPty || len(sess.Command()) == 0 {
		shell.Run(sess)
	} else {
		command := strings.Join(sess.Command(), " ")
		_, _ = sess.Write([]byte(shell.ExecuteCommand(command) + "\n"))
	}
	_ = sess.Exit(0)
}
