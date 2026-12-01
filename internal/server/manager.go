package server

import (
	"context"
	"fmt"
	"net"
	"sync"

	"honeypot/internal/config"
	"honeypot/internal/ftp"
	"honeypot/internal/logger"
	"honeypot/internal/sandbox"
	"honeypot/internal/ssh"
)

type Manager struct {
	config *config.Config
	logger logger.LoggerInterface
	sandboxManager *sandbox.Manager
	wg sync.WaitGroup
	cancel context.CancelFunc
	errors chan error
}

func NewManager(cfg *config.Config, log logger.LoggerInterface, sessions *sandbox.Manager) *Manager {
	return &Manager{config: cfg, logger: log, sandboxManager: sessions, errors: make(chan error, 2)}
}

func (m *Manager) Errors() <-chan error { return m.errors }

func (m *Manager) Start(parent context.Context) error {
	sshServer, err := ssh.NewServer(m.config, m.logger, m.sandboxManager)
	if err != nil { return err }
	ftpServer, err := ftp.NewServer(m.config, m.logger, m.sandboxManager)
	if err != nil { return err }
	sshListener, err := net.Listen("tcp", net.JoinHostPort(m.config.Server.SSH.Host, fmt.Sprint(m.config.Server.SSH.Port)))
	if err != nil { return fmt.Errorf("SSH listener: %w", err) }
	ftpListener, err := net.Listen("tcp", net.JoinHostPort(m.config.Server.FTP.Host, fmt.Sprint(m.config.Server.FTP.Port)))
	if err != nil { _ = sshListener.Close(); return fmt.Errorf("FTP listener: %w", err) }
	ctx, cancel := context.WithCancel(parent)
	m.cancel = cancel
	for _, item := range []struct {
		name string
		listener net.Listener
		serve func(context.Context, net.Listener) error
	}{
		{"SSH", newLimitedListener(sshListener, m.config.Sandbox.MaxSessions), sshServer.Start},
		{"FTP", newLimitedListener(ftpListener, m.config.Server.FTP.MaxConnections), ftpServer.Start},
	} {
		m.wg.Add(1)
		go func(name string, listener net.Listener, serve func(context.Context, net.Listener) error) {
			defer m.wg.Done()
			defer listener.Close()
			if err := serve(ctx, listener); err != nil && ctx.Err() == nil {
				m.errors <- fmt.Errorf("%s server: %w", name, err)
				cancel()
			}
		}(item.name, item.listener, item.serve)
	}
	return nil
}

func (m *Manager) Stop(ctx context.Context) error {
	if m.cancel != nil { m.cancel() }
	m.sandboxManager.Shutdown()
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select { case <-done: return nil; case <-ctx.Done(): return ctx.Err() }
}
