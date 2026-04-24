package server

import (
	"context"
	"fmt"
	"sync"

	"honeypot/internal/config"
	"honeypot/internal/ftp"
	"honeypot/internal/logger"
	"honeypot/internal/sandbox"
	"honeypot/internal/ssh"
)

type Manager struct {
	config         *config.Config
	logger         logger.LoggerInterface
	sandboxManager *sandbox.Manager
	sshServer      *ssh.Server
	ftpServer      *ftp.Server
	wg             sync.WaitGroup
}

func NewManager(cfg *config.Config, logger logger.LoggerInterface, sandboxManager *sandbox.Manager) *Manager {
	return &Manager{
		config:         cfg,
		logger:         logger,
		sandboxManager: sandboxManager,
	}
}

func (m *Manager) Start(ctx context.Context) error {
	var err error

	// Initialize SSH server
	m.sshServer, err = ssh.NewServer(m.config, m.logger, m.sandboxManager)
	if err != nil {
		return fmt.Errorf("failed to create SSH server: %v", err)
	}

	// Initialize FTP server
	m.ftpServer, err = ftp.NewServer(m.config, m.logger, m.sandboxManager)
	if err != nil {
		return fmt.Errorf("failed to create FTP server: %v", err)
	}

	// Start SSH server
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		if err := m.sshServer.Start(ctx); err != nil {
			m.logger.Error("SSH server error: ", err)
		}
	}()

	// Start FTP server
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		if err := m.ftpServer.Start(ctx); err != nil {
			m.logger.Error("FTP server error: ", err)
		}
	}()

	return nil
}

func (m *Manager) Stop(ctx context.Context) error {
	m.logger.Info("Stopping servers...")

	// Shutdown sandbox manager
	m.sandboxManager.Shutdown()

	// Wait for servers to stop
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		m.logger.Info("All servers stopped successfully")
		return nil
	case <-ctx.Done():
		m.logger.Warn("Server shutdown timeout")
		return ctx.Err()
	}
}
