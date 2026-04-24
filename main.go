package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"honeypot/internal/config"
	"honeypot/internal/logger"
	"honeypot/internal/sandbox"
	"honeypot/internal/server"
)

func main() {
	var configPath = flag.String("config", "config.yaml", "Path to configuration file")
	flag.Parse()

	// Load configuration
	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	// Initialize enhanced logger with separate log files
	enhancedLogger, err := logger.NewEnhancedLogger(&cfg.Logging)
	if err != nil {
		log.Fatalf("Failed to initialize logger: %v", err)
	}

	// Initialize sandbox manager
	sandboxManager := sandbox.NewManager(&cfg.Sandbox, enhancedLogger)

	// Create server manager
	serverManager := server.NewManager(cfg, enhancedLogger, sandboxManager)

	// Setup graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Handle shutdown signals
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigChan
		enhancedLogger.Info("Shutdown signal received, stopping servers...")
		cancel()
	}()

	// Start servers
	if err := serverManager.Start(ctx); err != nil {
		enhancedLogger.Fatal("Failed to start servers: ", err)
	}

	enhancedLogger.Info("Honeypot servers started successfully")
	enhancedLogger.Info("SSH server listening on ", cfg.Server.SSH.Host, ":", cfg.Server.SSH.Port)
	enhancedLogger.Info("FTP server listening on ", cfg.Server.FTP.Host, ":", cfg.Server.FTP.Port)

	// Wait for shutdown
	<-ctx.Done()

	// Graceful shutdown
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer shutdownCancel()

	if err := serverManager.Stop(shutdownCtx); err != nil {
		enhancedLogger.Error("Error during shutdown: ", err)
	}

	enhancedLogger.Info("Honeypot servers stopped")
}
