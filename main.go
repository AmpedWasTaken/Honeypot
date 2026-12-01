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

func run() error {
	configPath := flag.String("config", "config.yaml", "Path to configuration file")
	check := flag.Bool("check-config", false, "Validate configuration and exit")
	flag.Parse()
	cfg, err := config.Load(*configPath)
	if err != nil { return err }
	if *check { log.Print("Configuration valid"); return nil }
	events, err := logger.NewEnhancedLogger(&cfg.Logging)
	if err != nil { return err }
	defer events.Close()
	sessions := sandbox.NewManager(&cfg.Sandbox, events)
	defer sessions.Shutdown()
	manager := server.NewManager(cfg, events, sessions)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := manager.Start(ctx); err != nil { return err }
	events.Info("Honeypot listeners ready")
	select {
	case <-ctx.Done():
	case err = <-manager.Errors():
	}
	stop()
	shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if stopErr := manager.Stop(shutdown); stopErr != nil && err == nil { err = stopErr }
	return err
}

func main() {
	if err := run(); err != nil { log.Fatal(err) }
}
