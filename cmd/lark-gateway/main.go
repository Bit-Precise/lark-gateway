package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Bit-Precise/lark-gateway/internal/gateway"
)

func run() error {
	config, err := gateway.ConfigFromEnv()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	service, err := gateway.New(ctx, config)
	if err != nil {
		return err
	}
	defer service.Close()
	server := &http.Server{Addr: config.Listen, Handler: service, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	slog.Info("lark-gateway listening", "address", config.Listen)
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		err := server.Shutdown(shutdown)
		if err != nil {
			server.Close()
		}
		return err
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "init-db" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := gateway.InitDatabase(ctx); err != nil {
			slog.Error("database initialization failed", "error", err)
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("gateway stopped", "error", err)
		os.Exit(1)
	}
}
