package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"monoops/backend/internal/dockerproxy"

	"go.uber.org/zap"
)

// version is set at build time by scripts/release/build.sh
// (-ldflags "-X main.version=..."); "dev" for a local build.
var version = "dev"

func main() {
	logger, err := zap.NewProduction()
	if err != nil {
		fmt.Fprintf(os.Stderr, "logger error: %v\n", err)
		os.Exit(1)
	}
	defer logger.Sync() //nolint:errcheck
	logger.Info("Starting Docker proxy", zap.String("version", version))

	listener, err := listen(os.Getenv("MONOOPS_DOCKER_PROXY_LISTEN"))
	if err != nil {
		logger.Fatal("could not listen", zap.Error(err))
	}
	defer listener.Close()

	engineSocket := os.Getenv("MONOOPS_DOCKER_ENGINE_SOCKET")
	if engineSocket == "" {
		engineSocket = "/var/run/docker.sock"
	}
	// Start, stop and restart are refused unless the administrator turns
	// them on here and in the Manager (docker_actions_enabled).
	actions, err := strconv.ParseBool(envOr("MONOOPS_DOCKER_PROXY_CONTAINER_ACTIONS", "false"))
	if err != nil {
		logger.Fatal("MONOOPS_DOCKER_PROXY_CONTAINER_ACTIONS must be true or false", zap.Error(err))
	}
	proxy := dockerproxy.NewWithOptions(engineSocket, dockerproxy.Options{ContainerActions: actions})
	if actions {
		logger.Info("container start, stop and restart are allowed")
	}
	defer proxy.CloseIdleConnections()
	server := &http.Server{
		Handler:           proxy,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	stopped := make(chan os.Signal, 1)
	signal.Notify(stopped, os.Interrupt, syscall.SIGTERM)
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			logger.Error("Docker proxy stopped", zap.Error(err))
			stopped <- os.Interrupt
		}
	}()
	logger.Info("restricted Docker proxy listening")
	<-stopped
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		logger.Warn("Docker proxy shutdown failed", zap.Error(err))
	}
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
