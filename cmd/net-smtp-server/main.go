package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jmjlabs/net-smtp-server/internal/demo"
	"github.com/jmjlabs/net-smtp-server/internal/mailbox"
	"github.com/jmjlabs/net-smtp-server/internal/smtp"
)

func main() {
	runDemo := flag.Bool("demo", false, "run self-contained RFC 5321 ESMTP walkthrough and exit")
	addr := flag.String("addr", ":2525", "SMTP TCP listen address")
	domain := flag.String("domain", "mx.jmjlabs.local", "server greeting FQDN")
	spoolDir := flag.String("spool-dir", "", "optional directory to persist .eml files")
	allowedCSV := flag.String("allowed-domains", "jmjlabs.local", "comma-separated local recipient domains")
	maxSize := flag.Int("max-size", 10485760, "maximum message size in bytes")
	maxConns := flag.Int("max-conns", 256, "maximum concurrent SMTP sessions")
	requireAuth := flag.Bool("require-auth", false, "require AUTH PLAIN prior to MAIL FROM")
	authUser := flag.String("auth-user", "", "optional AUTH PLAIN username")
	authPass := flag.String("auth-pass", "", "optional AUTH PLAIN password")
	shutdownTimeout := flag.Duration("shutdown-timeout", 10*time.Second, "graceful drain timeout")
	flag.Parse()

	if *runDemo {
		if err := demo.RunCLI(os.Stdout); err != nil {
			os.Exit(1)
		}
		return
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	store, err := mailbox.NewStore(*spoolDir, 1024)
	if err != nil {
		logger.Error("failed to initialize mailbox store", "error", err)
		os.Exit(1)
	}

	var allowed []string
	for _, item := range strings.Split(*allowedCSV, ",") {
		if d := strings.TrimSpace(item); d != "" {
			allowed = append(allowed, d)
		}
	}

	srv, err := smtp.New(smtp.Config{
		Addr:           *addr,
		Domain:         *domain,
		MaxConns:       *maxConns,
		MaxMessageSize: *maxSize,
		RequireAuth:    *requireAuth,
		AuthUser:       *authUser,
		AuthPass:       *authPass,
		AllowedDomains: allowed,
		Store:          store,
		Logger:         logger,
	})
	if err != nil {
		logger.Error("invalid smtp configuration", "error", err)
		os.Exit(1)
	}

	if err := srv.Start(); err != nil {
		logger.Error("failed to start smtp listener", "error", err)
		os.Exit(1)
	}

	logger.Info("esmtp server listening", "addr", srv.Addr(), "domain", *domain)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	ctx, cancel := context.WithTimeout(context.Background(), *shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		logger.Error("shutdown error", "error", err)
		os.Exit(1)
	}
}
