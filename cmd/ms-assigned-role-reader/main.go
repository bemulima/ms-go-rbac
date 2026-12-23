// Private read-only responder for the local Student assigned-content broker.
package main

import (
	"context"
	repo "github.com/example/ms-rbac-service/internal/infrastructure/persistence/postgres"
	transport "github.com/example/ms-rbac-service/internal/transport/message/nats"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	cfg, e := pgxpool.ParseConfig(os.Getenv("DB_DSN"))
	if e != nil || cfg.ConnConfig.Database != "lw_rbac" {
		log.Fatal("invalid RBAC database")
	}
	cfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	cfg.MaxConns = 2
	pool, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil || pool.Ping(ctx) != nil {
		log.Fatal("RBAC unavailable")
	}
	defer pool.Close()
	pass := os.Getenv("ASSIGNED_ROLE_PASSWORD")
	if len(pass) < 32 {
		log.Fatal("private broker credential required")
	}
	conn, e := nats.Connect("tls://assigned-broker:4222", nats.RootCAs("/etc/assigned.crt"), nats.UserInfo("roles", pass), nats.NoReconnect(), nats.ClosedHandler(func(*nats.Conn) { cancel() }))
	if e != nil {
		log.Fatal("private broker unavailable")
	}
	defer conn.Close()
	checker := transport.DefaultStudentRoleChecker{Conn: conn, Roles: repo.NewPrincipalRoleRepository(pool)}
	if checker.Listen() != nil || conn.FlushTimeout(3*time.Second) != nil || conn.LastError() != nil {
		log.Fatal("role subscription failed")
	}
	log.Print("private Student role reader ready")
	<-ctx.Done()
}
