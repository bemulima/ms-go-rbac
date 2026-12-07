// Explicit disposable CAP-77 operator; never linked to the network server.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/example/ms-rbac-service/internal/domain/repository"
	repo "github.com/example/ms-rbac-service/internal/infrastructure/persistence/postgres"
	"github.com/example/ms-rbac-service/internal/usecase"
	"github.com/jackc/pgx/v5/pgxpool"
)

type opener func(context.Context, string, repository.CAP77FixtureGrant) (repository.CAP77FixtureGrantStore, func(), error)

func run(args []string, env func(string) string, output io.Writer, open opener) error {
	if env("APP_ENV") != "local-operator" || env("RBAC_CAP77_FIXTURE") != "enabled" ||
		env("RBAC_CAP77_FIXTURE_APPROVAL") != "DISPOSABLE_ONLY" || env("DB_DSN") == "" {
		return repository.ErrCAP77FixtureDenied
	}
	f := flag.NewFlagSet("ms-rbac-cap77-fixture", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var in repository.CAP77FixtureGrant
	var database string
	f.StringVar(&in.RunID, "run-id", "", "exact isolated HELP74 run ID")
	f.StringVar(&in.PrincipalID, "principal-id", "", "existing sole synthetic Admin UUID")
	f.StringVar(&in.DatabaseUser, "database-user", "", "expected non-superuser DB identity")
	f.StringVar(&in.Operator, "operator", "", "local operator audit label")
	f.StringVar(&database, "database", "", "exact disposable RBAC database")
	if f.Parse(args) != nil || f.NArg() != 0 || !in.Valid() || database != in.Database() ||
		env("HELP74_ISOLATED_RUN") != in.RunID {
		return repository.ErrCAP77FixtureDenied
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	store, closeStore, err := open(ctx, env("DB_DSN"), in)
	if err != nil {
		return errors.New("CAP77 fixture database denied or unavailable")
	}
	defer closeStore()
	out, err := usecase.GrantCAP77Fixture(ctx, store, in)
	if err != nil {
		return repository.ErrCAP77FixtureDenied
	}
	return json.NewEncoder(output).Encode(out)
}

func openDatabase(ctx context.Context, dsn string, in repository.CAP77FixtureGrant) (repository.CAP77FixtureGrantStore, func(), error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil || !in.Valid() {
		return nil, nil, repository.ErrCAP77FixtureDenied
	}
	local := func(host string) bool { return host == "127.0.0.1" || host == "::1" }
	if !local(cfg.ConnConfig.Host) || cfg.ConnConfig.Database != in.Database() || cfg.ConnConfig.User != in.DatabaseUser {
		return nil, nil, repository.ErrCAP77FixtureDenied
	}
	for _, fallback := range cfg.ConnConfig.Fallbacks {
		if !local(fallback.Host) || fallback.Port != cfg.ConnConfig.Port {
			return nil, nil, repository.ErrCAP77FixtureDenied
		}
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, nil, repository.ErrCAP77FixtureDenied
	}
	return repo.NewPrincipalRoleRepository(pool), pool.Close, nil
}

func main() {
	if err := run(os.Args[1:], os.Getenv, os.Stdout, openDatabase); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
