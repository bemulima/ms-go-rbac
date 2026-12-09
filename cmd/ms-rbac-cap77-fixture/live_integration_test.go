package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/example/ms-rbac-service/internal/domain/repository"
	repo "github.com/example/ms-rbac-service/internal/infrastructure/persistence/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This test is intentionally opt-in and performs an owner write. It must use
// a separately prepared disposable fixture, never a shared/canonical database.
func TestCAP77FixtureSQLGrantAndReadback(t *testing.T) {
	dsn := os.Getenv("RBAC_CAP77_FIXTURE_TEST_DSN")
	if dsn == "" {
		t.Skip("RBAC_CAP77_FIXTURE_TEST_DSN not set; real disposable fixture required")
	}
	if os.Getenv("RBAC_CAP77_FIXTURE_TEST_APPROVAL") != "DISPOSABLE_ONLY" {
		t.Fatal("explicit disposable fixture approval required")
	}
	in := repository.CAP77FixtureGrant{
		RunID: os.Getenv("HELP74_ISOLATED_RUN"), PrincipalID: os.Getenv("RBAC_CAP77_FIXTURE_TEST_ADMIN"),
		DatabaseUser: os.Getenv("RBAC_CAP77_FIXTURE_TEST_USER"), Operator: "cap77-sql-test",
	}
	student := os.Getenv("RBAC_CAP77_FIXTURE_TEST_STUDENT")
	studentIn := in
	studentIn.PrincipalID = student
	if !in.Valid() || !studentIn.Valid() || student == in.PrincipalID {
		t.Fatal("exact distinct fixture identities required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// Reuse the production CLI's loopback/DSN/identity guard before opening
	// a separate readback connection. No privileged SQL is used by this test.
	store, closeStore, err := openDatabase(ctx, dsn, in)
	if err != nil {
		t.Fatal("fixture database denied")
	}
	defer closeStore()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal("fixture configuration denied")
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("fixture unavailable")
	}
	defer pool.Close()
	var database, user string
	var super bool
	if err := pool.QueryRow(ctx, "SELECT current_database(),current_user,rolsuper FROM pg_roles WHERE rolname=current_user").Scan(&database, &user, &super); err != nil ||
		database != in.Database() || user != in.DatabaseUser || super {
		t.Fatal("fixture database identity denied")
	}
	reader := repo.HelpAccessReader{Pool: pool}
	beforeAdmin, err := reader.ReadHelpAccess(ctx, in.PrincipalID)
	if err != nil || beforeAdmin.Role != "admin" || slices.Contains(beforeAdmin.Permissions, repository.CAP77FixturePermission) {
		t.Fatal("fresh already provisioned Admin without CAP grant required")
	}
	beforeStudent, err := reader.ReadHelpAccess(ctx, student)
	if err != nil || beforeStudent.Role != "student" || slices.Contains(beforeStudent.Permissions, repository.CAP77FixturePermission) {
		t.Fatal("distinct ordinary Student required")
	}
	// The production persistence port also denies a wrong principal.
	if _, err := store.GrantCAP77Fixture(ctx, studentIn); err == nil {
		t.Fatal("Student was allowed to acquire a capability grant")
	}
	env := map[string]string{
		"APP_ENV": "local-operator", "RBAC_CAP77_FIXTURE": "enabled",
		"RBAC_CAP77_FIXTURE_APPROVAL": "DISPOSABLE_ONLY", "HELP74_ISOLATED_RUN": in.RunID, "DB_DSN": dsn,
	}
	args := []string{"--run-id", in.RunID, "--database", in.Database(), "--database-user", in.DatabaseUser,
		"--principal-id", in.PrincipalID, "--operator", in.Operator}
	invoke := func() repository.CAP77FixtureReceipt {
		t.Helper()
		var output bytes.Buffer
		if err := run(args, func(key string) string { return env[key] }, &output, openDatabase); err != nil {
			t.Fatal("guarded operator command failed")
		}
		var receipt repository.CAP77FixtureReceipt
		if err := json.Unmarshal(output.Bytes(), &receipt); err != nil ||
			receipt.PrincipalID != in.PrincipalID || receipt.Permission != repository.CAP77FixturePermission {
			t.Fatal("unexpected operator receipt")
		}
		return receipt
	}
	if !invoke().Inserted {
		t.Fatal("fresh permission was not inserted")
	}
	afterAdmin, err := reader.ReadHelpAccess(ctx, in.PrincipalID)
	expected := append(slices.Clone(beforeAdmin.Permissions), repository.CAP77FixturePermission)
	slices.Sort(expected)
	if err != nil || afterAdmin.Role != beforeAdmin.Role || !slices.Equal(afterAdmin.Permissions, expected) {
		t.Fatal("unexpected Admin permission change")
	}
	afterStudent, err := reader.ReadHelpAccess(ctx, student)
	if err != nil || afterStudent.Role != beforeStudent.Role || !slices.Equal(afterStudent.Permissions, beforeStudent.Permissions) {
		t.Fatal("Student authorization changed")
	}
	if invoke().Inserted {
		t.Fatal("repeated grant was not idempotent")
	}
}
