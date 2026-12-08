package main

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// This is an actual historical 020 -> 021 upgrade, not a fresh schema
// pretending to contain existing principals. The test owns its disposable DB.
func TestCAP77UpgradePreservesExistingHelpGrants(t *testing.T) {
	ctx := context.Background()
	admin, dsn := migrationTestAdmin(t)
	pool := migrationTestPool(t, ctx, dsn, newMigrationTestDatabase(t, ctx, admin))
	const version = "021_help_capability_editorial_permission.up.sql"
	migrations := repositoryMigrations(t)
	index := -1
	for n, migration := range migrations {
		if migration.version == version {
			index = n
			break
		}
	}
	if index < 1 {
		t.Fatal("missing migration 021")
	}
	if err := apply(ctx, pool, state{}, migrations[:index], profileLegacy); err != nil {
		t.Fatal(err)
	}
	before := cap77HistoricalAssignments(t, ctx, pool)
	if err := cap77ApplyCurrent(t, ctx, pool, migrations[:index+1]); err != nil {
		t.Fatal(err)
	}
	assertUnchanged := func() {
		t.Helper()
		if got := cap77HistoricalAssignments(t, ctx, pool); got != before {
			t.Fatal("existing roles, permission IDs, or grants changed")
		}
	}
	assertUnchanged()
	var permission, assignments int
	readNew := func() {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT
		 (SELECT count(*) FROM help_permission WHERE action='help.capability.manage'),
		 (SELECT count(*) FROM role_permission rp JOIN help_permission h ON h.permission_id=rp.permission_id WHERE h.action='help.capability.manage')
		 + (SELECT count(*) FROM service_permission sp JOIN help_permission h ON h.permission_id=sp.permission_id WHERE h.action='help.capability.manage')
		 + (SELECT count(*) FROM principal_override po JOIN help_permission h ON h.permission_id=po.permission_id WHERE h.action='help.capability.manage')`).Scan(&permission, &assignments); err != nil {
			t.Fatal(err)
		}
	}
	readNew()
	if permission != 1 || assignments != 0 {
		t.Fatalf("unexpected new permission/assignments: %d/%d", permission, assignments)
	}
	if err := cap77ApplyCurrent(t, ctx, pool, migrations[:index+1]); err != nil {
		t.Fatal(err)
	}
	assertUnchanged()
	readNew()
	if permission != 1 || assignments != 0 {
		t.Fatal("repeated upgrade changed grants")
	}
	contents, err := os.ReadFile(migrations[index].downPath)
	if err != nil {
		t.Fatal(err)
	}
	rollback := func() error {
		conn, err := pool.Acquire(ctx)
		if err != nil {
			return err
		}
		defer conn.Release()
		return executeRollbackFile(ctx, conn.Conn(), string(contents), version)
	}
	if err := rollback(); err != nil {
		t.Fatal(err)
	}
	assertUnchanged()
	readNew()
	if permission != 0 || assignments != 0 {
		t.Fatal("down retained capability permission")
	}
	if err := cap77ApplyCurrent(t, ctx, pool, migrations[:index+1]); err != nil {
		t.Fatal(err)
	}
	assertUnchanged()
	readNew()
	if permission != 1 || assignments != 0 {
		t.Fatal("reapply changed grants")
	}
	// The migration owns this synthetic assignment, not a live user. Prove
	// that a service grant fences down just as a role grant does.
	if _, err := pool.Exec(ctx, `INSERT INTO service_permission(permission_id,service_id)
	 SELECT h.permission_id,s.id FROM help_permission h CROSS JOIN service s
	 WHERE h.action='help.capability.manage' AND s.key='core'`); err != nil {
		t.Fatal(err)
	}
	readNew()
	if assignments != 1 {
		t.Fatal("service assignment fixture missing")
	}
	if err := rollback(); err == nil || !strings.Contains(err.Error(), "explicit assignments") {
		t.Fatalf("down did not refuse explicit service assignment: %v", err)
	}
	assertUnchanged()
	readNew()
	if permission != 1 || assignments != 1 {
		t.Fatal("refused down changed permission or assignment")
	}
	assertDisposition(t, ctx, pool, version, dispositionApplied)
}

func cap77ApplyCurrent(t *testing.T, ctx context.Context, pool *pgxpool.Pool, migrations []migration) error {
	t.Helper()
	current, err := inspect(ctx, pool)
	if err != nil {
		return err
	}
	return apply(ctx, pool, current, migrations, profileLegacy)
}

func cap77HistoricalAssignments(t *testing.T, ctx context.Context, pool *pgxpool.Pool) string {
	t.Helper()
	var result string
	// Compare actual stable IDs and row values, not just totals; only the
	// additive capability permission and its explicit assignments are excluded.
	err := pool.QueryRow(ctx, `SELECT jsonb_build_object(
	 'roles',(SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.id),'[]') FROM role r),
	 'permissions',(SELECT COALESCE(jsonb_agg(to_jsonb(p) ORDER BY p.id),'[]') FROM permission p WHERE p.action<>'help.capability.manage'),
	 'help',(SELECT COALESCE(jsonb_agg(to_jsonb(h) ORDER BY h.action),'[]') FROM help_permission h WHERE h.action<>'help.capability.manage'),
	 'principal_roles',(SELECT COALESCE(jsonb_agg(to_jsonb(pr) ORDER BY to_jsonb(pr)::text),'[]') FROM principal_role pr),
	 'role_grants',(SELECT COALESCE(jsonb_agg(to_jsonb(rp) ORDER BY to_jsonb(rp)::text),'[]') FROM role_permission rp JOIN permission p ON p.id=rp.permission_id WHERE p.action<>'help.capability.manage'),
	 'service_roles',(SELECT COALESCE(jsonb_agg(to_jsonb(sr) ORDER BY to_jsonb(sr)::text),'[]') FROM service_role sr),
	 'service_grants',(SELECT COALESCE(jsonb_agg(to_jsonb(sp) ORDER BY to_jsonb(sp)::text),'[]') FROM service_permission sp JOIN permission p ON p.id=sp.permission_id WHERE p.action<>'help.capability.manage'),
	 'overrides',(SELECT COALESCE(jsonb_agg(to_jsonb(po) ORDER BY to_jsonb(po)::text),'[]') FROM principal_override po JOIN permission p ON p.id=po.permission_id WHERE p.action<>'help.capability.manage')
	 )::text`).Scan(&result)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
