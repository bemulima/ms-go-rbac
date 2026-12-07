package main

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestCAP77PermissionMigrationNoImplicitGrantAndRollback(t *testing.T) {
	ctx := context.Background()
	admin, dsn := migrationTestAdmin(t)
	pool := migrationTestPool(t, ctx, dsn, newMigrationTestDatabase(t, ctx, admin))
	const version = "021_help_capability_editorial_permission.up.sql"
	migrations := repositoryMigrations(t)
	index := -1
	for n, m := range migrations {
		if m.version == version {
			index = n
			break
		}
	}
	if index < 1 {
		t.Fatal("missing migration 021")
	}
	if err := apply(ctx, pool, state{}, migrations[:index+1], profileSchema); err != nil {
		t.Fatal(err)
	}
	check := func(permission, grants int) {
		t.Helper()
		var actualPermission, actualGrants int
		err := pool.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM help_permission h JOIN permission p ON p.id=h.permission_id
			 WHERE h.action='help.capability.manage' AND p.action=h.action AND p.resource_kind=''),
			(SELECT count(*) FROM role_permission rp JOIN help_permission h ON h.permission_id=rp.permission_id
			 WHERE h.action='help.capability.manage')`).Scan(&actualPermission, &actualGrants)
		if err != nil || actualPermission != permission || actualGrants != grants {
			t.Fatalf("permission/grants=%d/%d want %d/%d: %v", actualPermission, actualGrants, permission, grants, err)
		}
	}
	rollback := func() error {
		contents, err := os.ReadFile(migrations[index].downPath)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
		return executeRollbackFile(ctx, conn.Conn(), string(contents), version)
	}
	check(1, 0)
	if err := rollback(); err != nil {
		t.Fatal(err)
	}
	check(0, 0)
	current, err := inspect(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if err := apply(ctx, pool, current, migrations[:index+1], profileSchema); err != nil {
		t.Fatal(err)
	}
	check(1, 0)
	// Migration-owner fixture only, confined to the freshly created test DB.
	// This does not provision a live acceptance identity.
	if _, err := pool.Exec(ctx, `INSERT INTO role_permission(role_id,permission_id,resource_id)
		SELECT r.id,h.permission_id,'00000000-0000-0000-0000-000000000000'
		FROM role r CROSS JOIN help_permission h WHERE r.key='admin' AND h.action='help.capability.manage'`); err != nil {
		t.Fatal(err)
	}
	check(1, 1)
	if err := rollback(); err == nil || !strings.Contains(err.Error(), "explicit assignments") {
		t.Fatalf("assigned permission rollback should fail, got %v", err)
	}
	check(1, 1)
	assertDisposition(t, ctx, pool, version, dispositionApplied)
}
