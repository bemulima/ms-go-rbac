package repo

import (
	"context"
	"database/sql"

	"github.com/example/ms-rbac-service/internal/domain"
)

type mcpGrantFixtureOperator struct{ path string }

func NewMCPGrantFixtureOperator(path string) domain.MCPGrantFixtureStore {
	return &mcpGrantFixtureOperator{path: path}
}
func (r *mcpGrantFixtureOperator) ApplyMCPGrantFixture(ctx context.Context, namespace string, intent domain.MCPGrantFixtureIntent) (domain.MCPGrantFixtureReceipt, error) {
	var empty domain.MCPGrantFixtureReceipt
	db, err := openMCPFixtureDB(ctx, r.path, namespace)
	if err != nil {
		return empty, err
	}
	defer func() { _ = db.Close() }()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return empty, errMCPFixtureDB
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.ExecContext(ctx, "SET LOCAL statement_timeout = '10s'"); err != nil {
		return empty, errMCPFixtureDB
	}
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtext('verification-mcp-courses-read'))"); err != nil {
		return empty, errMCPFixtureDB
	}
	out := domain.MCPGrantFixtureReceipt{Scope: "courses:read"}
	rows, e := tx.QueryContext(ctx, `SELECT r.id::text,p.id::text FROM public.role r CROSS JOIN public.permission p WHERE r.key='student' AND p.action='mcp.courses.read' AND p.resource_kind='' FOR KEY SHARE OF r,p`)
	if e != nil {
		return empty, errMCPFixtureDB
	}
	if !rows.Next() || rows.Scan(&out.RoleID, &out.PermissionID) != nil || rows.Next() || rows.Err() != nil {
		rows.Close()
		return empty, errMCPFixtureDB
	}
	rows.Close()
	const resource = "00000000-0000-0000-0000-000000000000"
	read := func() (bool, error) {
		var present bool
		e := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM public.role_permission WHERE role_id=$1::uuid AND permission_id=$2::uuid AND resource_id=$3::uuid)`, out.RoleID, out.PermissionID, resource).Scan(&present)
		return present, e
	}
	out.Before, err = read()
	if err != nil {
		return empty, errMCPFixtureDB
	}
	out.Present = out.Before
	if intent.DesiredPresent != nil {
		p := intent.Command
		if p.ExpectedPresent == nil || p.RoleID != out.RoleID || p.PermissionID != out.PermissionID || *p.ExpectedPresent != out.Before {
			return empty, errMCPFixtureDB
		}
		if *intent.DesiredPresent != out.Before {
			var result sql.Result
			if *intent.DesiredPresent {
				result, err = tx.ExecContext(ctx, `INSERT INTO public.role_permission(role_id,permission_id,resource_id) VALUES ($1::uuid,$2::uuid,$3::uuid)`, out.RoleID, out.PermissionID, resource)
			} else {
				result, err = tx.ExecContext(ctx, `DELETE FROM public.role_permission WHERE role_id=$1::uuid AND permission_id=$2::uuid AND resource_id=$3::uuid`, out.RoleID, out.PermissionID, resource)
			}
			if err != nil {
				return empty, errMCPFixtureDB
			}
			if n, e := result.RowsAffected(); e != nil || n != 1 {
				return empty, errMCPFixtureDB
			}
		}
		out.Present, err = read()
		if err != nil || out.Present != *intent.DesiredPresent {
			return empty, errMCPFixtureDB
		}
	}
	if tx.Commit() != nil {
		return empty, errMCPFixtureDB
	}
	return out, nil
}
