package repo

import (
	"context"

	"github.com/example/ms-rbac-service/internal/domain/repository"
	"github.com/jackc/pgx/v5"
)

// GrantCAP77Fixture authorizes exactly the existing sole synthetic Admin
// in a named disposable DB. The Help owner reads global role permissions,
// so this intentionally adds the one permission to the isolated Admin role,
// never a principal override or an execution grant. No role is changed.
func (r *PrincipalRoleRepository) GrantCAP77Fixture(ctx context.Context, in repository.CAP77FixtureGrant) (out repository.CAP77FixtureReceipt, err error) {
	if r == nil || r.pool == nil || !in.Valid() {
		return out, repository.ErrCAP77FixtureDenied
	}
	err = withTx(ctx, r.pool, func(tx pgx.Tx) error {
		var db, user string
		var super bool
		if err := tx.QueryRow(ctx, `SELECT current_database(),current_user,rolsuper
			FROM pg_roles WHERE rolname=current_user`).Scan(&db, &user, &super); err != nil {
			return err
		}
		if db != in.Database() || user != in.DatabaseUser || super {
			return repository.ErrCAP77FixtureDenied
		}
		// Freeze role/permission assignments for admission and the one write.
		if _, err := tx.Exec(ctx, "SET LOCAL lock_timeout='2s'"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `LOCK TABLE public.permission,public.help_permission,public.role,
			public.principal_role,public.role_permission,public.service_permission,public.principal_override
			IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		var adminCount, subjectCount, boundCount int64
		if err := tx.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM principal_role pr JOIN role r ON r.id=pr.role_id WHERE r.key='admin'),
			(SELECT count(*) FROM principal_role WHERE principal_id=$1),
			(SELECT count(*) FROM principal_role pr JOIN role r ON r.id=pr.role_id
			 WHERE pr.principal_id=$1 AND pr.principal_kind=$2 AND pr.tenant_id=$3 AND pr.service_id=$4
			 AND pr.resource_kind=$5 AND pr.resource_id=$6 AND r.key='admin')`,
			in.PrincipalID, string(defaultRoleKind), defaultTenantID, defaultServiceID, defaultScopeKind, defaultResourceID).
			Scan(&adminCount, &subjectCount, &boundCount); err != nil {
			return err
		}
		if adminCount != 1 || subjectCount != 1 || boundCount != 1 {
			return repository.ErrCAP77FixtureDenied
		}
		var roleID, permissionID string
		if err := tx.QueryRow(ctx, `SELECT r.id::text,p.id::text FROM role r CROSS JOIN help_permission h
			JOIN permission p ON p.id=h.permission_id AND p.action=h.action AND p.resource_kind=''
			WHERE r.key='admin' AND h.action=$1`, repository.CAP77FixturePermission).Scan(&roleID, &permissionID); err != nil {
			return err
		}
		var unsafe bool
		if err := tx.QueryRow(ctx, `SELECT
			EXISTS(SELECT 1 FROM role_permission WHERE permission_id=$1 AND (role_id<>$2 OR resource_id<>$3))
			OR EXISTS(SELECT 1 FROM service_permission WHERE permission_id=$1)
			OR EXISTS(SELECT 1 FROM principal_override WHERE permission_id=$1)`,
			permissionID, roleID, defaultResourceID).Scan(&unsafe); err != nil {
			return err
		}
		if unsafe {
			return repository.ErrCAP77FixtureDenied
		}
		tag, err := tx.Exec(ctx, `INSERT INTO role_permission(role_id,permission_id,resource_id)
			VALUES($1,$2,$3) ON CONFLICT(role_id,permission_id,resource_id) DO NOTHING`,
			roleID, permissionID, defaultResourceID)
		if err != nil {
			return err
		}
		out = repository.CAP77FixtureReceipt{
			Schema: "rbac.cap77-fixture-grant.v1", RunID: in.RunID, Database: db,
			PrincipalID: in.PrincipalID, Role: "admin", Permission: repository.CAP77FixturePermission,
			Operator: in.Operator, Inserted: tag.RowsAffected() == 1,
		}
		return nil
	})
	if err != nil {
		return repository.CAP77FixtureReceipt{}, err
	}
	return out, nil
}
