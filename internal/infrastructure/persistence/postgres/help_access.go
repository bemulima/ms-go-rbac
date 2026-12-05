package repo

import (
	"context"
	"time"

	"github.com/example/ms-rbac-service/internal/domain"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This readback never falls back to another tenant or resource scope. Mentor
// is a separately scoped role and must use its own current-owner proof.
type HelpAccessReader struct{ Pool *pgxpool.Pool }

func (r HelpAccessReader) ReadHelpAccess(ctx context.Context, subject string) (domain.HelpAccess, error) {
	if r.Pool == nil {
		return domain.HelpAccess{}, domain.ErrAuthorityUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	const q = `
WITH roles AS (
 SELECT pr.role_id,r.key FROM public.principal_role pr JOIN public.role r ON r.id=pr.role_id
 WHERE pr.principal_id=$1 AND pr.principal_kind=$2 AND pr.tenant_id=$3 AND pr.service_id=$4 AND pr.resource_kind=$5 AND pr.resource_id=$6
),
allowed AS (
 SELECT DISTINCT p.action FROM roles r
 JOIN public.role_permission rp ON rp.role_id=r.role_id AND rp.resource_id=$6
 JOIN public.permission p ON p.id=rp.permission_id AND p.resource_kind=''
 JOIN public.help_permission h ON h.permission_id=p.id AND h.action=p.action
 WHERE NOT EXISTS(SELECT 1 FROM public.principal_override o WHERE o.principal_id=$1 AND o.principal_kind=$2 AND o.permission_id=p.id AND o.effect='deny')
)
SELECT (SELECT count(*) FROM roles),COALESCE((SELECT min(key) FROM roles),''),
 COALESCE((SELECT array_agg(action ORDER BY action) FROM allowed),ARRAY[]::text[])
`
	var count int64
	out := domain.HelpAccess{SchemaVersion: domain.HelpAccessSchema, Subject: subject}
	if err := r.Pool.QueryRow(ctx, q, subject, string(defaultRoleKind), defaultTenantID, defaultServiceID, defaultScopeKind, defaultResourceID).Scan(&count, &out.Role, &out.Permissions); err != nil || count > 1 || ctx.Err() != nil {
		return domain.HelpAccess{}, domain.ErrAuthorityUnavailable
	}
	return out, nil
}
