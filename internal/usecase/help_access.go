package usecase

import (
	"context"
	"strings"

	"github.com/example/ms-rbac-service/internal/domain"
)

type HelpAccessUsecase struct{ Reader domain.HelpAccessReader }

func (u HelpAccessUsecase) ReadHelpAccess(ctx context.Context, subject string) (domain.HelpAccess, error) {
	if ctx == nil || ctx.Err() != nil || !domain.ValidPrincipalID(subject) || subject != strings.ToLower(subject) {
		return domain.HelpAccess{}, domain.ErrUnauthenticated
	}
	if u.Reader == nil {
		return domain.HelpAccess{}, domain.ErrAuthorityUnavailable
	}
	result, err := u.Reader.ReadHelpAccess(ctx, subject)
	if err != nil || ctx.Err() != nil || result.SchemaVersion != domain.HelpAccessSchema || result.Subject != subject {
		return domain.HelpAccess{}, domain.ErrAuthorityUnavailable
	}
	switch result.Role {
	case "", "admin", "moderator", "teacher", "student", "student_pro", "user":
	default:
		return domain.HelpAccess{}, domain.ErrAuthorityUnavailable
	}
	if result.Role == "" && len(result.Permissions) != 0 {
		return domain.HelpAccess{}, domain.ErrAuthorityUnavailable
	}
	seen := map[string]bool{}
	for _, permission := range result.Permissions {
		if !domain.ValidHelpPermission(permission) || seen[permission] {
			return domain.HelpAccess{}, domain.ErrAuthorityUnavailable
		}
		seen[permission] = true
	}
	return result, nil
}
