package usecase

import (
	"context"

	"github.com/example/ms-rbac-service/internal/domain/repository"
)

// Only the explicitly composed local operator command may call this port.
func GrantCAP77Fixture(ctx context.Context, store repository.CAP77FixtureGrantStore, in repository.CAP77FixtureGrant) (repository.CAP77FixtureReceipt, error) {
	if store == nil || !in.Valid() || ctx.Err() != nil {
		return repository.CAP77FixtureReceipt{}, repository.ErrCAP77FixtureDenied
	}
	out, err := store.GrantCAP77Fixture(ctx, in)
	if err != nil {
		return repository.CAP77FixtureReceipt{}, err
	}
	if out.Schema != "rbac.cap77-fixture-grant.v1" || out.RunID != in.RunID ||
		out.Database != in.Database() || out.PrincipalID != in.PrincipalID ||
		out.Role != "admin" || out.Permission != repository.CAP77FixturePermission || out.Operator != in.Operator {
		return repository.CAP77FixtureReceipt{}, repository.ErrCAP77FixtureDenied
	}
	return out, nil
}
