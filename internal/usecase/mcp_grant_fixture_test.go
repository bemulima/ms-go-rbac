package usecase

import (
	"context"
	"testing"

	"github.com/example/ms-rbac-service/internal/domain"
)

type grantFixtureFunc func(context.Context, string, domain.MCPGrantFixtureIntent) (domain.MCPGrantFixtureReceipt, error)

func (f grantFixtureFunc) ApplyMCPGrantFixture(ctx context.Context, ns string, p domain.MCPGrantFixtureIntent) (domain.MCPGrantFixtureReceipt, error) {
	return f(ctx, ns, p)
}

const grantGateway = "https://127.0.0.1:8443"
const grantRole = "11111111-1111-4111-8111-111111111111"
const grantPermission = "22222222-2222-4222-8222-222222222222"

func grantBool(v bool) *bool { return &v }
func TestMCPGrantFixtureOriginalAbsentAndPresent(t *testing.T) {
	for _, original := range []bool{false, true} {
		present := original
		store := grantFixtureFunc(func(_ context.Context, ns string, p domain.MCPGrantFixtureIntent) (domain.MCPGrantFixtureReceipt, error) {
			if ns != "run" {
				t.Fatal("wrong namespace")
			}
			r := domain.MCPGrantFixtureReceipt{Scope: "courses:read", RoleID: grantRole, PermissionID: grantPermission, Before: present, Present: present}
			if p.DesiredPresent != nil {
				if p.Command.ExpectedPresent == nil || *p.Command.ExpectedPresent != present {
					t.Fatal("unexpected state")
				}
				present = *p.DesiredPresent
				r.Present = present
			}
			return r, nil
		})
		run := func(action string, p domain.MCPGrantFixtureCommand) domain.MCPGrantFixtureReceipt {
			r, err := ApplyMCPGrantFixture(context.Background(), store, "disposable", "run", grantGateway, action, p)
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		before := run("inspect", domain.MCPGrantFixtureCommand{Scope: "courses:read"})
		p := domain.MCPGrantFixtureCommand{Scope: "courses:read", RoleID: before.RoleID, PermissionID: before.PermissionID, ExpectedPresent: grantBool(before.Present)}
		r := run("grant", p)
		if !r.Present {
			t.Fatal("grant")
		}
		p.ExpectedPresent = grantBool(true)
		r = run("remove", p)
		if r.Present {
			t.Fatal("remove")
		}
		p.ExpectedPresent = grantBool(false)
		p.OriginalPresent = grantBool(original)
		r = run("restore", p)
		if r.Present != original {
			t.Fatal("restore changed original")
		}
	}
}
func TestMCPGrantFixtureRejectsWidenedScopeMissingCASAndForeignTarget(t *testing.T) {
	store := grantFixtureFunc(func(context.Context, string, domain.MCPGrantFixtureIntent) (domain.MCPGrantFixtureReceipt, error) {
		t.Fatal("invalid intent reached store")
		return domain.MCPGrantFixtureReceipt{}, nil
	})
	p := domain.MCPGrantFixtureCommand{Scope: "courses:read", RoleID: grantRole, PermissionID: grantPermission, ExpectedPresent: grantBool(true)}
	for _, action := range []string{"inspect", "restore", "unknown"} {
		if _, err := ApplyMCPGrantFixture(context.Background(), store, "disposable", "run", grantGateway, action, p); err == nil {
			t.Fatal("invalid action admitted")
		}
	}
	for _, change := range []func(*domain.MCPGrantFixtureCommand){func(p *domain.MCPGrantFixtureCommand) { p.Scope = "workspace:write" }, func(p *domain.MCPGrantFixtureCommand) { p.ExpectedPresent = nil }, func(p *domain.MCPGrantFixtureCommand) { p.RoleID = "other" }, func(p *domain.MCPGrantFixtureCommand) { p.OriginalPresent = grantBool(false) }} {
		q := p
		change(&q)
		if _, err := ApplyMCPGrantFixture(context.Background(), store, "disposable", "run", grantGateway, "remove", q); err == nil {
			t.Fatal("invalid grant admitted")
		}
	}
	if _, err := ApplyMCPGrantFixture(context.Background(), store, "persistent", "run", grantGateway, "remove", p); err == nil {
		t.Fatal("persistent mutation admitted")
	}
}
func TestMCPGrantFixtureRejectsReceiptDrift(t *testing.T) {
	p := domain.MCPGrantFixtureCommand{Scope: "courses:read", RoleID: grantRole, PermissionID: grantPermission, ExpectedPresent: grantBool(true)}
	for _, r := range []domain.MCPGrantFixtureReceipt{{Scope: p.Scope, RoleID: grantPermission, PermissionID: grantPermission, Before: true, Present: false}, {Scope: p.Scope, RoleID: grantRole, PermissionID: grantPermission, Before: false, Present: false}, {Scope: p.Scope, RoleID: grantRole, PermissionID: grantPermission, Before: true, Present: true}} {
		store := grantFixtureFunc(func(context.Context, string, domain.MCPGrantFixtureIntent) (domain.MCPGrantFixtureReceipt, error) {
			return r, nil
		})
		if _, err := ApplyMCPGrantFixture(context.Background(), store, "disposable", "run", grantGateway, "remove", p); err == nil {
			t.Fatal("drift accepted")
		}
	}
}
