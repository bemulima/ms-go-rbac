package usecase

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/example/ms-rbac-service/internal/domain"
)

var ErrMCPGrantFixtureDenied = errors.New("disposable MCP grant fixture denied")
var mcpGrantNamespace = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
var mcpGrantUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func validMCPGrantID(id string) bool {
	return mcpGrantUUID.MatchString(id) && id != "00000000-0000-0000-0000-000000000000"
}
func validMCPGrantGateway(gateway string) bool {
	u, err := url.Parse(gateway)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.String() != gateway || strings.ContainsAny(gateway, "#\\") {
		return false
	}
	port, err := strconv.Atoi(u.Port())
	return err == nil && port > 0 && port <= 65535 && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")
}

// The usecase never exposes arbitrary role or permission mutation. Callers must
// hold the disposable runtime lease and retain the original inspection receipt.
func ApplyMCPGrantFixture(ctx context.Context, store domain.MCPGrantFixtureStore, mode, namespace, gateway, action string, p domain.MCPGrantFixtureCommand) (domain.MCPGrantFixtureReceipt, error) {
	var empty domain.MCPGrantFixtureReceipt
	if ctx == nil || ctx.Err() != nil || store == nil || mode != "disposable" || !mcpGrantNamespace.MatchString(namespace) || !validMCPGrantGateway(gateway) || p.Scope != "courses:read" {
		return empty, ErrMCPGrantFixtureDenied
	}
	intent := domain.MCPGrantFixtureIntent{Command: p}
	if action == "inspect" {
		if p.RoleID != "" || p.PermissionID != "" || p.ExpectedPresent != nil || p.OriginalPresent != nil {
			return empty, ErrMCPGrantFixtureDenied
		}
	} else {
		if !validMCPGrantID(p.RoleID) || !validMCPGrantID(p.PermissionID) || p.ExpectedPresent == nil {
			return empty, ErrMCPGrantFixtureDenied
		}
		var desired bool
		switch action {
		case "grant":
			desired = true
		case "remove":
			desired = false
		case "restore":
			if p.OriginalPresent == nil {
				return empty, ErrMCPGrantFixtureDenied
			}
			desired = *p.OriginalPresent
		default:
			return empty, ErrMCPGrantFixtureDenied
		}
		if action != "restore" && p.OriginalPresent != nil {
			return empty, ErrMCPGrantFixtureDenied
		}
		intent.DesiredPresent = &desired
	}
	out, err := store.ApplyMCPGrantFixture(ctx, namespace, intent)
	if err != nil || out.Scope != p.Scope || !validMCPGrantID(out.RoleID) || !validMCPGrantID(out.PermissionID) {
		return empty, ErrMCPGrantFixtureDenied
	}
	if intent.DesiredPresent == nil {
		if out.Present != out.Before {
			return empty, ErrMCPGrantFixtureDenied
		}
	} else if out.RoleID != p.RoleID || out.PermissionID != p.PermissionID || out.Before != *p.ExpectedPresent || out.Present != *intent.DesiredPresent {
		return empty, ErrMCPGrantFixtureDenied
	}
	return out, nil
}
