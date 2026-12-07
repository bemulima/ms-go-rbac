package cli

import (
	"context"
	"io"
)

func operations() []operation {
	return []operation{
		{"rbac inspect-mcp-grant", "Inspect the exact disposable Student public catalog permission", "input", "", mcpGrantFixture("inspect")},
		{"rbac grant-mcp-scope", "Grant the exact disposable Student public catalog permission", "input", "", mcpGrantFixture("grant")},
		{"rbac remove-mcp-scope", "Remove the exact disposable Student public catalog permission", "input", "", mcpGrantFixture("remove")},
		{"rbac restore-mcp-scope", "Restore the original disposable Student public catalog permission", "input", "", mcpGrantFixture("restore")},
		{"rbac get-role", "Inspect the owner's role for an authorized principal", "user-id", "", func(ctx context.Context, v values, _ io.Reader) (any, error) {
			return OwnerRequest(ctx, "GET", "/api/rbac/v1/principal-role/get?user_id="+v["user-id"], nil, true)
		}},
	}
}
