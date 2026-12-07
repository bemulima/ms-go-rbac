package cli

import (
	"context"
	"io"
)

func operations() []operation {
	return []operation{
		{"rbac get-role", "Inspect the owner's role for an authorized principal", "user-id", "", func(ctx context.Context, v values, _ io.Reader) (any, error) {
			return OwnerRequest(ctx, "GET", "/api/rbac/v1/principal-role/get?user_id="+v["user-id"], nil, true)
		}},
	}
}
