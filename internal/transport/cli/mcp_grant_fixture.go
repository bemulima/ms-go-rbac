package cli

import (
	"context"
	"encoding/json"
	"io"
	"strings"

	"github.com/example/ms-rbac-service/internal/domain"
	"github.com/example/ms-rbac-service/internal/usecase"
)

type mcpGrantFixtureStoreKey struct{}

func WithMCPGrantFixtureStore(ctx context.Context, store domain.MCPGrantFixtureStore) context.Context {
	return context.WithValue(ctx, mcpGrantFixtureStoreKey{}, store)
}
func mcpGrantFixture(action string) handler {
	return func(ctx context.Context, v values, in io.Reader) (any, error) {
		target, err := LoadTarget()
		if err != nil || target.Mode != "disposable" || v["input"] != "-" {
			return nil, usecase.ErrMCPGrantFixtureDenied
		}
		store, ok := ctx.Value(mcpGrantFixtureStoreKey{}).(domain.MCPGrantFixtureStore)
		if !ok || store == nil {
			return nil, usecase.ErrMCPGrantFixtureDenied
		}
		raw, err := io.ReadAll(io.LimitReader(in, 4097))
		if err != nil || len(raw) > 4096 {
			return nil, usecase.ErrMCPGrantFixtureDenied
		}
		var p domain.MCPGrantFixtureCommand
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if dec.Decode(&p) != nil || dec.Decode(new(any)) != io.EOF {
			return nil, usecase.ErrMCPGrantFixtureDenied
		}
		return usecase.ApplyMCPGrantFixture(ctx, store, target.Mode, target.Namespace, target.GatewayURL, action, p)
	}
}
