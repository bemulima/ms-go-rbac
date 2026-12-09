package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"testing"

	"github.com/example/ms-rbac-service/internal/domain/repository"
)

type fakeGrant struct {
	calls int
}

func (f *fakeGrant) GrantCAP77Fixture(_ context.Context, in repository.CAP77FixtureGrant) (repository.CAP77FixtureReceipt, error) {
	f.calls++
	return repository.CAP77FixtureReceipt{
		Schema: "rbac.cap77-fixture-grant.v1", RunID: in.RunID, Database: in.Database(),
		PrincipalID: in.PrincipalID, Role: "admin", Permission: repository.CAP77FixturePermission,
		Operator: in.Operator, Inserted: true,
	}, nil
}

func TestCAP77FixtureCLIAdmission(t *testing.T) {
	args := []string{"--run-id", "cap77test", "--principal-id", "11111111-1111-4111-8111-111111111111",
		"--database-user", "fixture_owner", "--operator", "local-test", "--database", "lw_help_test_cap77test_rbac"}
	env := map[string]string{
		"APP_ENV": "local-operator", "RBAC_CAP77_FIXTURE": "enabled",
		"RBAC_CAP77_FIXTURE_APPROVAL": "DISPOSABLE_ONLY", "HELP74_ISOLATED_RUN": "cap77test", "DB_DSN": "private",
	}
	store := &fakeGrant{}
	opens := 0
	open := func(_ context.Context, _ string, _ repository.CAP77FixtureGrant) (repository.CAP77FixtureGrantStore, func(), error) {
		opens++
		return store, func() {}, nil
	}
	get := func(key string) string { return env[key] }
	for _, key := range []string{"APP_ENV", "RBAC_CAP77_FIXTURE", "RBAC_CAP77_FIXTURE_APPROVAL", "HELP74_ISOLATED_RUN", "DB_DSN"} {
		old := env[key]
		delete(env, key)
		if err := run(args, get, io.Discard, open); err == nil {
			t.Fatalf("missing %s accepted", key)
		}
		env[key] = old
	}
	canonical := append([]string(nil), args...)
	canonical[len(canonical)-1] = "lw_rbac"
	if err := run(canonical, get, io.Discard, open); err == nil {
		t.Fatal("canonical database accepted")
	}
	if err := run(append(append([]string(nil), args...), "--permission", "help.capability.execute"), get, io.Discard, open); err == nil {
		t.Fatal("arbitrary permission accepted")
	}
	if opens != 0 || store.calls != 0 {
		t.Fatal("denied command reached owner")
	}
	var out bytes.Buffer
	if err := run(args, get, &out, open); err != nil {
		t.Fatal(err)
	}
	var receipt repository.CAP77FixtureReceipt
	if err := json.Unmarshal(out.Bytes(), &receipt); err != nil || opens != 1 || store.calls != 1 ||
		receipt.Permission != repository.CAP77FixturePermission || receipt.Database != "lw_help_test_cap77test_rbac" {
		t.Fatalf("unexpected receipt: %+v, %v", receipt, err)
	}
}

func TestCAP77FixtureCLIDeniesNonlocalAndCanonicalDSN(t *testing.T) {
	in := repository.CAP77FixtureGrant{
		RunID: "cap77test", PrincipalID: "11111111-1111-4111-8111-111111111111",
		DatabaseUser: "fixture_owner", Operator: "test",
	}
	for _, dsn := range []string{
		"postgres://fixture_owner@192.0.2.1:5432/lw_help_test_cap77test_rbac?sslmode=disable",
		"postgres://fixture_owner@127.0.0.1:5432/lw_rbac?sslmode=disable",
		"postgres://other@127.0.0.1:5432/lw_help_test_cap77test_rbac?sslmode=disable",
	} {
		if _, closeStore, err := openDatabase(context.Background(), dsn, in); err == nil {
			closeStore()
			t.Fatal("unexpected DSN admitted")
		}
	}
}
