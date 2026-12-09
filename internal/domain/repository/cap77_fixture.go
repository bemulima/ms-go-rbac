package repository

import (
	"context"
	"errors"
	"regexp"
)

const CAP77FixturePermission = "help.capability.manage"

var ErrCAP77FixtureDenied = errors.New("CAP77 isolated fixture grant denied")
var cap77FixtureRun = regexp.MustCompile(`^[a-z0-9]{6,20}$`)
var cap77FixturePrincipal = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
var cap77FixtureUser = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)
var cap77FixtureOperator = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// A task-local, explicit operator command. It never accepts a role or
// permission from a caller and cannot be used against canonical lw_rbac.
type CAP77FixtureGrant struct {
	RunID        string
	PrincipalID  string
	DatabaseUser string
	Operator     string
}

func (in CAP77FixtureGrant) Database() string {
	return "lw_help_test_" + in.RunID + "_rbac"
}

func (in CAP77FixtureGrant) Valid() bool {
	return cap77FixtureRun.MatchString(in.RunID) &&
		cap77FixturePrincipal.MatchString(in.PrincipalID) &&
		cap77FixtureUser.MatchString(in.DatabaseUser) &&
		cap77FixtureOperator.MatchString(in.Operator)
}

type CAP77FixtureReceipt struct {
	Schema      string `json:"schema"`
	RunID       string `json:"run_id"`
	Database    string `json:"database"`
	PrincipalID string `json:"principal_id"`
	Role        string `json:"role"`
	Permission  string `json:"permission"`
	Operator    string `json:"operator"`
	Inserted    bool   `json:"inserted"`
}

type CAP77FixtureGrantStore interface {
	GrantCAP77Fixture(context.Context, CAP77FixtureGrant) (CAP77FixtureReceipt, error)
}
