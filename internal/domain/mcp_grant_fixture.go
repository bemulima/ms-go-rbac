package domain

import "context"

// MCPGrantFixtureCommand controls only the disposable default Student catalog permission.
type MCPGrantFixtureCommand struct {
	Scope           string `json:"scope"`
	RoleID          string `json:"role_id,omitempty"`
	PermissionID    string `json:"permission_id,omitempty"`
	ExpectedPresent *bool  `json:"expected_present,omitempty"`
	OriginalPresent *bool  `json:"original_present,omitempty"`
}

type MCPGrantFixtureIntent struct {
	Command        MCPGrantFixtureCommand
	DesiredPresent *bool
}

type MCPGrantFixtureReceipt struct {
	Scope        string `json:"scope"`
	RoleID       string `json:"role_id"`
	PermissionID string `json:"permission_id"`
	Before       bool   `json:"before"`
	Present      bool   `json:"present"`
}

type MCPGrantFixtureStore interface {
	ApplyMCPGrantFixture(context.Context, string, MCPGrantFixtureIntent) (MCPGrantFixtureReceipt, error)
}
