package domain

import "context"

const HelpAccessSchema = "rbac.help-access.v1"

type HelpAccess struct {
	SchemaVersion string   `json:"schema_version"`
	Subject       string   `json:"subject"`
	Role          string   `json:"role"`
	Permissions   []string `json:"permissions"`
}
type HelpAccessReader interface {
	ReadHelpAccess(context.Context, string) (HelpAccess, error)
}

func ValidHelpPermission(permission string) bool {
	switch permission {
	case "help.catalog.read", "help.topic.read", "help.article.read", "help.search.read", "help.category.manage", "help.topic.manage", "help.capability.manage", "help.article.manage", "help.translation.manage", "help.alias.manage", "help.condition.manage", "help.catalog.preview", "help.catalog.validate", "help.catalog.publish", "help.catalog.rollback", "help.audit.read", "help.analytics.read", "mcp.help.read", "mcp.help.search":
		return true
	}
	return false
}
