package domain

import "testing"

func TestHelpMCPScopesRequireExactPermissionMapping(t *testing.T) {
	for _, v := range []struct{ scope, permission string }{{"help:read", "mcp.help.read"}, {"help:search", "mcp.help.search"}} {
		p, ok := MCPStudentScopePermission(v.scope)
		if !ok || p != v.permission {
			t.Fatalf("invalid scope mapping %s", v.scope)
		}
	}
	if _, ok := MCPStudentScopePermission("help:write"); ok {
		t.Fatal("write scope admitted")
	}
	if !ValidMCPStudentScopeSet([]string{"courses:read", "help:read", "help:search"}) || ValidMCPStudentScopeSet([]string{"help:search", "help:read"}) {
		t.Fatal("invalid scope ordering")
	}
}
