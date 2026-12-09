package domain

import "testing"

func TestCAP77CapabilityEditorialPermission(t *testing.T) {
	if !ValidHelpPermission("help.capability.manage") {
		t.Fatal("capability editorial permission absent")
	}
	for _, p := range []string{"help.capability.execute", "teacher.goal.create", "help.capability.grant"} {
		if ValidHelpPermission(p) {
			t.Fatalf("unrecognized execution/grant permission accepted: %s", p)
		}
	}
}
