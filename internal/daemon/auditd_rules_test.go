package daemon

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/auditd"
)

// The daemon's sandbox cannot write /etc/audit, so the rules go through csm
// audit-rules-deploy in a transient unit.
func TestAuditRulesDeployRunsOutsideTheSandbox(t *testing.T) {
	var calls []helperCall
	if err := runAuditRulesDeploy(context.Background(), "/opt/csm/csm", systemdRunFound, fakeHelper(&calls, nil)); err != nil {
		t.Fatal(err)
	}
	last := calls[len(calls)-1]
	if last.name != "/usr/bin/systemd-run" || !slices.Equal(last.args[len(last.args)-3:], []string{"--", "/opt/csm/csm", auditd.DeployCommand}) {
		t.Fatalf("helper run = %+v, want the deploy command through systemd-run", last)
	}
	for _, arg := range last.args {
		// The kernel resolves -w and -F dir= paths in the mount namespace of
		// the process that loads them; a private view would watch the wrong files.
		for _, mounts := range []string{"--property=Protect", "--property=Private", "--property=ReadWritePaths", "--property=ReadOnlyPaths"} {
			if len(arg) >= len(mounts) && arg[:len(mounts)] == mounts {
				t.Errorf("%s gives the rule loader its own view of the filesystem", arg)
			}
		}
	}
}

func TestAuditRulesDeployReportsHelperFailure(t *testing.T) {
	var calls []helperCall
	want := errors.New("augenrules failed")
	lookPath := func(string) (string, error) { return "", errors.New("not found") }
	if err := runAuditRulesDeploy(context.Background(), "/opt/csm/csm", lookPath, fakeHelper(&calls, want)); !errors.Is(err, want) {
		t.Fatalf("err = %v, want the helper's failure", err)
	}
}
