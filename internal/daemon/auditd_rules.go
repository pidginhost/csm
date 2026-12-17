package daemon

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/pidginhost/csm/internal/auditd"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/systemdrun"
)

// auditRulesDeployTimeout bounds one rule refresh during daemon startup.
const auditRulesDeployTimeout = 30 * time.Second

func deployAuditRules() error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	return runAuditRulesDeploy(context.Background(), binary, exec.LookPath, checks.RunWorkerCommand)
}

// runAuditRulesDeploy writes and loads the audit rules in a transient unit.
// The unit has no filesystem properties: the kernel resolves the rules' paths
// in the mount namespace of the process that loads them, and the stock
// RHEL-family SELinux policy refuses a writable mount of /etc/audit.
func runAuditRulesDeploy(ctx context.Context, binary string, lookPath systemdrun.LookPathFunc, run systemdrun.InputRunnerFunc) error {
	ctx, cancel := context.WithTimeout(ctx, auditRulesDeployTimeout)
	defer cancel()
	if _, err := systemdrun.RunInput(ctx, lookPath, run, systemdrun.Options{RuntimeMax: auditRulesDeployTimeout}, nil, binary, auditd.DeployCommand); err != nil {
		return fmt.Errorf("audit rules deploy: %w", err)
	}
	return nil
}
