package main

import (
	"fmt"
	"io"

	"github.com/pidginhost/csm/internal/auditd"
)

// runAuditRulesDeploy is `csm audit-rules-deploy`, the daemon's helper for
// refreshing the auditd rules outside its own sandbox.
func runAuditRulesDeploy(deploy func() error, errOut io.Writer) int {
	if err := deploy(); err != nil {
		_, _ = fmt.Fprintln(errOut, auditd.DeployCommand+":", err)
		return 1
	}
	return 0
}
