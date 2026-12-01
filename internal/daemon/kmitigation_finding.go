package daemon

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/kmitigation"
)

// kernelMitigationFinding builds the shared finding for one event from a
// catalog entry the daemon's generic loop runs. Entries with an owner, such
// as the AF_ALG socket block, build their own.
func kernelMitigationFinding(e kmitigation.Entry, ev kmitigation.Event) alert.Finding {
	f := kernelMitigationReport(e, ev)
	field, identity := "exe", ev.Exe
	if ev.Exe == "" {
		field, identity = "comm", ev.Comm
	}
	quoted := strconv.Quote(identity)
	f.Message += " " + field + "=" + quoted[1:len(quoted)-1]
	return f
}

func kernelMitigationReport(e kmitigation.Entry, ev kmitigation.Event) alert.Finding {
	verdict, outcome := "observed", "CSM reported this call without refusing it (detect mode)."
	if ev.Verdict.Refused() {
		verdict, outcome = "refused", "The kernel refused this call (block mode)."
	}
	seen := ev.SeenAt
	if seen.IsZero() {
		seen = time.Now()
	}
	return alert.Finding{
		Severity:  alert.Critical,
		Check:     "kernel_mitigation",
		Message:   fmt.Sprintf("%s exploit precondition %s: uid=%d", strings.Join(e.CVEs, ", "), verdict, ev.UID),
		TenantID:  checks.HostingAccountForUser(checks.LookupUser(ev.UID)),
		Timestamp: seen,
		Details: fmt.Sprintf("Kernel mitigation %s: %s.\nuid=%d pid=%d ppid=%d comm=%q parent=%q exe=%q\n%s",
			e.ID, e.Summary, ev.UID, ev.PID, ev.PPID, ev.Comm, ev.ParentComm, ev.Exe, outcome),
	}
}
