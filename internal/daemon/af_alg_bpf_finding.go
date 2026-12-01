//go:build linux

package daemon

import (
	"fmt"
	"strconv"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/kmitigation"
)

// afAlgBPFFinding builds the finding for one AF_ALG kernel event. The
// verdict says whether the kernel refused the socket (enforce) or only
// reported it (observe mode).
func afAlgBPFFinding(ev checks.AFAlgEvent, v kmitigation.Verdict) alert.Finding {
	activity := "opened"
	outcome := "This call was REFUSED by the kernel-side BPF LSM program; investigate\n" +
		"the offending process immediately."
	if !v.Refused() {
		activity = "attempt"
		outcome = "In observe mode, CSM did not refuse this call. Investigate\n" +
			"the offending process immediately."
	}
	return alert.Finding{
		Severity:  alert.Critical,
		Check:     "af_alg_socket_use",
		Message:   fmt.Sprintf("AF_ALG socket %s by uid=%s exe=%s", activity, ev.UID, ev.Exe),
		TenantID:  checks.AFAlgOwner(ev),
		Timestamp: time.Now(),
		Details: fmt.Sprintf(
			"Live BPF LSM detection: uid=%s comm=%q exe=%q pid=%s\n"+
				"AF_ALG is essentially never used by cPanel/PHP workloads. This is\n"+
				"the kernel-level exploit signature for CVE-2026-31431 (\"Copy Fail\").\n%s",
			ev.UID, ev.Comm, ev.Exe, ev.PID, outcome,
		),
	}
}

// afAlgEventFromMitigation maps a kernel event onto the shape the audit
// listener and reactToAFAlgEvent already use.
func afAlgEventFromMitigation(e kmitigation.Event) checks.AFAlgEvent {
	return checks.AFAlgEvent{
		Timestamp: fmt.Sprintf("%d.%09d", e.SeenAt.Unix(), e.SeenAt.Nanosecond()),
		PID:       strconv.FormatUint(uint64(e.PID), 10),
		UID:       strconv.FormatUint(uint64(e.UID), 10),
		Comm:      e.Comm,
		Exe:       e.Exe,
	}
}
