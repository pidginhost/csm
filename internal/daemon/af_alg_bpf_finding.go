//go:build linux

package daemon

import (
	"fmt"
	"strconv"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/kmitigation/catalog/afalgblock"
)

// afAlgBPFFinding builds the finding for one AF_ALG kernel event. The
// verdict says whether the kernel refused the socket (enforce) or only
// reported it (observe mode).
func afAlgBPFFinding(ev checks.AFAlgEvent, v kmitigation.Verdict) alert.Finding {
	f := afAlgBPFReport(ev, v)
	f.Message += " exe=" + ev.Exe
	return f
}

// afAlgBPFReport is afAlgBPFFinding without the executable in the message,
// the base of a summary whose repeats may come from several processes.
func afAlgBPFReport(ev checks.AFAlgEvent, v kmitigation.Verdict) alert.Finding {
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
		Message:   fmt.Sprintf("AF_ALG socket %s by uid=%s", activity, ev.UID),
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

// afAlgAlerts coalesces the AF_ALG block's findings the way every catalog
// entry's are.
func afAlgAlerts(alertCh chan<- alert.Finding) *mitigationAlerts {
	return &mitigationAlerts{
		id:      afalgblock.Entry.ID,
		alertCh: alertCh,
		finding: func(e kmitigation.Event) alert.Finding {
			return afAlgBPFFinding(afAlgEventFromMitigation(e), e.Verdict)
		},
		report: func(e kmitigation.Event) alert.Finding {
			return afAlgBPFReport(afAlgEventFromMitigation(e), e.Verdict)
		},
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
