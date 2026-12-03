package daemon

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/processctx"
)

// rootHooks names where the kernel saw the process, by HOOK_* value.
var rootHooks = map[uint8]string{
	1: "starting a child process",
	2: "exec attempt",
	3: "setuid call",
	4: "process exit",
	5: "monitor start",
	6: "kernel helper exec attempt",
	7: "credential commit",
}

// unexplainedRootFinding is a window's first finding: the report plus the
// executable's dentry name, never a path.
func unexplainedRootFinding(ev kmitigation.Event) alert.Finding {
	f := unexplainedRootReport(ev)
	t, _ := parseRootTail(ev.Tail)
	field, identity := "exe", ev.Exe
	if t.Reason&rootReasonHelperFile != 0 {
		field = "file"
	}
	if ev.Exe == "" {
		field, identity = "comm", ev.Comm
	}
	f.Message += " " + field + "=" + strconv.Quote(identity)
	return f
}

// unexplainedRootSeverity is Critical unless a full table is the only
// explanation besides a missing slot: a full table alone can make a
// legitimate root process look unvouched.
func unexplainedRootSeverity(t rootTail) alert.Severity {
	if t.Reason&rootReasonTableFull != 0 && t.Reason&(rootReasonUserMismatch|rootReasonHelperFile) == 0 {
		return alert.High
	}
	return alert.Critical
}

// unexplainedRootClass gives events the same class when their findings
// share a severity and a message, so one coalescing window holds them.
func unexplainedRootClass(ev kmitigation.Event) uint8 {
	t, _ := parseRootTail(ev.Tail)
	class := t.Reason & rootReasonHelperFile
	if unexplainedRootSeverity(t) == alert.Critical {
		class |= 1
	}
	return class
}

// unexplainedRootReport is the base of every finding and summary. ev.UID is
// the attributed account, which the decoder set.
func unexplainedRootReport(ev kmitigation.Event) alert.Finding {
	t, _ := parseRootTail(ev.Tail)
	msg := fmt.Sprintf("Process holds root that no exec, setuid call or kernel helper granted: uid=%d", ev.UID)
	if unexplainedRootSeverity(t) == alert.High {
		msg = fmt.Sprintf("CSM could not verify how this process obtained root: uid=%d", ev.UID)
	} else if t.Reason&rootReasonHelperFile != 0 {
		msg = fmt.Sprintf("Kernel attempted to start a helper with unsafe file ownership or permissions: owner uid=%d", ev.UID)
	}
	return alert.Finding{
		Severity:  unexplainedRootSeverity(t),
		Check:     "unexplained_root",
		Message:   msg,
		TenantID:  checks.HostingAccountForUser(checks.LookupUser(ev.UID)),
		Timestamp: ev.SeenAt,
		Details:   unexplainedRootDetails(ev, t),
	}
}

func unexplainedRootDetails(ev kmitigation.Event, t rootTail) string {
	hook := rootHooks[t.Hook]
	if hook == "" {
		hook = fmt.Sprintf("hook %d", t.Hook)
	}
	fileField := "exe"
	var why []string
	if t.Reason&rootReasonNoRecord != 0 && unexplainedRootSeverity(t) == alert.Critical {
		why = append(why, "No exec of a setuid or file-capability program, permitted setuid call or kernel helper gave this process root.")
	}
	if t.Reason&rootReasonUserMismatch != 0 {
		why = append(why, fmt.Sprintf("The process's user ID was changed without the kernel's account switch (account record uid=%d).", t.UserUID))
	}
	if t.Reason&rootReasonHelperFile != 0 {
		fileField = "file"
		why = append(why, fmt.Sprintf("The kernel attempted to start a helper from a file owned by uid %d with mode %04o.", t.FileUID, t.FileMode&0o7777))
	}
	if t.Reason&rootReasonTableFull != 0 {
		why = append(why, "CSM's tracking table was full when it tried to record this process, so a legitimate root process can also cause this; restarting CSM resizes the table.")
	}
	attributed := "No hosting account could be identified."
	if uid, from := t.attribute(); from != "" {
		attributed = fmt.Sprintf("Attributed to uid %d from %s.", uid, from)
	}
	action := "Treat the host as compromised: isolate it, keep memory and logs, and rebuild it from known-good media."
	if unexplainedRootSeverity(t) == alert.High {
		action = "Check the process and its parent to verify how it obtained root."
	} else if t.Reason&rootReasonHelperFile != 0 {
		action = "Verify the helper file and whether the kernel executed it."
	}
	return strings.Join([]string{
		"Seen at: " + hook,
		"Why: " + strings.Join(why, " "),
		fmt.Sprintf("Process: pid=%d tid=%d ppid=%d comm=%q parent=%q %s=%q", ev.PID, t.TID, ev.PPID, ev.Comm, ev.ParentComm, fileField, ev.Exe),
		fmt.Sprintf("Credentials: uid=%d euid=%d suid=%d fsuid=%d, acting euid=%d", t.UID, t.EUID, t.SUID, t.FSUID, t.SubEUID),
		attributed,
		action,
	}, "\n")
}

var rootProcessClock = processctx.NewProcReader(processCtxProcRoot, processCtxProcReadDeadline)

// attachUnexplainedRootProcess adds the cached process tree when the cache
// still holds the same process. The escalated uid differs from the
// exec-time uid the cache holds, so the match skips the uid.
func attachUnexplainedRootProcess(cache *processctx.Cache, f *alert.Finding, ev kmitigation.Event) {
	t, _ := parseRootTail(ev.Tail)
	start, ok := rootProcessClock.StartTimeFromBootNS(t.StartBootNS)
	if !ok {
		return
	}
	pc, _ := cache.MaterializeVerified(int(ev.PID), 0, false, ev.Comm)
	if pc != nil && pc.StartedAt != nil && pc.StartedAt.Equal(start) {
		f.Process = pc
	}
}
