package daemon

import (
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
)

// A process that writes one file in thousands of pieces is evaluated at its
// first write, once per flush while it goes on, and once when it pauses.
func TestSensitiveWritesFoldOneProcessesBurst(t *testing.T) {
	var settled []bool
	evaluate := func(_ SensitiveFileEvent, last checks.SensitiveWrite, done bool) checks.SensitiveWrite {
		settled = append(settled, done)
		last.PID++
		return last
	}
	w := sensitiveWrites{}
	burst := SensitiveFileEvent{PID: 41, Mask: 2, Dev: 1, Ino: 7, Comm: "sh"}
	for range 10000 {
		w.add(burst, evaluate)
	}
	if !slices.Equal(settled, []bool{false}) {
		t.Fatalf("evaluations before the flush = %v, want the first write only", settled)
	}
	w.flush(evaluate)
	if len(settled) != 2 || w[burst].last.PID != 2 {
		t.Fatalf("after the flush: %v, state %+v", settled, w[burst])
	}
	w.flush(evaluate)
	if !slices.Equal(settled, []bool{false, false, true}) || len(w) != 0 {
		t.Fatalf("after a pause: %v, %d writers kept", settled, len(w))
	}
	// Even a lone event can precede the actual write.
	w.add(burst, evaluate)
	w.flush(evaluate)
	if !slices.Equal(settled[3:], []bool{false, true}) || len(w) != 0 {
		t.Fatalf("a single write: %v, %d writers kept", settled, len(w))
	}
	w.add(burst, evaluate)
	w.add(burst, evaluate)
	w.settle(evaluate)
	if !slices.Equal(settled[5:], []bool{false, true}) || len(w) != 0 {
		t.Fatalf("settling at once: %v, %d writers kept", settled, len(w))
	}
}

// One writer's burst never delays another file, process or user.
func TestSensitiveWritesKeepOtherWritersApart(t *testing.T) {
	n := 0
	evaluate := func(_ SensitiveFileEvent, last checks.SensitiveWrite, _ bool) checks.SensitiveWrite { n++; return last }
	w := sensitiveWrites{}
	base := SensitiveFileEvent{PID: 41, Dev: 1, Ino: 7, Comm: "sh"}
	file, pid, uid := base, base, base
	file.Ino, pid.PID, uid.UID = 8, 42, 1000
	for _, ev := range []SensitiveFileEvent{base, base, file, pid, uid, uid} {
		w.add(ev, evaluate)
	}
	if n != 4 {
		t.Fatalf("evaluations = %d, want one per writer and file", n)
	}
}

func TestSensitiveWriteRepeats(t *testing.T) {
	sent := alert.Finding{Severity: alert.Warning, Check: "sensitive_file_modified", Message: "m", Details: "d", DedupKey: "content=1"}
	content, raised, evidence := sent, sent, sent
	content.DedupKey, raised.Severity, evidence.Details = "content=2", alert.High, "d [new evidence]"
	for _, tc := range []struct {
		name    string
		last, f alert.Finding
		settled bool
		want    bool
	}{
		{"still writing", sent, content, false, true},
		{"finished with other content", sent, content, true, false},
		{"finished as sent", sent, sent, true, true},
		{"raised severity", sent, raised, false, false},
		{"new evidence", sent, evidence, false, false},
		{"nothing sent yet", alert.Finding{}, sent, false, false},
	} {
		if got := sensitiveWriteRepeats(tc.last, tc.f, tc.settled); got != tc.want {
			t.Errorf("%s: repeats = %t, want %t", tc.name, got, tc.want)
		}
	}
}
