//go:build linux && bpf

package daemon

import (
	"context"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// The path does not exist on the test host, so the scheduled check has nothing
// to compare and the watcher's own finding goes out.
const sharedCronPath = "/etc/cron.d/csm-test-absent"

func sharedFileMonitor(t *testing.T, capacity int) (*sensitiveFileBPF, chan alert.Finding) {
	t.Helper()
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	alerts := make(chan alert.Finding, capacity)
	return &sensitiveFileBPF{
		alertCh: alerts, cfg: &config.Config{}, store: st, paths: map[fileid]string{},
		digests:      map[string]checks.SensitiveFileState{sharedCronPath: {ContentDigest: "a", PathIdentity: "id"}},
		liveReported: map[string]checks.SensitiveFileState{},
	}, alerts
}

func TestSensitiveFileBPFLeavesReportedContentToTheScheduledCheck(t *testing.T) {
	for name, tc := range map[string]struct {
		snapshot checks.SensitiveFileState
		severity alert.Severity
		want     int
	}{
		"same content":      {checks.SensitiveFileState{ContentDigest: "b", PathIdentity: "id"}, alert.High, 0},
		"other content":     {checks.SensitiveFileState{ContentDigest: "c", PathIdentity: "id"}, alert.High, 1},
		"new owner or mode": {checks.SensitiveFileState{ContentDigest: "b", PathIdentity: "other"}, alert.High, 1},
		"too large to read": {checks.SensitiveFileState{ContentDigest: "b", PathIdentity: "id", OversizedVersion: "v"}, alert.High, 1},
		// Changed and put back before the hook could look. The scan that
		// recorded this content did not see that.
		"written and restored": {checks.SensitiveFileState{ContentDigest: "a", PathIdentity: "id"}, alert.High, 1},
		"writer is not root":   {checks.SensitiveFileState{ContentDigest: "b", PathIdentity: "id"}, alert.Critical, 1},
	} {
		t.Run(name, func(t *testing.T) {
			s, alerts := sharedFileMonitor(t, 4)
			recorded := "b"
			if name == "written and restored" {
				recorded = "a"
			}
			s.store.SetRaw("_watched_files_reported", `{"`+sharedCronPath+`":{"digest":"`+recorded+`","severity":1}}`)
			f := alert.Finding{Check: "sensitive_file_modified", Severity: tc.severity, FilePath: sharedCronPath}
			if !s.sendWrite(sensitiveReport{finding: f, snapshot: tc.snapshot}) {
				t.Fatal("report was not accepted")
			}
			if len(alerts) != tc.want {
				t.Fatalf("got %d alerts, want %d", len(alerts), tc.want)
			}
			// A silent report still counts as made, or the refresh repeats it.
			if s.liveReported[sharedCronPath] != tc.snapshot {
				t.Fatalf("live state = %+v", s.liveReported[sharedCronPath])
			}
		})
	}
}

func TestSensitiveFileBPFKeepsUndeliveredSharedReport(t *testing.T) {
	s, alerts := sharedFileMonitor(t, 1)
	alerts <- alert.Finding{}
	s.store.SetRaw("_watched_files_reported", `{"`+sharedCronPath+`":{"digest":"old","severity":1}}`)
	r := sensitiveReport{
		finding:  alert.Finding{Check: "sensitive_file_modified", Severity: alert.High, FilePath: sharedCronPath},
		snapshot: checks.SensitiveFileState{ContentDigest: "c", PathIdentity: "id"},
	}
	if s.sendWrite(r) || len(s.liveReported) != 0 {
		t.Fatal("a full queue acknowledged the report")
	}
	if raw, _ := s.store.GetRaw("_watched_files_reported"); raw != `{"`+sharedCronPath+`":{"digest":"old","severity":1}}` {
		t.Fatalf("undelivered report changed the record: %s", raw)
	}
	<-alerts
	if !s.sendWrite(r) || len(alerts) != 1 {
		t.Fatal("report was not retried")
	}
}

// The hook runs before the bytes land. For a file a scheduled check reads too,
// that first look must not go out as a finding of its own.
func TestSensitiveFileBPFHoldsFirstLookAtSharedFile(t *testing.T) {
	s, alerts := sharedFileMonitor(t, 4)
	ev := SensitiveFileEvent{PID: 1 << 30, Dev: 1, Ino: 1, Comm: "sh"}
	s.paths[fileid{Dev: 1, Ino: 1}] = sharedCronPath

	writes := sensitiveWrites{}
	writes.add(ev, s.reportWrite)
	if len(alerts) != 0 {
		t.Fatal("reported before the write finished")
	}
	writes.flush(s.reportWrite)
	if len(alerts) != 1 || len(writes) != 0 {
		t.Fatalf("alerts = %d, writers = %d after the writer paused", len(alerts), len(writes))
	}

	// A writer that never pauses is reported at the next flush as well.
	writes.add(ev, s.reportWrite)
	writes.add(ev, s.reportWrite)
	writes.flush(s.reportWrite)
	if len(alerts) != 2 || len(writes) != 1 {
		t.Fatalf("alerts = %d, writers = %d while the writer goes on", len(alerts), len(writes))
	}
	if f := <-alerts; f.Check != "sensitive_file_modified" {
		t.Fatalf("held finding lost its name: %+v", f)
	}
}

func TestSensitiveFileBPFComparesLastDeliveredWrite(t *testing.T) {
	s, alerts := sharedFileMonitor(t, 2)
	snapshot := checks.SensitiveFileState{ContentDigest: "b", PathIdentity: "id"}
	s.liveReported[sharedCronPath] = snapshot
	s.store.SetRaw("_watched_files_reported", `{"`+sharedCronPath+`":{"digest":"b","severity":1}}`)
	f := alert.Finding{Check: "sensitive_file_modified", Severity: alert.High, FilePath: sharedCronPath}
	if !s.sendWrite(sensitiveReport{finding: f, snapshot: snapshot}) || len(alerts) != 1 {
		t.Fatal("a second write undone before refresh was lost")
	}
}

func TestSensitiveFileBPFStartsWithFreshClaims(t *testing.T) {
	s, alerts := sharedFileMonitor(t, 2)
	s.store.SetRaw("_watched_files_reported", `{"`+sharedCronPath+`":{"digest":"b","severity":1}}`)
	old := tryStartSensitiveFileBPFFn
	t.Cleanup(func() { tryStartSensitiveFileBPFFn = old })
	tryStartSensitiveFileBPFFn = func(context.Context, chan<- alert.Finding, *config.Config) (bpf.Backend, error) { return s, nil }
	s.cfg.Detection.SensitiveFilesBackend = "bpf"
	StartSensitiveFileMonitor(alerts, s.cfg, s.store)
	f := alert.Finding{Check: "sensitive_file_modified", Severity: alert.High, FilePath: sharedCronPath}
	snapshot := checks.SensitiveFileState{ContentDigest: "b", PathIdentity: "id"}
	if !s.sendWrite(sensitiveReport{finding: f, snapshot: snapshot}) || len(alerts) != 1 {
		t.Fatal("a report from a previous daemon hid a new write")
	}
}
