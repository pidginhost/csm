package checks

import (
	"fmt"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// withPreviewClock gives the preview memory a fresh state on a clock the test
// moves.
func withPreviewClock(t *testing.T) (*time.Time, *recordingSink) {
	t.Helper()
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	prev := responsePreviews
	responsePreviews = newResponsePreviewMemory(func() time.Time { return now })
	t.Cleanup(func() { responsePreviews = prev })
	return &now, withActionSink(t)
}

func preview(target string) {
	RecordPreview(actionlog.Record{Op: "respond.kill_process", Target: target, Reason: "test"})
}

func TestPreviewIsRecordedOncePerDay(t *testing.T) {
	now, sink := withPreviewClock(t)
	for range 3 {
		preview("pid 100")
		*now = now.Add(responsePreviewRepeat/3 - time.Second)
	}
	preview("pid 200")
	if len(sink.records) != 2 {
		t.Fatalf("records = %+v, want one per target", sink.records)
	}
	*now = now.Add(time.Minute)
	preview("pid 100")
	if len(sink.records) != 3 || sink.records[2].Result != actionlog.DryRun {
		t.Fatalf("records = %+v, want a reminder after a day", sink.records)
	}
}

// Clearing a full memory would make a host with many open findings record all
// of them again in every batch.
func TestFullPreviewMemoryStaysQuiet(t *testing.T) {
	now, sink := withPreviewClock(t)
	for range 2 {
		for i := range responsePreviewLimit + 50 {
			preview(fmt.Sprintf("pid %d", i))
		}
	}
	if len(sink.records) != responsePreviewLimit || len(responsePreviews.seen) != responsePreviewLimit {
		t.Fatalf("recorded %d, kept %d, want %d each", len(sink.records), len(responsePreviews.seen), responsePreviewLimit)
	}

	*now = now.Add(responsePreviewRepeat)
	preview("pid new")
	if len(sink.records) != responsePreviewLimit+1 || len(responsePreviews.seen) != 1 {
		t.Fatalf("recorded %d, kept %d after the day ended", len(sink.records), len(responsePreviews.seen))
	}
}

func TestPreviewMemoryDoesNotHoldLiveResponse(t *testing.T) {
	_, sink := withPreviewClock(t)
	for i := range responsePreviewLimit {
		preview(fmt.Sprintf("pid %d", i))
	}
	calls := withSimulatedProcessSignal(t)
	withMockOS(t, &procMock{uid: "1001", exe: "/tmp/evil", uptime: 1000, startTick: 10000})
	cfg := &config.Config{}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.KillProcesses = true, true
	cfg.AutoResponse.DryRun = new(false)
	sink.records = nil
	actions := AutoKillProcesses(t.Context(), cfg, []alert.Finding{{Check: "suspicious_process", PID: 100, Severity: alert.Critical, Timestamp: time.Now()}})
	if len(actions) != 1 || len(calls.signaled) != 1 {
		t.Fatalf("actions = %+v, signals = %v", actions, calls.signaled)
	}
	if len(sink.records) != 1 || sink.records[0].Result != actionlog.Applied {
		t.Fatalf("records = %+v, want the live action", sink.records)
	}
}

func TestResponseDryRunNeedsBothConfigsLive(t *testing.T) {
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	live, held, omitted := &config.Config{}, &config.Config{}, &config.Config{}
	live.AutoResponse.DryRun, held.AutoResponse.DryRun = new(false), new(true)
	for _, tc := range []struct {
		cfg, active *config.Config
		want        bool
	}{
		{live, nil, false}, {live, live, false}, {nil, live, false},
		{held, nil, true}, {omitted, nil, true}, {omitted, live, true},
		{live, held, true}, {live, omitted, true},
	} {
		config.SetActive(tc.active)
		if got := ResponseDryRun(tc.cfg); got != tc.want {
			t.Errorf("ResponseDryRun(%+v) with active %+v = %t, want %t", tc.cfg, tc.active, got, tc.want)
		}
	}
}

func TestPreviewedDatabaseFindingIsTakenOnce(t *testing.T) {
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	pending := alert.Finding{Check: "db_options_injection", Message: "previewed"}
	fresh := alert.Finding{Check: "db_options_injection", Message: "previewed, and new again"}
	other := alert.Finding{Check: "db_options_injection", Message: "never previewed"}
	dismissed := alert.Finding{Check: "db_options_injection", Message: "dismissed after preview"}
	cfg := &config.Config{}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.CleanDatabase = true, true
	batch := []alert.Finding{pending, fresh, other, dismissed}
	TrackResponsePreviews(cfg, batch)
	rememberResponsePreview(batch[0])
	rememberResponsePreview(batch[1])
	rememberResponsePreview(batch[3])
	st.Update(batch)
	st.DismissFinding(dismissed.Key())
	TrackResponsePreviews(cfg, batch)
	if got := TakePreviewedResponses(cfg, st, batch, nil); len(got) != 0 {
		t.Fatalf("dry run took %+v", got)
	}
	cfg.AutoResponse.DryRun = new(false)
	if got := TakePreviewedResponses(cfg, st, nil, nil); len(got) != 0 {
		t.Fatalf("an empty batch took %+v", got)
	}
	replies := make(chan []alert.Finding, 4)
	for range cap(replies) {
		go func() { replies <- TakePreviewedResponses(cfg, st, batch, []alert.Finding{fresh}) }()
	}
	var got []alert.Finding
	for range cap(replies) {
		got = append(got, (<-replies)...)
	}
	if len(got) != 1 || got[0].Message != pending.Message {
		t.Fatalf("took %+v, want only the previewed finding", got)
	}
	if got := TakePreviewedResponses(cfg, st, batch, nil); len(got) != 0 {
		t.Fatalf("took %+v a second time", got)
	}
}

func TestLiveDatabaseResponseOutlastsPreviewLimit(t *testing.T) {
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	cfg := &config.Config{}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.CleanDatabase = true, true
	batch := make([]alert.Finding, responsePreviewLimit+1)
	for i := range batch {
		batch[i] = alert.Finding{Check: "db_options_injection", Message: fmt.Sprintf("site %d", i)}
	}
	TrackResponsePreviews(cfg, batch)
	for _, f := range batch {
		rememberResponsePreview(f)
	}
	st.Update(batch)
	cfg.AutoResponse.DryRun = new(false)
	last := batch[responsePreviewLimit:]
	TrackResponsePreviews(cfg, last)
	if got := TakePreviewedResponses(cfg, st, last, nil); len(got) != 1 || got[0].Key() != last[0].Key() {
		t.Fatalf("live response lost the current finding: %+v", got)
	}
}
