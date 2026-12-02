//go:build linux

package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/queuehealth"
)

var testGenericEntry = kmitigation.Entry{
	ID:          "cve-2026-0002-generic-test",
	CVEs:        []string{"CVE-2026-0002"},
	Summary:     "Test entry",
	Kind:        kmitigation.KindBlock,
	DefaultMode: kmitigation.ModeDetect,
	Selector:    kmitigation.Selector{KernelConfig: map[string][]string{"CONFIG_TEST": {"y"}}},
	Needs:       kmitigation.Needs{LSMAttach: true, Ringbuf: true},
	Spec:        func() (*ebpf.CollectionSpec, error) { return nil, errors.New("not loaded in unit tests") },
}

var applicableFacts = kmitigation.HostFacts{KernelConfig: "CONFIG_TEST=y\n", KernelConfigReadable: true}

type fakeMitigationReader struct{ count uint64 }

func (fakeMitigationReader) Start(context.Context) func()                       { return func() {} }
func (fakeMitigationReader) Events() <-chan queuehealth.Work[kmitigation.Event] { return nil }
func (fakeMitigationReader) Errors() <-chan error                               { return nil }
func (r fakeMitigationReader) EventCount() uint64                               { return r.count }
func (fakeMitigationReader) QueueStatuses(time.Time) map[string]queuehealth.Status {
	return nil
}

// withFakeMitigationRuntime makes the BPF runtime look built and capable and
// records the mode each Start call asked for.
func withFakeMitigationRuntime(t *testing.T, startErr error) *[]kmitigation.Mode {
	t.Helper()
	var started []kmitigation.Mode
	origBuilt, origCaps, origStart := kmitigationBuilt, kmitigationCaps, startKernelMitigationFn
	kmitigationBuilt = true
	kmitigationCaps = func() bpf.Capabilities { return bpf.Capabilities{LSMAttach: true, Ringbuf: true} }
	startKernelMitigationFn = func(mode kmitigation.Mode, _ func() (*ebpf.CollectionSpec, error)) (*kmitigation.Handle, error) {
		started = append(started, mode)
		if startErr != nil {
			return nil, startErr
		}
		return &kmitigation.Handle{Reader: fakeMitigationReader{count: 3}}, nil
	}
	t.Cleanup(func() { kmitigationBuilt, kmitigationCaps, startKernelMitigationFn = origBuilt, origCaps, origStart })
	return &started
}

func mitigationStatus(t *testing.T, id string) kmitigation.Status {
	t.Helper()
	for _, st := range kmitigation.Statuses() {
		if st.ID == id {
			return st
		}
	}
	t.Fatalf("no status recorded for %s", id)
	return kmitigation.Status{}
}

func TestKernelMitigationStartResolvesConfiguredMode(t *testing.T) {
	off := false
	cases := []struct {
		name    string
		setting string
		enabled *bool
		observe bool
		facts   kmitigation.HostFacts
		started []kmitigation.Mode
		want    kmitigation.Status
	}{
		{"default detect", "", nil, false, applicableFacts, []kmitigation.Mode{kmitigation.ModeDetect}, kmitigation.Status{Mode: kmitigation.ModeDetect, Events: 3}},
		{"configured block", "block", nil, false, applicableFacts, []kmitigation.Mode{kmitigation.ModeBlock}, kmitigation.Status{Mode: kmitigation.ModeBlock, Events: 3}},
		{"block in observe", "block", nil, true, applicableFacts, []kmitigation.Mode{kmitigation.ModeDetect}, kmitigation.Status{Mode: kmitigation.ModeDetect, Reason: "observe mode", Events: 3}},
		{"entry off", "off", nil, false, applicableFacts, nil, kmitigation.Status{Mode: kmitigation.ModeOff, Reason: "disabled by config"}},
		{"global off", "block", &off, false, applicableFacts, nil, kmitigation.Status{Mode: kmitigation.ModeOff, Reason: "disabled by kernel_mitigations.enabled"}},
		{"not applicable", "", nil, false, kmitigation.HostFacts{KernelConfig: "CONFIG_TEST=n\n", KernelConfigReadable: true}, nil, kmitigation.Status{Mode: kmitigation.ModeOff, Reason: "kernel built without CONFIG_TEST"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			started := withFakeMitigationRuntime(t, nil)
			cfg := &config.Config{}
			if tc.observe {
				cfg.Mode = config.ModeObserve
			}
			cfg.KernelMitigations.Enabled = tc.enabled
			if tc.setting != "" {
				cfg.KernelMitigations.Entries = map[string]any{testGenericEntry.ID: tc.setting}
			}
			ch := make(chan alert.Finding, 2)
			b := startKernelMitigation(ch, cfg, testGenericEntry, tc.facts)
			if (b != nil) != (len(tc.started) != 0) {
				t.Fatalf("backend = %v, want started %v", b, tc.started)
			}
			if len(*started) != len(tc.started) || (len(tc.started) == 1 && (*started)[0] != tc.started[0]) {
				t.Fatalf("Start modes = %v, want %v", *started, tc.started)
			}
			st := mitigationStatus(t, testGenericEntry.ID)
			if st.Mode != tc.want.Mode || st.Reason != tc.want.Reason || st.Events != tc.want.Events {
				t.Fatalf("status = %+v, want %+v", st, tc.want)
			}
			if len(ch) != 0 {
				t.Fatalf("unexpected findings: %d", len(ch))
			}
		})
	}
}

func TestKernelMitigationLoadFailure(t *testing.T) {
	for _, tc := range []struct {
		setting  string
		findings int
	}{{"", 0}, {"detect", 1}, {"block", 1}} {
		t.Run("setting="+tc.setting, func(t *testing.T) {
			withFakeMitigationRuntime(t, errors.New("verifier said no"))
			cfg := &config.Config{}
			if tc.setting != "" {
				cfg.KernelMitigations.Entries = map[string]any{testGenericEntry.ID: tc.setting}
			}
			ch := make(chan alert.Finding, 2)
			if b := startKernelMitigation(ch, cfg, testGenericEntry, applicableFacts); b != nil {
				t.Fatal("backend returned after a load failure")
			}
			st := mitigationStatus(t, testGenericEntry.ID)
			if st.Mode != kmitigation.ModeOff || !strings.Contains(st.Reason, "verifier said no") {
				t.Fatalf("status = %+v", st)
			}
			if len(ch) != tc.findings {
				t.Fatalf("findings = %d, want %d (an explicit setting that cannot load is reported)", len(ch), tc.findings)
			}
			if tc.findings == 1 {
				if f := <-ch; f.Check != "bpf_unavailable" || !strings.Contains(f.Message, testGenericEntry.ID) {
					t.Fatalf("finding = %+v", f)
				}
			}
		})
	}
}

func TestKernelMitigationUnsupportedExplicitSettingIsReported(t *testing.T) {
	withFakeMitigationRuntime(t, nil)
	kmitigationCaps = func() bpf.Capabilities { return bpf.Capabilities{} }
	cfg := &config.Config{}
	cfg.KernelMitigations.Entries = map[string]any{testGenericEntry.ID: "block"}
	ch := make(chan alert.Finding, 2)
	if b := startKernelMitigation(ch, cfg, testGenericEntry, applicableFacts); b != nil {
		t.Fatal("backend started without kernel support")
	}
	if len(ch) != 1 {
		t.Fatalf("findings = %d, want 1", len(ch))
	}
	cfg.KernelMitigations.Entries = nil
	startKernelMitigation(ch, cfg, testGenericEntry, applicableFacts)
	if len(ch) != 1 {
		t.Fatal("auto on a host without BPF LSM must not raise a finding")
	}
}

func TestKernelMitigationBackendEmitsFindings(t *testing.T) {
	ch := make(chan alert.Finding, 1)
	b := newKmitigationBackend(testGenericEntry, nil, ch)
	b.handle(kmitigation.Event{Verdict: kmitigation.VerdictRefused, UID: 0, Comm: "x"})
	f := <-ch
	if f.Check != "kernel_mitigation" || !strings.Contains(f.Message, "refused") {
		t.Fatalf("finding = %+v", f)
	}
	if b.EventCount() != 1 {
		t.Fatalf("EventCount = %d, want 1", b.EventCount())
	}
}

func TestKernelMitigationStartupWarnsForIgnoredSetting(t *testing.T) {
	cfg := &config.Config{}
	off := false
	cfg.KernelMitigations.Enabled = &off
	cfg.KernelMitigations.Entries = map[string]any{"future-entry": "block"}
	d := &Daemon{cfg: cfg}
	warnings := captureWarnings(t, func() { d.startKernelMitigations(applicableFacts) })
	if len(warnings) != 1 || !strings.Contains(warnings[0], "kernel_mitigations.entries.future-entry") || !strings.Contains(warnings[0], "ignored") {
		t.Fatalf("startup warnings = %v", warnings)
	}
}

func TestKernelMitigationLoadFailureMarksStatusFailed(t *testing.T) {
	withFakeMitigationRuntime(t, errors.New("verifier said no"))
	startKernelMitigation(make(chan alert.Finding, 2), &config.Config{}, testGenericEntry, applicableFacts)
	if st := mitigationStatus(t, testGenericEntry.ID); !st.Failed {
		t.Fatalf("status = %+v, want failed", st)
	}
	withFakeMitigationRuntime(t, nil)
	cfg := &config.Config{}
	cfg.KernelMitigations.Entries = map[string]any{testGenericEntry.ID: "off"}
	startKernelMitigation(make(chan alert.Finding, 2), cfg, testGenericEntry, applicableFacts)
	if st := mitigationStatus(t, testGenericEntry.ID); st.Failed {
		t.Fatalf("deliberately off entry marked failed: %+v", st)
	}
}

// A write loop on an AF_ALG socket reaches the hook once per write. The
// backend reports the first event per (uid, verdict) at once and folds the
// rest of the window into one summary, so a tenant cannot flood the daemon.
func TestKernelMitigationBackendCoalescesFloods(t *testing.T) {
	clock := time.Unix(1700000000, 0)
	ch := make(chan alert.Finding, 10)
	b := newKmitigationBackend(testGenericEntry, nil, ch)
	b.alerts.now = func() time.Time { return clock }
	flood := kmitigation.Event{Verdict: kmitigation.VerdictObserved, UID: 1001, Comm: "x"}
	for range 1000 {
		b.handle(flood)
	}
	if len(ch) != 1 {
		t.Fatalf("findings after a flood = %d, want 1", len(ch))
	}
	<-ch
	b.handle(kmitigation.Event{Verdict: kmitigation.VerdictObserved, UID: 1002, Comm: "y"})
	b.handle(kmitigation.Event{Verdict: kmitigation.VerdictRefused, UID: 1001, Comm: "x"})
	if len(ch) != 2 {
		t.Fatalf("another uid and another verdict = %d findings, want 2", len(ch))
	}
	<-ch
	<-ch

	b.alerts.flush(false)
	if len(ch) != 0 {
		t.Fatal("flush inside the window reported early")
	}
	clock = clock.Add(kmitigationAlertWindow)
	b.alerts.flush(false)
	if len(ch) != 1 {
		t.Fatalf("summaries = %d, want 1 (only uid 1001 observed had repeats)", len(ch))
	}
	if f := <-ch; f.Message != "CVE-2026-0002 exploit precondition observed: uid=1001, 999 more within 1m0s" {
		t.Fatalf("summary = %q", f.Message)
	}
	clock = clock.Add(kmitigationAlertWindow)
	b.alerts.flush(false)
	if len(ch) != 0 || len(b.alerts.seen) != 0 {
		t.Fatalf("idle keys not pruned: %d findings, %d keys", len(ch), len(b.alerts.seen))
	}
	if b.EventCount() != 1002 {
		t.Fatalf("EventCount = %d, want every event counted", b.EventCount())
	}
}

// A window that expires between flush ticks still reports its repeats before
// the next event opens a new one.
func TestKernelMitigationBackendSummarizesExpiredWindowOnNextEvent(t *testing.T) {
	clock := time.Unix(1700000000, 0)
	ch := make(chan alert.Finding, 10)
	b := newKmitigationBackend(testGenericEntry, nil, ch)
	b.alerts.now = func() time.Time { return clock }
	ev := kmitigation.Event{Verdict: kmitigation.VerdictObserved, UID: 1001, PID: 10, Comm: "x"}
	for range 5 {
		b.handle(ev)
	}
	<-ch
	clock = clock.Add(kmitigationAlertWindow)
	b.handle(ev)
	if len(ch) != 2 {
		t.Fatalf("findings = %d, want the pending summary and the new event", len(ch))
	}
	if f := <-ch; f.Message != "CVE-2026-0002 exploit precondition observed: uid=1001, 4 more within 1m0s" {
		t.Fatalf("first finding = %q, want the summary", f.Message)
	}
	if f := <-ch; f.Message != "CVE-2026-0002 exploit precondition observed: uid=1001 comm=x" {
		t.Fatalf("second finding = %q, want the new event", f.Message)
	}
}

// The summary keeps the repeats attributable: it lists the first distinct
// processes and counts events from the rest.
func TestKernelMitigationSummaryListsProcesses(t *testing.T) {
	clock := time.Unix(1700000000, 0)
	ch := make(chan alert.Finding, 4)
	b := newKmitigationBackend(testGenericEntry, nil, ch)
	b.alerts.now = func() time.Time { return clock }
	b.handle(kmitigation.Event{Verdict: kmitigation.VerdictObserved, UID: 1001, PID: 1, Comm: "first"})
	<-ch
	for pid := uint32(2); pid <= 20; pid++ {
		b.handle(kmitigation.Event{Verdict: kmitigation.VerdictObserved, UID: 1001, PID: pid, Comm: "loop"})
		b.handle(kmitigation.Event{Verdict: kmitigation.VerdictObserved, UID: 1001, PID: pid, Comm: "loop"})
	}
	clock = clock.Add(kmitigationAlertWindow)
	b.alerts.flush(false)
	f := <-ch
	if !strings.Contains(f.Details, `pid=2 comm="loop"`) || !strings.Contains(f.Details, `pid=9 comm="loop"`) {
		t.Fatalf("summary details lack the first processes:\n%s", f.Details)
	}
	if strings.Contains(f.Details, `pid=10 comm="loop"`) {
		t.Fatalf("summary lists more than %d processes:\n%s", kmitigationSummaryProcs, f.Details)
	}
	if !strings.Contains(f.Details, "22 events from other processes") {
		t.Fatalf("summary does not count the rest:\n%s", f.Details)
	}
}

func TestKernelMitigationFirstEventAfterSummaryIsImmediate(t *testing.T) {
	clock := time.Unix(1, 0)
	ch := make(chan alert.Finding, 4)
	b := newKmitigationBackend(testGenericEntry, nil, ch)
	b.alerts.now = func() time.Time { return clock }
	ev := kmitigation.Event{Verdict: kmitigation.VerdictRefused, UID: 1001, Comm: "first"}
	b.handle(ev)
	b.handle(ev)
	clock = clock.Add(kmitigationAlertWindow)
	b.alerts.flush(false)
	ev.Comm = "next"
	b.handle(ev)
	if len(ch) != 3 {
		t.Fatalf("got %d findings, want first event, summary and next event", len(ch))
	}
	<-ch
	<-ch
	if f := <-ch; !strings.HasSuffix(f.Message, "comm=next") {
		t.Fatalf("new window's first finding = %q", f.Message)
	}
}

func TestKernelMitigationSummaryAttributesRepeatsByPID(t *testing.T) {
	clock := time.Unix(1, 0)
	ch := make(chan alert.Finding, 2)
	b := newKmitigationBackend(testGenericEntry, nil, ch)
	b.alerts.now = func() time.Time { return clock }
	ev := kmitigation.Event{Verdict: kmitigation.VerdictObserved, UID: 1001, PID: 10, Comm: "main"}
	b.handle(ev)
	for _, comm := range []string{"worker\n1", "worker2"} {
		ev.Comm = comm
		b.handle(ev)
	}
	ev.PID, ev.Comm = 20, "last"
	b.handle(ev)
	clock = clock.Add(kmitigationAlertWindow)
	b.alerts.flush(false)
	if len(ch) != 2 {
		t.Fatalf("got %d findings, want initial finding and summary", len(ch))
	}
	<-ch
	f := <-ch
	if f.Message != "CVE-2026-0002 exploit precondition observed: uid=1001, 3 more within 1m0s" {
		t.Errorf("summary attributes the count incorrectly: %q", f.Message)
	}
	if !strings.HasSuffix(f.Details, `Repeats came from: pid=10 comm="worker\n1", pid=20 comm="last"`) {
		t.Errorf("unexpected process evidence: %q", f.Details)
	}
}

func TestKernelMitigationRepeatAllocations(t *testing.T) {
	var st coalesceState
	ev := kmitigation.Event{PID: 1001, Comm: "worker"}
	st.add(ev)
	if got := testing.AllocsPerRun(100, func() { st.add(ev) }); got != 0 {
		t.Errorf("recording a known process allocated %v times per repeat", got)
	}
}

func TestKernelMitigationReportsPendingRepeatsAtStop(t *testing.T) {
	for _, stop := range []string{"canceled", "reader closed"} {
		t.Run(stop, func(t *testing.T) {
			clock := time.Unix(1, 0)
			ch := make(chan alert.Finding, 4)
			b := newKmitigationBackend(testGenericEntry, nil, ch)
			b.alerts.now = func() time.Time { return clock }
			ev := kmitigation.Event{Verdict: kmitigation.VerdictObserved, UID: 1001, PID: 10, Comm: "worker"}
			b.handle(ev)
			b.handle(ev)
			ev.UID++
			b.handle(ev)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			events := make(chan queuehealth.Work[kmitigation.Event])
			if stop == "canceled" {
				cancel()
			} else {
				close(events)
			}
			consumeMitigationEvents(ctx, events, nil, testGenericEntry.ID, b.alerts, b.handle)
			if len(ch) != 3 {
				t.Fatalf("got %d findings, want two first writes and one summary", len(ch))
			}
			<-ch
			<-ch
			if f := <-ch; f.Message != "CVE-2026-0002 exploit precondition observed: uid=1001, 1 more within 1m0s" {
				t.Fatalf("final summary = %q", f.Message)
			}
		})
	}
}
