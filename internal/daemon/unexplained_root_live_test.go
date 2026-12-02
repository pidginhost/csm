//go:build linux

package daemon

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/kmitigation"
)

// withFakeUnexplainedRoot makes the runtime look built with ring buffers
// and counts loader calls. The handle's empty collection lets Run tear it
// down like a loaded one.
func withFakeUnexplainedRoot(t *testing.T, reason string, loadErr error) *int {
	t.Helper()
	calls := 0
	origBuilt, origCaps, origStart := kmitigationBuilt, kmitigationCaps, tryStartUnexplainedRootFn
	kmitigationBuilt = true
	kmitigationCaps = func() bpf.Capabilities { return bpf.Capabilities{Ringbuf: true} }
	tryStartUnexplainedRootFn = func() (*kmitigation.Handle, string, error) {
		calls++
		if loadErr != nil {
			return nil, "", loadErr
		}
		return kmitigation.NewHandle(&ebpf.Collection{}, nil, fakeMitigationReader{count: 5}), reason, nil
	}
	t.Cleanup(func() { kmitigationBuilt, kmitigationCaps, tryStartUnexplainedRootFn = origBuilt, origCaps, origStart })
	return &calls
}

func unexplainedRootConfig(setting string, enabled *bool) *config.Config {
	cfg := &config.Config{}
	cfg.KernelMitigations.Enabled = enabled
	if setting != "" {
		cfg.KernelMitigations.Entries = map[string]any{kmitigation.UnexplainedRoot.ID: setting}
	}
	return cfg
}

func TestUnexplainedRootStartResolvesConfiguredMode(t *testing.T) {
	off := false
	for _, tc := range []struct {
		name    string
		setting string
		enabled *bool
		observe bool
		reason  string
		calls   int
		want    kmitigation.Status
	}{
		{"default", "", nil, false, "", 1, kmitigation.Status{Mode: kmitigation.ModeDetect, Events: 5}},
		{"detect", "detect", nil, false, "", 1, kmitigation.Status{Mode: kmitigation.ModeDetect, Events: 5}},
		{"block runs as detect", "block", nil, false, "", 1, kmitigation.Status{Mode: kmitigation.ModeDetect, Reason: "entry can only detect", Events: 5}},
		{"block in observe", "block", nil, true, "", 1, kmitigation.Status{Mode: kmitigation.ModeDetect, Reason: "entry can only detect", Events: 5}},
		{"loader reason", "", nil, false, "tracking table left writable: EPERM", 1, kmitigation.Status{Mode: kmitigation.ModeDetect, Reason: "tracking table left writable: EPERM", Events: 5}},
		{"both reasons", "block", nil, false, "tracking table left writable: EPERM", 1, kmitigation.Status{Mode: kmitigation.ModeDetect, Reason: "entry can only detect; tracking table left writable: EPERM", Events: 5}},
		{"entry off", "off", nil, false, "", 0, kmitigation.Status{Mode: kmitigation.ModeOff, Reason: "disabled by config"}},
		{"global off", "detect", &off, false, "", 0, kmitigation.Status{Mode: kmitigation.ModeOff, Reason: "disabled by kernel_mitigations.enabled"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := withFakeUnexplainedRoot(t, tc.reason, nil)
			cfg := unexplainedRootConfig(tc.setting, tc.enabled)
			if tc.observe {
				cfg.Mode = config.ModeObserve
			}
			ch := make(chan alert.Finding, 2)
			b := startUnexplainedRoot(ch, cfg, kmitigation.HostFacts{})
			if (b != nil) != (tc.calls == 1) || *calls != tc.calls {
				t.Fatalf("backend = %v after %d loader calls, want %d", b, *calls, tc.calls)
			}
			if b != nil && b.Mode() != bpf.BackendBPF {
				t.Fatalf("backend mode = %s", b.Mode())
			}
			st := mitigationStatus(t, kmitigation.UnexplainedRoot.ID)
			if st.Mode != tc.want.Mode || st.Reason != tc.want.Reason || st.Events != tc.want.Events || st.Failed {
				t.Fatalf("status = %+v, want %+v", st, tc.want)
			}
			if len(ch) != 0 {
				t.Fatalf("unexpected findings: %d", len(ch))
			}
		})
	}
}

func TestUnexplainedRootWithoutRingbuf(t *testing.T) {
	for _, tc := range []struct {
		setting  string
		findings int
	}{{"", 0}, {"detect", 1}} {
		t.Run("setting="+tc.setting, func(t *testing.T) {
			calls := withFakeUnexplainedRoot(t, "", nil)
			kmitigationCaps = func() bpf.Capabilities { return bpf.Capabilities{LSMAttach: true} }
			ch := make(chan alert.Finding, 2)
			if b := startUnexplainedRoot(ch, unexplainedRootConfig(tc.setting, nil), kmitigation.HostFacts{}); b != nil || *calls != 0 {
				t.Fatalf("backend = %v after %d loader calls, want none", b, *calls)
			}
			if st := mitigationStatus(t, kmitigation.UnexplainedRoot.ID); st.Mode != kmitigation.ModeOff || st.Reason != "kernel lacks BPF ring buffer" || st.Failed {
				t.Fatalf("status = %+v", st)
			}
			if len(ch) != tc.findings {
				t.Fatalf("findings = %d, want %d (only an explicit setting is reported)", len(ch), tc.findings)
			}
		})
	}
}

func TestUnexplainedRootLoadFailure(t *testing.T) {
	for _, tc := range []struct {
		setting  string
		findings int
	}{{"", 0}, {"auto", 0}, {"detect", 1}, {"block", 1}} {
		t.Run("setting="+tc.setting, func(t *testing.T) {
			withFakeUnexplainedRoot(t, "", errors.New("CSM does not run in the host PID namespace"))
			ch := make(chan alert.Finding, 2)
			if b := startUnexplainedRoot(ch, unexplainedRootConfig(tc.setting, nil), kmitigation.HostFacts{}); b != nil {
				t.Fatal("backend returned after a load failure")
			}
			st := mitigationStatus(t, kmitigation.UnexplainedRoot.ID)
			if st.Mode != kmitigation.ModeOff || !st.Failed || st.Reason != "load failed: CSM does not run in the host PID namespace" {
				t.Fatalf("status = %+v, want failed with the loader's reason", st)
			}
			if len(ch) != tc.findings {
				t.Fatalf("findings = %d, want %d", len(ch), tc.findings)
			}
			if tc.findings == 1 {
				if f := <-ch; f.Check != "bpf_unavailable" || !strings.Contains(f.Message, "unexplained-root") || !strings.Contains(f.Message, tc.setting) {
					t.Fatalf("finding = %+v", f)
				}
			}
		})
	}
}

// The backend turns events into unexplained_root findings with the process
// tree attached, and folds repeats per attributed account.
func TestUnexplainedRootBackendCoalescesPerAccount(t *testing.T) {
	resetProcessCtxForTest()
	t.Cleanup(resetProcessCtxForTest)
	boot := withRootProcessClock(t)
	cache, _ := ProcessCtx()
	cache.PutFromExecStartedAt(4242, 4200, 1001, "sh", "/usr/bin/sh", boot.Add(time.Second))
	withFakeUnexplainedRoot(t, "", nil)
	ch := make(chan alert.Finding, 10)
	b := startUnexplainedRoot(ch, &config.Config{}, kmitigation.HostFacts{})
	if b == nil {
		t.Fatal("backend not started")
	}
	clock := time.Unix(1700000000, 0)
	b.alerts.now = func() time.Time { return clock }

	inPlace := rootEvent(t, rootTail{StartBootNS: 1000000000, UserUID: 1001, AncUID: 1002, FileUID: rootNoID, Hook: 4, Reason: 1 | 2})
	euidOnly := rootEvent(t, rootTail{UID: 1001, SUID: 1001, UserUID: 1001, AncUID: 1001, FileUID: rootNoID, Hook: 3, Reason: 1})
	other := rootEvent(t, rootTail{UID: 1003, UserUID: 1003, AncUID: 1003, FileUID: rootNoID, Hook: 2, Reason: 1})
	for _, ev := range []kmitigation.Event{inPlace, euidOnly, euidOnly, other} {
		b.handle(ev)
	}
	if len(ch) != 2 {
		t.Fatalf("findings = %d, want one per attributed account", len(ch))
	}
	first := <-ch
	if first.Check != "unexplained_root" || first.Message != `Process holds root that no exec, setuid call or kernel helper granted: uid=1001 exe="sh"` {
		t.Fatalf("first finding = %+v", first)
	}
	if first.Process == nil || first.Process.PID != 4242 {
		t.Fatalf("first finding process = %+v, want the cached pid 4242", first.Process)
	}
	if f := <-ch; !strings.Contains(f.Message, "uid=1003 ") {
		t.Fatalf("second finding = %q", f.Message)
	}

	clock = clock.Add(kmitigationAlertWindow)
	b.alerts.flush(false)
	if len(ch) != 1 {
		t.Fatalf("summaries = %d, want 1", len(ch))
	}
	if f := <-ch; f.Check != "unexplained_root" || f.Message != "Process holds root that no exec, setuid call or kernel helper granted: uid=1001, 2 more within 1m0s" {
		t.Fatalf("summary = %+v", f)
	}
	if b.EventCount() != 4 {
		t.Fatalf("EventCount = %d, want 4", b.EventCount())
	}
}

// A window keeps one kind of finding: a Critical event or a helper start
// is never folded into the High window a full table opened for the same
// account, and goes out at once with its own severity.
func TestUnexplainedRootBackendKeepsFindingKindsApart(t *testing.T) {
	withFakeUnexplainedRoot(t, "", nil)
	ch := make(chan alert.Finding, 10)
	b := startUnexplainedRoot(ch, &config.Config{}, kmitigation.HostFacts{})
	if b == nil {
		t.Fatal("backend not started")
	}
	clock := time.Unix(1700000000, 0)
	b.alerts.now = func() time.Time { return clock }

	tableFull := rootEvent(t, rootTail{UID: 1001, UserUID: 1001, AncUID: 1001, FileUID: rootNoID, Hook: 1, Reason: 1 | 8})
	inPlace := rootEvent(t, rootTail{UserUID: 1001, AncUID: 1001, FileUID: rootNoID, Hook: 4, Reason: 1 | 2 | 8})
	helper := rootEvent(t, rootTail{AncUID: rootNoID, FileUID: 1001, FileMode: 0o100755, Hook: 6, Reason: 4 | 8})
	for _, ev := range []kmitigation.Event{tableFull, inPlace, helper, tableFull} {
		b.handle(ev)
	}
	want := []struct {
		sev    alert.Severity
		prefix string
	}{
		{alert.High, "CSM could not verify"},
		{alert.Critical, "Process holds root"},
		{alert.Critical, "Kernel attempted to start a helper"},
	}
	if len(ch) != len(want) {
		t.Fatalf("findings = %d, want %d", len(ch), len(want))
	}
	for i, w := range want {
		if f := <-ch; f.Severity != w.sev || !strings.HasPrefix(f.Message, w.prefix) || !strings.Contains(f.Message, "uid=1001") {
			t.Fatalf("finding %d = %v %q, want %v %q... uid=1001", i, f.Severity, f.Message, w.sev, w.prefix)
		}
	}

	clock = clock.Add(kmitigationAlertWindow)
	b.alerts.flush(false)
	if len(ch) != 1 {
		t.Fatalf("summaries = %d, want 1", len(ch))
	}
	if f := <-ch; f.Severity != alert.High || f.Message != "CSM could not verify how this process obtained root: uid=1001, 1 more within 1m0s" {
		t.Fatalf("summary = %v %q", f.Severity, f.Message)
	}
}

// The daemon starts the entry after the catalog loop, publishes its queues
// and records it stopped on shutdown.
func TestKernelMitigationsStartUnexplainedRoot(t *testing.T) {
	withFakeUnexplainedRoot(t, "", nil)
	d := &Daemon{cfg: &config.Config{}, stopCh: make(chan struct{})}
	d.startKernelMitigations(kmitigation.HostFacts{})
	if st := mitigationStatus(t, kmitigation.UnexplainedRoot.ID); st.Mode != kmitigation.ModeDetect || st.Events != 5 {
		t.Fatalf("running status = %+v", st)
	}
	d.queueSourcesMu.RLock()
	_, ok := d.queueSources["bpf.kmitigation."+kmitigation.UnexplainedRoot.ID]
	d.queueSourcesMu.RUnlock()
	if !ok {
		t.Fatal("unexplained-root queues not registered")
	}
	close(d.stopCh)
	d.wg.Wait()
	if st := mitigationStatus(t, kmitigation.UnexplainedRoot.ID); st.Mode != kmitigation.ModeOff || st.Reason != "monitor stopped" {
		t.Fatalf("stopped status = %+v", st)
	}
}
