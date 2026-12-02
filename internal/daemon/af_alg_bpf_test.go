//go:build linux && bpf

package daemon

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/kmitigation"
)

func TestProbeBPFLSMMatchesAttachment(t *testing.T) {
	caps := bpf.Probe()
	// Observe mode loads the entry report-only: BPF LSM hooks are kernel-wide
	// and test:kernel runs packages in parallel, so a block-mode attach here
	// could refuse another package's AF_ALG test socket.
	mon, err := tryStartBPFLSM(context.Background(), make(chan alert.Finding, 8), &config.Config{Mode: config.ModeObserve})
	if !caps.LSMAttach || !caps.Ringbuf {
		if !errors.Is(err, bpf.ErrUnsupported) || mon != nil {
			t.Fatalf("unsupported capabilities: monitor=%v err=%v", mon, err)
		}
		return
	}
	if err != nil || mon == nil {
		t.Fatalf("advertised BPF capability did not attach: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	mon.Run(ctx)
	if st := afAlgMitigationStatus(t); st.Mode != kmitigation.ModeOff || st.Reason == "" {
		t.Fatalf("detached mitigation still reports %+v", st)
	}
}

// TestTryStartBPFLSM_AttachesAndShutsDown loads the AF_ALG LSM program,
// attaches it, runs the backend briefly, and confirms a clean shutdown.
// On a kernel without BPF LSM the load fails and the test reports
// bpf.ErrUnsupported, which the coordinator turns into "fall back to
// audit listener."
func TestTryStartBPFLSM_AttachesAndShutsDown(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("BPF program load requires root / CAP_BPF")
	}
	ch := make(chan alert.Finding, 8)
	mon, err := tryStartBPFLSM(context.Background(), ch, &config.Config{Mode: config.ModeObserve})
	if err != nil {
		// Acceptable on hosts without BPF LSM trampoline support.
		t.Skipf("BPF LSM unavailable on this kernel: %v", err)
	}
	if mon == nil {
		t.Fatal("backend was nil with no error")
	}
	if st := afAlgMitigationStatus(t); st.Mode != kmitigation.ModeDetect {
		t.Fatalf("observe mode loaded mitigation in %s", st.Mode)
	}
	if mon.Mode() != "bpf-lsm" {
		t.Fatalf("Mode = %q, want bpf-lsm", mon.Mode())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	mon.Run(ctx)
}

// A loop on the refused socket() call reaches the hook once per attempt. The
// shared alert channel must get the first attempt per (uid, verdict) and one
// summary per window, never one finding per attempt.
func TestAFAlgBPFCoalescesRefusedLoop(t *testing.T) {
	ch := make(chan alert.Finding, 2000)
	a := newAFAlgBPF(nil, ch, &config.Config{})
	ev := kmitigation.Event{Verdict: kmitigation.VerdictRefused, UID: 1001, PID: 42, Comm: "loop", Exe: "/tmp/loop"}
	for range 1000 {
		a.handle(ev)
	}
	if len(ch) != 1 {
		t.Fatalf("findings after 1000 refused attempts = %d, want 1", len(ch))
	}
	if f := <-ch; f.Check != "af_alg_socket_use" || f.Message != "AF_ALG socket opened by uid=1001 exe=/tmp/loop" {
		t.Fatalf("first finding = %q (%s)", f.Message, f.Check)
	}
	if a.EventCount() != 1000 {
		t.Fatalf("EventCount = %d, want every attempt counted", a.EventCount())
	}
}
