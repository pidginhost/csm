//go:build linux

package daemon

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/processhandle"
)

func TestAFAlgVerifiesIdentityAfterRuleRead(t *testing.T) {
	const exe = "/tmp/offender"
	fakeAFAlgProc(t, 4242, exe, 1000, 100)
	ev := checks.AFAlgEvent{PID: "4242", Exe: exe, UID: currentUID(), Timestamp: eventTimestamp(time.Second)}
	if _, valid, why := afAlgKillTarget(ev); !valid {
		t.Fatal(why)
	}
	read := false
	err := verifyAFAlgSignal(ev, func() error {
		read = true
		status := filepath.Join(procRootDir, ev.PID, "status")
		if err := os.WriteFile(status, []byte("Uid:\t1001\t0\t1001\t1001\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return nil
	})
	if !read || err == nil {
		t.Fatalf("changed process accepted or rules not read: read = %t, err = %v", read, err)
	}
}

func TestAFAlgReactionVerifiesAfterAcquiringHandle(t *testing.T) {
	for _, reason := range []string{"eligible", "root transition", "stale", "unsupported"} {
		t.Run(reason, func(t *testing.T) {
			sink := captureActionRecords(t)
			fakeAFAlgProc(t, 4242, "/tmp/offender", 1000, 100)
			status := filepath.Join(procRootDir, "4242", "status")
			if err := os.WriteFile(status, []byte("Uid:\t1001\t1001\t1001\t1001\n"), 0600); err != nil {
				t.Fatal(err)
			}
			ev := checks.AFAlgEvent{PID: "4242", Exe: "/tmp/offender", UID: "1001", Timestamp: eventTimestamp(time.Second)}
			if reason == "stale" {
				ev.Timestamp = eventTimestamp(950 * time.Second)
			}
			old := signalAFAlgProcess
			t.Cleanup(func() { signalAFAlgProcess = old })
			opened, verified, signaled := 0, 0, 0
			signalAFAlgProcess = func(ctx context.Context, pid int, sig syscall.Signal, verify func() error) error {
				if ctx == nil || pid != 4242 || sig != syscall.SIGKILL {
					t.Fatalf("signal target=%d signal=%d", pid, sig)
				}
				opened++
				if reason == "unsupported" {
					return processhandle.ErrUnsupported
				}
				if reason == "root transition" {
					if err := os.WriteFile(status, []byte("Uid:\t1001\t0\t1001\t1001\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				verified++
				if err := verify(); err != nil {
					return err
				}
				signaled++
				return nil
			}
			cfg := &config.Config{}
			cfg.AutoResponse.CopyFailKillProcess = true
			cfg.AutoResponse.DryRun = new(false)
			notices := make(chan alert.Finding, 1)
			reactToAFAlgEvent(cfg, ev, notices)
			if len(notices) != 0 {
				t.Fatal("readable rules raised a pause")
			}
			wantResult := actionlog.Refused
			if reason == "eligible" {
				wantResult = actionlog.Applied
			}
			if reason == "unsupported" {
				wantResult = actionlog.Failed
			}
			if len(sink.records) != 1 || sink.records[0].Op != "respond.kill_process" || sink.records[0].Result != wantResult {
				t.Fatalf("records=%+v", sink.records)
			}
			wantSignals, wantVerify := 0, 1
			if reason == "eligible" {
				wantSignals = 1
			}
			if reason == "unsupported" {
				wantVerify = 0
			}
			if opened != 1 || verified != wantVerify || signaled != wantSignals {
				t.Fatalf("open/verify/signal=%d/%d/%d want=1/%d/%d", opened, verified, signaled, wantVerify, wantSignals)
			}
		})
	}
}

// Both live backends keep the startup config; the reaction must follow a
// reload in either direction.
func TestAFAlgReactionFollowsReload(t *testing.T) {
	captureActionRecords(t)
	old := signalAFAlgProcess
	prev := config.Active()
	t.Cleanup(func() { signalAFAlgProcess = old; config.SetActive(prev) })
	signals := 0
	signalAFAlgProcess = func(context.Context, int, syscall.Signal, func() error) error { signals++; return nil }

	for _, kill := range []bool{true, false} {
		startup, live := &config.Config{}, &config.Config{}
		startup.AutoResponse.CopyFailKillProcess = !kill
		startup.AutoResponse.DryRun = new(false)
		live.AutoResponse.CopyFailKillProcess = kill
		live.AutoResponse.DryRun = new(false)
		config.SetActive(live)
		signals = 0
		l := &AFAlgAuditListener{cfg: startup, alertCh: make(chan alert.Finding, 1)}
		l.handleLine(sampleAFAlgLine)
		want := 0
		if kill {
			want = 1
		}
		if signals != want {
			t.Errorf("live copy_fail_kill_process=%v: signals = %d, want %d", kill, signals, want)
		}
	}
}
