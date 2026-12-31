//go:build linux

package daemon

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/processhandle"
)

// Alert deduplication must not hide a second copy that was already queued
// when the operator switched to live response.
func TestQueuedFileAndProcessFromDryRunGetOneLiveResponse(t *testing.T) {
	cfg, hook := emailRepeatSetup(t)
	_, restore := openTestBoltStore(t, cfg.StatePath)
	defer restore()
	cfg.AutoResponse.Enabled, cfg.AutoResponse.KillProcesses, cfg.AutoResponse.QuarantineFiles = true, true, true
	cfg.AutoResponse.DryRun = nil
	d := openRepeatDaemon(t, cfg)
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	config.SetActive(cfg)
	homes := t.TempDir()
	t.Cleanup(checks.SetAccountHomeRootsForTest([]string{homes}))
	t.Cleanup(checks.SetQuarantineDirForTest(t.TempDir()))
	path := filepath.Join(homes, "alice", "sample.bin")
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("test evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	ev, exited := startWorker(t)
	pid, err := strconv.Atoi(ev.PID)
	if err != nil {
		t.Fatal(err)
	}
	f := alert.Finding{Severity: alert.Critical, Check: "backdoor_binary", Message: "queued file", FilePath: path, Timestamp: time.Now()}
	p := alert.Finding{Severity: alert.Critical, Check: "suspicious_process", Message: "queued worker", PID: pid, Timestamp: time.Now()}
	// Only the first report could confirm the program's name. State
	// keeps this report, but response sees the first unmuted one.
	muted := p
	muted.Program = ev.Exe
	rules := checkWideSuppression(p.Check)
	rules[0].PathPattern = muted.Program
	if err := d.store.SaveSuppressions(rules); err != nil {
		t.Fatal(err)
	}
	queued := []alert.Finding{f, p}
	d.dispatchBatch([]alert.Finding{f, muted, p})
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("file unavailable during dry run: %v", err)
	}
	select {
	case <-exited:
		t.Fatal("dry run stopped the process")
	default:
	}
	if len(d.store.FilterNew(queued)) != 0 {
		t.Fatal("the queued reports should already be known")
	}
	live := *cfg
	live.AutoResponse.DryRun = new(false)
	config.SetActive(&live)
	d.dispatchBatch(queued)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("queued file was not quarantined after reload: %v", err)
	}
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Error("queued process was not stopped after reload")
	}
	// Removing a file deliberately clears its alert. The process finding
	// stays known, even though its response has just run.
	d.dispatchBatch([]alert.Finding{p})
	for _, marker := range []string{"backdoor_binary - queued file", "suspicious_process - queued worker", "AUTO-KILL:", "AUTO-QUARANTINE:"} {
		if got := hook.count(marker); got != 1 {
			t.Errorf("%q delivered %d times, want one", marker, got)
		}
	}
}

// Realtime PHP reports travel through a second alert filter before the
// worker can verify the file and send back a scheduled verdict.
func TestQueuedPHPFromDryRunGetsOneLiveResponse(t *testing.T) {
	cfg, hook := emailRepeatSetup(t)
	_, restore := openTestBoltStore(t, cfg.StatePath)
	defer restore()
	cfg.AutoResponse.Enabled, cfg.AutoResponse.QuarantineFiles = true, true
	cfg.AutoResponse.DryRun = nil
	d := openRepeatDaemon(t, cfg)
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	config.SetActive(cfg)
	homes := t.TempDir()
	t.Cleanup(checks.SetAccountHomeRootsForTest([]string{homes}))
	t.Cleanup(checks.SetQuarantineDirForTest(t.TempDir()))
	path := filepath.Join(homes, "alice", "sample.php")
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	payload := "<?php\n$u = 'https://pastebin.com/raw/abc';\nev" + "al(base64_decode($x));\n"
	if err := os.WriteFile(path, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	f := alert.Finding{Severity: alert.Critical, Check: "obfuscated_php_realtime", Message: "queued PHP", FilePath: path}
	checkFile := func(cfg *config.Config) {
		t.Helper()
		if got := len(d.phpEscalations); got != 1 {
			t.Fatalf("queued %d PHP checks, want one (dry run %t)", got, checks.ResponseDryRun(cfg))
		}
		verified := checks.EscalateRealtimePHP(cfg, []alert.Finding{<-d.phpEscalations})
		if len(verified) != 1 || verified[0].Severity != alert.Critical {
			t.Fatalf("expected a critical verdict, got %+v", verified)
		}
		d.dispatchBatch(verified)
	}
	d.dispatchBatch([]alert.Finding{f})
	checkFile(cfg)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("file unavailable during dry run: %v", err)
	}
	live := *cfg
	live.AutoResponse.DryRun = new(false)
	config.SetActive(&live)
	d.dispatchBatch([]alert.Finding{f})
	d.dispatchBatch([]alert.Finding{f})
	checkFile(&live)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("file was not quarantined after reload: %v", err)
	}
	if got := hook.count("obfuscated_php_realtime - queued PHP"); got != 1 {
		t.Errorf("delivered the original alert %d times, want one", got)
	}
}

// A repeat of a seen finding reaches no responder, so a database finding that
// dry run only previewed would never be acted on.
func TestDatabaseFindingFromDryRunIsHandedOverOnceLive(t *testing.T) {
	cfg, _ := emailRepeatSetup(t)
	_, restore := openTestBoltStore(t, cfg.StatePath)
	defer restore()
	d := openRepeatDaemon(t, cfg)
	cfg.AutoResponse.Enabled, cfg.AutoResponse.CleanDatabase = true, true
	live := []alert.Finding{}
	previous := autoRespondDBMalware
	t.Cleanup(func() { autoRespondDBMalware = previous })
	autoRespondDBMalware = func(cfg *config.Config, findings []alert.Finding, can func(alert.Finding) bool) []alert.Finding {
		if !checks.ResponseDryRun(cfg) {
			live = append(live, findings...)
			return nil
		}
		return previous(cfg, findings, can)
	}
	f := alert.Finding{Severity: alert.High, Check: "db_options_injection", Message: "injected option", Details: "Database: site\nOption: widget"}
	scan := func(findings ...alert.Finding) {
		for i := range findings {
			findings[i].Timestamp = time.Now()
		}
		d.dispatchBatch(findings)
	}
	cfg.AutoResponse.DryRun = nil
	scan(f)
	scan(f)

	cfg.AutoResponse.DryRun = new(false)
	cfg.AutoResponse.CleanDatabase = false
	scan(f)
	if len(live) != 0 {
		t.Fatalf("disabled database responder got %+v", live)
	}
	cfg.AutoResponse.CleanDatabase = true
	scan(alert.Finding{Severity: alert.High, Check: "db_options_injection", Message: "another site", Details: "Database: other\nOption: widget"})
	if len(live) != 1 || live[0].Message != "another site" {
		t.Fatalf("live responder got %+v, want only the finding of this batch", live)
	}
	live = nil
	// Nothing in this batch is new, so only the preview can keep it going.
	scan(f)
	if len(live) != 1 || live[0].Message != f.Message {
		t.Fatalf("live responder got %+v, want the previewed finding", live)
	}
	scan(f)
	if len(live) != 1 {
		t.Fatalf("live responder got the finding again: %+v", live)
	}
}

func TestSuppressedDatabaseFindingIsNotHandedOver(t *testing.T) {
	cfg, _ := emailRepeatSetup(t)
	_, restore := openTestBoltStore(t, cfg.StatePath)
	defer restore()
	d := openRepeatDaemon(t, cfg)
	cfg.AutoResponse.Enabled, cfg.AutoResponse.CleanDatabase = true, true
	f := alert.Finding{Severity: alert.High, Check: "db_options_injection", Message: "injected option", Details: "Database: site\nOption: muted", Timestamp: time.Now()}
	cfg.AutoResponse.DryRun = nil
	d.dispatchBatch([]alert.Finding{f})

	if err := d.store.SaveSuppressions(checkWideSuppression(f.Check)); err != nil {
		t.Fatal(err)
	}
	cfg.AutoResponse.DryRun = new(false)
	previous := autoRespondDBMalware
	t.Cleanup(func() { autoRespondDBMalware = previous })
	autoRespondDBMalware = func(_ *config.Config, findings []alert.Finding, _ func(alert.Finding) bool) []alert.Finding {
		if len(findings) != 0 {
			t.Errorf("a muted repeat reached the responder: %+v", findings)
		}
		return nil
	}
	d.dispatchBatch([]alert.Finding{f})
}

func startWorker(t *testing.T) (ev checks.AFAlgEvent, exited <-chan struct{}) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("CSM stops no process of root")
	}
	shell, err := os.ReadFile("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "worker")
	if err := os.WriteFile(path, shell, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, "-c", "read line")
	cmd.Args[0] = "sh"
	if _, err := cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-done })
	return checks.AFAlgEvent{PID: strconv.Itoa(cmd.Process.Pid), Exe: path, UID: currentUID(), Timestamp: eventTimestamp(0)}, done
}

func TestAFAlgDryRunSparesProcess(t *testing.T) {
	for setting, value := range map[string]*bool{"omitted": nil, "true": new(true)} {
		t.Run(setting, func(t *testing.T) {
			prev := config.Active()
			t.Cleanup(func() { config.SetActive(prev) })
			config.SetActive(nil)
			sink := captureActionRecords(t)
			ev, exited := startWorker(t)
			// This reaction has its own switch, so auto_response stays off.
			cfg := &config.Config{StatePath: t.TempDir()}
			cfg.AutoResponse.CopyFailKillProcess = true
			cfg.AutoResponse.DryRun = value
			for range 2 {
				reactToAFAlgEvent(cfg, ev, make(chan alert.Finding, 1))
			}
			select {
			case <-exited:
				t.Fatal("dry run stopped the process")
			case <-time.After(200 * time.Millisecond):
			}
			if len(sink.records) != 1 {
				t.Fatalf("records = %+v, want one preview", sink.records)
			}
			if rec := sink.records[0]; rec.Op != "respond.kill_process" || rec.Result != actionlog.DryRun || rec.Target != "pid "+ev.PID || rec.ActorDetail != ev.Exe {
				t.Fatalf("record = %+v", rec)
			}

			cfg.AutoResponse.DryRun = new(false)
			reactToAFAlgEvent(cfg, ev, make(chan alert.Finding, 1))
			select {
			case <-exited:
			case <-time.After(5 * time.Second):
				t.Fatal("the live reaction left the process running")
			}
			if len(sink.records) != 2 || sink.records[1].Result != actionlog.Applied {
				t.Fatalf("records = %+v, want the live kill", sink.records)
			}
		})
	}
}

func TestAFAlgDryRunReloadBeforeSignal(t *testing.T) {
	old, prev := signalAFAlgProcess, config.Active()
	t.Cleanup(func() {
		signalAFAlgProcess = old
		config.SetActive(prev)
	})
	sink := captureActionRecords(t)
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.CopyFailKillProcess = true
	cfg.AutoResponse.DryRun = new(false)
	config.SetActive(cfg)
	ev := checks.AFAlgEvent{PID: "4242", Exe: filepath.Join(t.TempDir(), "worker"), UID: currentUID(), Timestamp: eventTimestamp(time.Second)}
	fakeAFAlgProc(t, 4242, ev.Exe, 1000, 100)
	signalAFAlgProcess = func(_ context.Context, _ int, _ syscall.Signal, verify func() error) error {
		held := *cfg
		held.AutoResponse.DryRun = nil
		config.SetActive(&held)
		if err := verify(); err != nil {
			return err
		}
		t.Fatal("pidfd verification allowed a signal after reload")
		return nil
	}
	reactToAFAlgEvent(cfg, ev, make(chan alert.Finding, 1))
	if len(sink.records) != 1 || sink.records[0].Result != actionlog.DryRun || sink.records[0].ActorDetail != ev.Exe {
		t.Fatalf("want one preview after reload, got %+v", sink.records)
	}
}

func TestAFAlgDryRunRecordsNoRefusal(t *testing.T) {
	for _, why := range []string{"other program", "unsupported"} {
		t.Run(why, func(t *testing.T) {
			sink := captureActionRecords(t)
			fakeAFAlgProc(t, 4242, "/tmp/offender", 1000, 100)
			ev := checks.AFAlgEvent{PID: "4242", Exe: "/tmp/offender", UID: currentUID(), Timestamp: eventTimestamp(time.Second)}
			if why == "other program" {
				ev.Exe = "/tmp/other"
			}
			old := signalAFAlgProcess
			t.Cleanup(func() { signalAFAlgProcess = old })
			signalAFAlgProcess = func(_ context.Context, _ int, _ syscall.Signal, verify func() error) error {
				if why == "unsupported" {
					return processhandle.ErrUnsupported
				}
				return verify()
			}
			cfg := &config.Config{}
			cfg.AutoResponse.CopyFailKillProcess = true
			reactToAFAlgEvent(cfg, ev, make(chan alert.Finding, 1))
			if len(sink.records) != 0 {
				t.Fatalf("records = %+v", sink.records)
			}
		})
	}
}

func TestRespawnScanSaysDryRunChangedNothing(t *testing.T) {
	st, _ := openTestScanJobStores(t)
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.QuarantineFiles = true, true
	config.SetActive(cfg)
	path := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(path, []byte("test evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &ScanJobManager{st: st}
	f := alert.Finding{Check: "backdoor_binary", Severity: alert.Critical, FilePath: path}
	got := m.annotateQuarantine(scanJobRequest{automatic: true}, f)
	if got.RemediationStatus != "left_for_review" || !strings.Contains(got.RemediationDetail, "dry run") {
		t.Fatalf("status = %q, detail = %q", got.RemediationStatus, got.RemediationDetail)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "test evidence" {
		t.Fatalf("file = %q, %v", data, err)
	}
	cfg.AutoResponse.QuarantineFiles = false
	if got := m.annotateQuarantine(scanJobRequest{automatic: true}, f); got.RemediationDetail != "" {
		t.Fatalf("detail = %q with quarantine off", got.RemediationDetail)
	}
}
