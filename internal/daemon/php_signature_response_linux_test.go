//go:build linux

package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

type phpSignatureOptions struct {
	padding              string
	fail, cooldown, yara bool
}

func phpSignatureEvent(t *testing.T, opts phpSignatureOptions) (*Daemon, []alert.Finding, *repeatWebhook) {
	t.Helper()
	if opts.yara {
		useRealtimeRules(t, realtimeHighRule)
	} else {
		useRealtimeRules(t, realtimeOrderedRules)
	}
	useYARARules(t, yaraRule("test", "critical", "webshell", opts.yara))
	cfg, hook := emailRepeatSetup(t)
	_, restore := openTestBoltStore(t, cfg.StatePath)
	t.Cleanup(restore)
	cfg.AutoResponse.Enabled, cfg.AutoResponse.QuarantineFiles = true, true
	cfg.AutoResponse.DryRun = new(false)
	root := t.TempDir()
	t.Cleanup(checks.SetAccountHomeRootsForTest([]string{root}))
	quarantine := filepath.Join(root, "quarantine")
	t.Cleanup(checks.SetQuarantineDirForTest(quarantine))
	if opts.fail {
		if err := os.WriteFile(quarantine, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(root, "alice", "public_html", "x.php")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	body := "<?php\n$u = 'pastebin.com/raw/abc';\nev" + "al(base64_decode($x));\n/* EVIL_MARKER_C " + opts.padding + " */"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	d := openRepeatDaemon(t, cfg)
	ch := make(chan alert.Finding, 8)
	fm := &FileMonitor{cfg: cfg, alertCh: ch}
	if opts.cooldown {
		if !fm.sendAlertWithPath(alert.Critical, "signature_match_realtime", "prior", "", path, "") {
			t.Fatal("could not start signature cooldown")
		}
		<-ch
	}
	if !fm.checkPHPContent(openRawFd(t, path), path, "") {
		t.Fatal("PHP detection missing")
	}
	close(ch)
	var batch []alert.Finding
	for f := range ch {
		f.TenantID = "alice"
		batch = append(batch, f)
	}
	want := []string{"php_dropper_realtime", "obfuscated_php_realtime", "yara_match_realtime"}
	if !opts.cooldown && !opts.yara {
		want = slices.Insert(want, 2, "signature_match_realtime")
	}
	if len(batch) != len(want) {
		t.Fatalf("got %d findings, want %v", len(batch), want)
	}
	for i, f := range batch {
		if f.Check != want[i] || f.Severity != alert.Critical {
			t.Fatalf("finding %d was %s (%s), want Critical %s", i, f.Check, f.Severity, want[i])
		}
	}
	return d, batch, hook
}

func requireFailedQuarantines(t *testing.T, d *Daemon, want int) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(d.cfg.StatePath, "file-response.json"))
	if err != nil {
		t.Fatal(err)
	}
	var ledger struct {
		Attempts []struct{ Failed, Pending bool }
	}
	if err := json.Unmarshal(data, &ledger); err != nil {
		t.Fatal(err)
	}
	if len(ledger.Attempts) != want {
		t.Fatalf("want %d attempts, got %+v", want, ledger.Attempts)
	}
	for _, attempt := range ledger.Attempts {
		if !attempt.Failed || attempt.Pending {
			t.Fatalf("want a completed failure, got %+v", attempt)
		}
	}
}

func TestPHPSignatureResponseOnce(t *testing.T) {
	dense := strings.Repeat("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-", 4096)
	later := strings.Repeat("a", checks.RealtimeCodeHeadBytes) + dense
	for _, tc := range []struct {
		name, padding                            string
		cooldown, split, reverse, phpFirst, yara bool
		wantVerdicts                             int
	}{
		{name: "batch", padding: later},
		{name: "batch reversed", padding: later, reverse: true},
		{name: "batch across ticks", padding: later, split: true, wantVerdicts: 2},
		{name: "PHP response before signature", padding: later, split: true, phpFirst: true, wantVerdicts: 1},
		{name: "inline across ticks", padding: dense, split: true},
		{name: "inline during cooldown", padding: dense, cooldown: true},
		{name: "inline YARA across ticks", padding: dense, split: true, yara: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, batch, _ := phpSignatureEvent(t, phpSignatureOptions{padding: tc.padding, fail: true, cooldown: tc.cooldown, yara: tc.yara})
			if tc.reverse {
				slices.Reverse(batch)
			}
			var results []alert.Finding
			if tc.split {
				// A worker can finish before the signature reaches dispatch.
				// Its verdict can arrive on either side of the signature.
				verdicts := 0
				for _, f := range batch {
					d.dispatchBatch([]alert.Finding{f})
					for len(d.phpEscalations) > 0 {
						source := <-d.phpEscalations
						result := checks.EscalateRealtimePHP(d.cfg, []alert.Finding{source})
						if len(result) != 1 {
							t.Fatalf("got %d verdicts for %s", len(result), source.Check)
						}
						verdicts++
						if tc.phpFirst {
							d.dispatchBatch(result)
						} else {
							results = append(results, result...)
						}
					}
				}
				if verdicts != tc.wantVerdicts {
					t.Errorf("got %d PHP verdicts, want %d", verdicts, tc.wantVerdicts)
				}
			} else {
				d.dispatchBatch(batch)
				if len(d.phpEscalations) != 0 {
					t.Error("queued PHP analysis despite signature response")
				}
			}
			for _, result := range results {
				d.dispatchBatch([]alert.Finding{result})
			}
			requireFailedQuarantines(t, d, 1)
		})
	}
}

func TestPHPSignatureResponseFreshEvent(t *testing.T) {
	d, batch, _ := phpSignatureEvent(t, phpSignatureOptions{padding: string(variedText(4096)), fail: true})
	path := batch[0].FilePath
	requireFailedQuarantines(t, d, 1)
	fm := &FileMonitor{cfg: d.cfg, alertCh: make(chan alert.Finding, 8)}
	if !fm.checkPHPContent(openRawFd(t, path), path, "") {
		t.Fatal("PHP detection missing on the next file event")
	}
	requireFailedQuarantines(t, d, 2)
}

// PHP analysis can reach dispatch while the monitor is still judging rules.
func TestPHPSignatureConcurrentVerdicts(t *testing.T) {
	inline := inlineQuarantineSignature
	t.Cleanup(func() { inlineQuarantineSignature = inline })
	var resume func()
	inlineQuarantineSignature = func(cfg *config.Config, f *alert.Finding, path string, data []byte, info os.FileInfo) (string, bool, *alert.Finding) {
		snapshot := *f
		resume = func() { inline(cfg, &snapshot, path, data, info) }
		return "", false, nil
	}
	d, batch, _ := phpSignatureEvent(t, phpSignatureOptions{padding: string(variedText(4096)), fail: true})
	verdict := checks.EscalateRealtimePHP(d.cfg, batch[:1])
	if len(verdict) != 1 || resume == nil {
		t.Fatal("expected one PHP verdict and a pending inline response")
	}
	var wg sync.WaitGroup
	wg.Go(resume)
	wg.Go(func() { checks.AutoQuarantineFiles(d.cfg, verdict) })
	wg.Wait()
	requireFailedQuarantines(t, d, 1)
}

// A changed snapshot leaves the current file open to a fresh judgement.
func TestPHPSignatureResponseAfterEdit(t *testing.T) {
	inline := inlineQuarantineSignature
	t.Cleanup(func() { inlineQuarantineSignature = inline })
	inlineQuarantineSignature = func(cfg *config.Config, f *alert.Finding, path string, data []byte, info os.FileInfo) (string, bool, *alert.Finding) {
		edited := strings.Replace(string(data), "EVIL_MARKER_C ", "EVIL_MARKER_C\t", 1)
		if err := os.WriteFile(path, []byte(edited), 0600); err != nil {
			t.Fatal(err)
		}
		return inline(cfg, f, path, data, info)
	}
	d, batch, hook := phpSignatureEvent(t, phpSignatureOptions{padding: string(variedText(4096))})
	if batch[2].AutoFileResponseEvaluated {
		t.Fatal("inline response closed the edited file to further checks")
	}
	d.dispatchBatch(batch)
	if _, err := os.Stat(batch[0].FilePath); !os.IsNotExist(err) || hook.count("AUTO-QUARANTINE: ") != 1 || len(d.phpEscalations) != 0 {
		t.Fatalf("want one quarantine of the edited file, stat error %v, queued %d", err, len(d.phpEscalations))
	}
}

func TestPHPWeakSignatureKeepsFreshEvidence(t *testing.T) {
	for _, mode := range []string{"new", "seen PHP first", "suppressed signature", "suppressed PHP"} {
		t.Run(mode, func(t *testing.T) {
			d, batch, hook := phpSignatureEvent(t, phpSignatureOptions{})
			sweeps := stubQueueCompanionSweeps(t)
			var rules []state.SuppressionRule
			switch mode {
			case "seen PHP first":
				d.store.Update(batch[:1])
			case "suppressed signature":
				rules = []state.SuppressionRule{{Check: "signature_match_realtime"}}
			case "suppressed PHP":
				rules = []state.SuppressionRule{{Check: "obfuscated_php_realtime"}, {Check: "php_dropper_realtime"}}
			}
			if err := d.store.SaveSuppressions(rules); err != nil {
				t.Fatal(err)
			}
			d.dispatchBatch(batch)
			if hook.count("YARA rule match") != 1 {
				t.Fatal("missing YARA notification")
			}
			wantSignature := 1
			if mode == "suppressed signature" {
				wantSignature = 0
			}
			if got := hook.count("Signature match ["); got != wantSignature {
				t.Fatalf("got %d signature notifications, want %d", got, wantSignature)
			}
			if mode == "suppressed PHP" {
				if len(d.phpEscalations) != 0 || hook.count("Obfuscated PHP detected") != 0 {
					t.Fatal("rule match overrode PHP suppression")
				}
				return
			}
			if len(d.phpEscalations) != 1 {
				t.Fatalf("queued %d PHP analyses, want one", len(d.phpEscalations))
			}
			if len(*sweeps) != 1 || !slices.ContainsFunc((*sweeps)[0], func(f alert.Finding) bool { return f.Check == "obfuscated_php_realtime" }) {
				t.Fatal("missing PHP companion sweep")
			}
			if hook.count("Obfuscated PHP detected") != 1 {
				t.Fatal("missing PHP notification")
			}
			startPHPEscalationWorker(t, d)
			result := receivePHPEscalation(t, d)
			d.dispatchBatch([]alert.Finding{result})
			if _, err := os.Stat(batch[0].FilePath); !os.IsNotExist(err) || hook.count("AUTO-QUARANTINE: ") != 1 {
				t.Fatalf("missing scheduled quarantine or notification, stat error %v", err)
			}
			incidents := IncidentCorrelator().Snapshot()
			if len(incidents) != 1 || !slices.Contains(incidents[0].Findings, result.Fingerprint()) ||
				!slices.Contains(incidents[0].Findings, batch[1].Fingerprint()) {
				t.Fatal("PHP evidence missing from incident")
			}
		})
	}
}

// A replayed finding carries no in-memory state from its producer.
func TestPHPSignatureReplayUsesBatchDecision(t *testing.T) {
	for _, mode := range []string{"strong", "weak", "evaluated duplicate", "different content", "seen", "suppressed"} {
		t.Run(mode, func(t *testing.T) {
			cfg, _ := emailRepeatSetup(t)
			cfg.AutoResponse.Enabled, cfg.AutoResponse.QuarantineFiles = true, true
			cfg.AutoResponse.DryRun = new(false)
			d := openRepeatDaemon(t, cfg)
			root := t.TempDir()
			t.Cleanup(checks.SetAccountHomeRootsForTest([]string{root}))
			t.Cleanup(checks.SetQuarantineDirForTest(filepath.Join(root, "quarantine")))
			path := filepath.Join(root, "alice", "public_html", "x.php")
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			body := "<?php " + packedShell
			if mode == "weak" {
				body = "<?php echo 1;"
			}
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			php := alert.Finding{Check: "obfuscated_php_realtime", FilePath: path, Severity: alert.Critical}
			sig := alert.Finding{Check: "signature_match_realtime", FilePath: path, Severity: alert.Critical, Details: "Category: webshell\n"}
			batch := []alert.Finding{php, sig}
			switch mode {
			case "different content":
				batch[1].ContentSHA256 = checks.FileContentSHA256(path)
				earlier := sig
				earlier.AutoFileResponseEvaluated = true
				earlier.ContentSHA256 = "previous"
				batch = append(batch, earlier)
			case "evaluated duplicate":
				sig.AutoFileResponseEvaluated = true
				batch = append(batch, sig)
			case "seen":
				d.store.Update([]alert.Finding{sig})
			case "suppressed":
				if err := d.store.SaveSuppressions([]state.SuppressionRule{{Check: sig.Check}}); err != nil {
					t.Fatal(err)
				}
			}
			d.dispatchBatch(batch)
			_, err := os.Stat(path)
			move := mode == "strong" || mode == "different content"
			if move && !os.IsNotExist(err) || !move && err != nil {
				t.Fatalf("unexpected file response, stat error %v", err)
			}
			want := 1
			if move || mode == "evaluated duplicate" {
				want = 0
			}
			if len(d.phpEscalations) != want {
				t.Fatalf("queued %d analyses, want %d", len(d.phpEscalations), want)
			}
		})
	}
}
