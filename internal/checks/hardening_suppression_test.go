package checks

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

// The individual fix tests exercise the operator's manual selection.
func ApplyHardening(cfg *config.Config, category string, names []string) ([]HardeningFixResult, error) {
	return (HardeningApplyRequest{Category: category, Names: names}).ApplyHardening(cfg)
}

func applyHardeningSingle(r store.AuditResult) HardeningFixResult {
	return hardeningPolicy{}.applyHardeningSingle(r)
}

func applySysctlFixes(items []store.AuditResult) []HardeningFixResult {
	return hardeningPolicy{}.applySysctlFixes(items)
}

func applySSHFixes(items []store.AuditResult) []HardeningFixResult {
	return hardeningPolicy{}.applySSHFixes(items)
}

func applyPHPFixes(items []store.AuditResult, installs []phpInstall) []HardeningFixResult {
	return hardeningPolicy{}.applyPHPFixes(items, installs)
}

func reserveHardeningFixes(t *testing.T, h *driftHost, items []store.AuditResult) {
	t.Helper()
	h.cfg.StatePath = h.dir
	drift := hardeningDrift{}
	var names []string
	for _, item := range items {
		h.operatorApplied(item.Name)
		names = append(names, item.Name)
		drift[item.Name] = &hardeningCheckHistory{}
	}
	drift.observe(items, h.now)
	got, _, err := drift.reserve(h.cfg, h.st, names)
	if err != nil || !slices.Equal(got, names) {
		t.Fatalf("reservation = %v, want %v, err = %v", got, names, err)
	}
}

func changeHardeningRules(t *testing.T, h *driftHost, rule string) {
	t.Helper()
	if rule == "unreadable" {
		if err := os.WriteFile(filepath.Join(h.dir, "suppressions.json"), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	r := state.SuppressionRule{Check: hardeningRegressionCheck}
	if rule == "path" {
		r.PathPattern = "/etc/example.conf"
	}
	if err := h.st.SaveSuppressions([]state.SuppressionRule{r}); err != nil {
		t.Fatal(err)
	}
}

func changeRulesOnUndoSave(t *testing.T, h *driftHost, rule string) {
	t.Helper()
	syncUndo := hardeningUndoSync
	t.Cleanup(func() { hardeningUndoSync = syncUndo })
	hardeningUndoSync = func(file *os.File) error {
		hardeningUndoSync = syncUndo
		changeHardeningRules(t, h, rule)
		return syncUndo(file)
	}
}

func TestHardeningSuppressionBeforeReload(t *testing.T) {
	for _, when := range []string{"SSH validation", "SSH fallback", "PHP write", "PHP restart"} {
		for _, rule := range []string{"check", "unreadable"} {
			t.Run(when+"/"+rule, func(t *testing.T) {
				h := newDriftHost(t)
				var calls []string
				var results []HardeningFixResult
				var name string
				switch when {
				case "SSH validation", "SSH fallback":
					name = "ssh_use_dns"
					reserveHardeningFixes(t, h, []store.AuditResult{driftFail(name)})
					withTempSSHDConfig(t, "UseDNS yes\n")
					withMockCmd(t, &mockCmd{run: func(cmd string, args ...string) ([]byte, error) {
						if filepath.Base(cmd) == "sshd" && slices.Contains(args, "-t") && when == "SSH validation" {
							changeHardeningRules(t, h, rule)
						}
						if cmd == "systemctl" && len(args) == 2 && args[0] == "reload" {
							calls = append(calls, args[1])
							if when == "SSH fallback" {
								changeHardeningRules(t, h, rule)
								return nil, errors.New("no such unit")
							}
						}
						return nil, nil
					}})
					req := HardeningApplyRequest{Category: "ssh", Names: []string{name}, reapply: rulesID(h.dir)}
					var err error
					results, err = req.ApplyHardening(h.cfg)
					if err != nil {
						t.Fatal(err)
					}
				case "PHP write", "PHP restart":
					name = "php_expose_82"
					items := []store.AuditResult{driftFail(name)}
					items[0].Category = "php"
					reserveHardeningFixes(t, h, items)
					logged := withPHPRestartLogged(t)
					if when == "PHP write" {
						changeRulesOnUndoSave(t, h, rule)
					} else {
						withMockCmd(t, &mockCmd{run: func(cmd string, args ...string) ([]byte, error) {
							*logged = append(*logged, cmd+" "+strings.Join(args, " "))
							changeHardeningRules(t, h, rule)
							return nil, nil
						}})
					}
					installs := []phpInstall{{shortID: "82", scanDir: t.TempDir()}}
					results = hardeningWorkerPolicy(h.cfg).applyPHPFixes(items, installs)
					calls = *logged
				}
				var want []string
				switch when {
				case "SSH fallback":
					want = []string{"sshd"}
				case "PHP restart":
					want = []string{"systemctl try-reload-or-restart php*-fpm.service"}
				}
				if !slices.Equal(calls, want) || len(results) != 1 || results[0].Name != name || results[0].Status != "failed" ||
					results[0].RulesUnreadable != (rule == "unreadable") || !strings.Contains(results[0].Message, "reload") {
					t.Errorf("calls = %v, want %v, results = %+v", calls, want, results)
				}
				if rec, ok, err := readHardeningUndo(name); err != nil || !ok || rec.SSH == nil && len(rec.PHP) == 0 {
					t.Errorf("missing undo for the completed write: %+v, %v", rec, err)
				}
			})
		}
	}
}

// A backup can describe an older decision. It must neither authorize
// another change nor be refreshed by a worker that failed to read state.
func TestHardeningWorkerNeedsCurrentReservation(t *testing.T) {
	for _, issue := range []string{"missing", "corrupt", "symlink", "rules also unreadable", "lost directory"} {
		t.Run(issue, func(t *testing.T) {
			h := newDriftHost(t)
			const name = "os_sysctl_aslr"
			item := driftFail(name)
			reserveHardeningFixes(t, h, []store.AuditResult{item})
			if refusal := hardeningWorkerPolicy(h.cfg).refusal(item); refusal != nil {
				t.Fatalf("valid reservation refused: %+v", refusal)
			}
			file := filepath.Join(h.dir, "state.json")
			backup := file + ".bak"
			if err := os.Rename(file, backup); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(backup)
			if err != nil {
				t.Fatal(err)
			}
			switch issue {
			case "corrupt":
				err = os.WriteFile(file, []byte("{"), 0o600)
			case "symlink":
				err = os.Symlink(backup, file)
			case "rules also unreadable":
				err = os.WriteFile(filepath.Join(h.dir, "suppressions.json"), []byte("{"), 0o600)
			case "lost directory":
				h.cfg.StatePath = filepath.Join(h.dir, "lost")
			}
			if err != nil {
				t.Fatal(err)
			}
			unreadable := issue == "rules also unreadable" || issue == "lost directory"
			refusal := hardeningWorkerPolicy(h.cfg).refusal(item)
			if refusal == nil || refusal.Status != "skipped" || refusal.RulesUnreadable != unreadable {
				t.Errorf("refusal = %+v, want skipped and unreadable = %t", refusal, unreadable)
			}
			after, err := os.ReadFile(backup)
			if err != nil || !bytes.Equal(before, after) {
				t.Errorf("backup changed, err = %v", err)
			}
		})
	}
}

// Use the worker's real request, fresh audit, selection and reply. Only
// the systemd boundary, host files and external commands are simulated.
func TestHardeningSuppressionDuringWorker(t *testing.T) {
	for _, when := range []string{"audit", "first change"} {
		for _, rule := range []string{"path", "check", "unreadable"} {
			t.Run(when+"/"+rule, func(t *testing.T) {
				testHardeningSuppression(t, when, rule)
			})
		}
	}
}

func TestHardeningWorkerWithPendingStatePath(t *testing.T) {
	testHardeningSuppression(t, "audit", "moved")
}

func testHardeningSuppression(t *testing.T, when, rule string) {
	h := newDriftHost(t)
	h.cfg.StatePath = h.dir
	useCPanelPlatform(t)
	first, second := "os_sysctl_aslr", "os_sysctl_rp_filter"
	h.operatorApplied(first)
	h.operatorApplied(second)
	h.set(driftPass(first), driftPass(second))
	h.run()
	a, b := driftFail(first), driftFail(second)
	a.Category, b.Category = "os", "os"
	b.Fix = "Check /etc/example.conf"
	h.set(a, b)

	withTempSysctl(t, "", map[string]string{"kernel.randomize_va_space": "0", "net.ipv4.conf.all.rp_filter": "0"})
	changed := false
	change := func() {
		t.Helper()
		changed = true
		if rule == "moved" {
			// A copy prepared for the next start has the same reservation,
			// but not the rule just saved in the running daemon's store.
			raw, err := os.ReadFile(filepath.Join(h.dir, "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			h.cfg.StatePath = t.TempDir()
			if err := os.WriteFile(filepath.Join(h.cfg.StatePath, "state.json"), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		changeHardeningRules(t, h, rule)
	}
	withMockOS(t, &mockOS{readFile: func(name string) ([]byte, error) {
		switch name {
		case "/proc/sys/kernel/randomize_va_space", "/proc/sys/net/ipv4/conf/all/rp_filter":
			if when == "audit" && !changed {
				change()
			}
			return []byte("0\n"), nil
		}
		return nil, os.ErrNotExist
	}})
	var writes []string
	withMockCmd(t, &mockCmd{run: func(name string, args ...string) ([]byte, error) {
		if name == "sysctl" && len(args) == 2 && args[0] == "-w" {
			writes = append(writes, args[1])
			if when == "first change" && !changed {
				change()
			}
		}
		return nil, nil
	}})
	hardeningDriftReapply = runTestHardeningWorker
	lost, notices := h.run()
	if rule == "unreadable" || rule == "moved" {
		if len(notices) != 1 || notices[0].Check != "auto_response_paused" || notices[0].DedupKey != "suppressions" {
			t.Errorf("missing suppression pause: %+v", notices)
		}
	} else if len(notices) != 0 {
		t.Errorf("notices = %+v", notices)
	}
	var want []string
	if when == "first change" || rule == "path" {
		want = []string{"kernel.randomize_va_space=2"}
	}
	history := loadHardeningDrift(h.st)
	if !changed || len(lost) != 2 || !slices.Equal(writes, want) || len(history[first].Reapplied) != len(want) || len(history[second].Reapplied) != 0 {
		t.Errorf("rules changed = %t, lost = %d, writes = %v, attempts = %d, %d", changed, len(lost), writes, len(history[first].Reapplied), len(history[second].Reapplied))
	}
	data, err := os.ReadFile(hardeningSysctlConfPath)
	if rule == "path" {
		if err != nil || string(data) != sysctlDropInHeader+"\nkernel.randomize_va_space = 2\n" {
			t.Errorf("persistent changes = %q, err = %v", data, err)
		}
	} else if !os.IsNotExist(err) {
		t.Errorf("pending persistence should have stopped, got %q, err = %v", data, err)
	}
	if len(want) == 1 {
		undo, ok, readErr := readHardeningUndo(first)
		if readErr != nil || !ok || undo.Sysctl == nil || undo.Sysctl.PrevRuntime != "0" || undo.Sysctl.RuntimeOnly != (rule != "path") {
			t.Errorf("undo after runtime change = %+v, err = %v", undo.Sysctl, readErr)
		}
	}
	prior := len(writes)
	results, err := ApplyHardening(h.cfg, "os", []string{second})
	if err != nil || len(results) != 1 || results[0].Status != "applied" || len(writes) != prior+1 || writes[prior] != "net.ipv4.conf.all.rp_filter=1" {
		t.Errorf("manual results = %+v, err = %v, writes = %v", results, err, writes)
	}
}

// A PHP build can have several independent configuration files. Changing
// the rules after one edit must leave the later files and undo records intact.
func TestHardeningSuppressionBetweenPHPFiles(t *testing.T) {
	for _, rule := range []string{"path", "check", "unreadable"} {
		t.Run(rule, func(t *testing.T) {
			h := newDriftHost(t)
			calls := withPHPRestartLogged(t)
			ver, _ := debianPHPTree(t, "cli", "fpm", "apache2")
			const first, second = "php_expose_82", "php_enable_dl_82"
			items := []store.AuditResult{driftFail(first), driftFail(second)}
			items[0].Fix = "Check /etc/example.conf"
			items[0].Category, items[1].Category = "php", "php"
			reserveHardeningFixes(t, h, items)
			changeRulesOnUndoSave(t, h, rule)
			installs := []phpInstall{{shortID: "82", scanDir: filepath.Join(ver, "cli", "conf.d")}}
			results := hardeningWorkerPolicy(h.cfg).applyPHPFixes(items, installs)
			if len(results) != 2 || results[0].Name != first || results[1].Name != second {
				t.Fatalf("results = %+v", results)
			}
			for i, res := range results {
				count, status := 1, "failed"
				if i == 1 && rule == "path" {
					count, status = 3, "applied"
				}
				undo, ok, readErr := readHardeningUndo(res.Name)
				if readErr != nil || !ok || len(undo.PHP) != count || res.Status != status || res.RulesUnreadable != (rule == "unreadable") {
					t.Errorf("result = %+v, undo = %+v, err = %v", res, undo.PHP, readErr)
				}
			}
			for _, sapi := range []string{"apache2", "fpm", "cli"} {
				body, readErr := os.ReadFile(filepath.Join(ver, sapi, "conf.d", hardeningPHPIniName))
				if sapi != "apache2" && rule != "path" {
					if !os.IsNotExist(readErr) {
						t.Errorf("%s changed after pause: %q, err = %v", sapi, body, readErr)
					}
					continue
				}
				want := phpDropInHeader + "\n"
				if sapi == "apache2" {
					want += "expose_php = Off\n"
				}
				if readErr != nil || string(body) != want+"enable_dl = Off\n" {
					t.Errorf("%s = %q, err = %v", sapi, body, readErr)
				}
			}
			var wantCalls []string
			if rule == "path" {
				wantCalls = []string{"systemctl try-reload-or-restart php*-fpm.service", "reload Apache"}
			}
			if !slices.Equal(*calls, wantCalls) {
				t.Errorf("calls = %v, want %v", *calls, wantCalls)
			}
		})
	}
}

func runTestHardeningWorker(ctx context.Context, cfg *config.Config, req HardeningApplyRequest) ([]HardeningFixResult, error) {
	look := func(string) (string, error) { return "/usr/bin/systemd-run", nil }
	run := func(_ context.Context, input []byte, _ string, args ...string) ([]byte, error) {
		if slices.Contains(args, "/bin/true") {
			return nil, nil
		}
		var out bytes.Buffer
		err := HandleHardeningApply(bytes.NewReader(input), &out, func(request HardeningApplyRequest) ([]HardeningFixResult, error) {
			return request.ApplyHardening(cfg)
		})
		return out.Bytes(), err
	}
	return runHardeningApplyWorker(ctx, "/usr/sbin/csm", cfg, look, run, req)
}
