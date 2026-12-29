//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

func TestInlineQuarantineHonorsSuppressions(t *testing.T) {
	dense := strings.Repeat("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-", 32)
	for _, src := range []struct{ name, check, body string }{
		{"signature", "signature_match_realtime", "<?php /* EVIL_MARKER_A " + dense + " */"},
		{"confirmed PHP", "webshell_content_realtime", `<?php system($_POST['command']);`},
	} {
		for _, tc := range []struct {
			name         string
			rules        func(path string) []state.SuppressionRule
			broken, kept bool
		}{
			{name: "no rule"},
			{name: "another file", rules: func(path string) []state.SuppressionRule {
				return []state.SuppressionRule{{Check: src.check, PathPattern: path + ".old"}}
			}},
			{name: "suppressed", kept: true, rules: func(path string) []state.SuppressionRule {
				return []state.SuppressionRule{{Check: src.check, PathPattern: path}}
			}},
			{name: "unreadable rules", broken: true, kept: true},
		} {
			t.Run(src.name+"/"+tc.name, func(t *testing.T) {
				useRealtimeRules(t, strings.ReplaceAll(strings.ReplaceAll(realtimeHighRule, "severity: high", "severity: critical"), "category: obfuscation", "category: dropper"))
				root := t.TempDir()
				t.Cleanup(checks.SetAccountHomeRootsForTest([]string{root}))
				t.Cleanup(checks.SetQuarantineDirForTest(filepath.Join(root, "quarantine")))
				cfg := &config.Config{StatePath: t.TempDir()}
				cfg.AutoResponse.Enabled, cfg.AutoResponse.QuarantineFiles = true, true
				path := filepath.Join(root, "alice", "public_html", "x.php")
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(src.body), 0600); err != nil {
					t.Fatal(err)
				}
				st, err := state.Open(cfg.StatePath)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = st.Close() }()
				if tc.rules != nil {
					if err := st.SaveSuppressions(tc.rules(path)); err != nil {
						t.Fatal(err)
					}
				}
				if tc.broken {
					if err := os.WriteFile(filepath.Join(cfg.StatePath, "suppressions.json"), []byte("{"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				ch := make(chan alert.Finding, 16)
				fm := &FileMonitor{cfg: cfg, alertCh: ch}

				if !fm.checkPHPContent(openRawFd(t, path), path, "") {
					t.Fatal("detection lost")
				}

				close(ch)
				var found *alert.Finding
				for f := range ch {
					if f.Check == src.check {
						found = &f
					}
				}
				if found == nil {
					t.Fatalf("no %s finding", src.check)
				}
				if _, err := os.Lstat(path); (err == nil) != tc.kept {
					t.Fatalf("file kept = %t, want %t", err == nil, tc.kept)
				}
				if noted := strings.Contains(found.Context, "cannot read suppression rules"); noted != tc.broken {
					t.Errorf("context = %q, want a note: %t", found.Context, tc.broken)
				}
				if found.AutoFileResponseEvaluated == tc.kept {
					t.Errorf("evaluated = %t for a file kept = %t", found.AutoFileResponseEvaluated, tc.kept)
				}
			})
		}
	}
}
