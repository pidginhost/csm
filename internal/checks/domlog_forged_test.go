package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// An account owns its home, so it can replace ~/access-logs with its own
// directory. Nothing written there may accuse an address or hide real logs.
func TestCPanelDomlogsIgnoreAccountWrittenLogs(t *testing.T) {
	root, now := t.TempDir(), time.Now()
	logins := func(ip string) []string {
		var out []string
		for i := range 20 {
			out = append(out, fmt.Sprintf(`%s - - [%s] "POST /wp-login.php HTTP/1.1" 200 1 "-" "Mozilla/5.0"`,
				ip, now.Add(time.Duration(i-60)*time.Second).Format("02/Jan/2006:15:04:05 -0700")))
		}
		return out
	}
	served := filepath.Join(root, "usr/local/apache/domlogs/alice")
	writeAccessLogLines(t, filepath.Join(served, "alice.example"), now, logins("203.0.113.9")...)
	if err := os.MkdirAll(filepath.Join(root, "home/alice"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(served, filepath.Join(root, "home/alice/access-logs")); err != nil {
		t.Fatal(err)
	}
	forged := filepath.Join(root, "home/evil/access-logs")
	writeAccessLogLines(t, filepath.Join(forged, "shop.example"), now, logins("198.51.100.77")...)

	platform.ResetForTest()
	panel := platform.PanelCPanel
	platform.SetOverrides(platform.Overrides{Panel: &panel, AccessLogPaths: []string{filepath.Join(root, "none")}})
	t.Cleanup(platform.ResetForTest)
	t.Cleanup(SetAccountHomeRootsForTest(nil))
	withMockOS(t, &mockOS{
		glob: func(p string) ([]string, error) {
			if !strings.HasPrefix(p, root) {
				p = root + p
			}
			return filepath.Glob(p)
		},
		stat: os.Stat, open: os.Open,
	})
	seen := func() map[string]bool {
		out := map[string]bool{}
		for _, f := range CheckWPBruteForce(context.Background(), &config.Config{}, nil) {
			_, _, err := AdmissionEvidence(f)
			t.Logf("%s names %s, admission error %v", f.Check, f.SourceIP, err)
			out[f.SourceIP] = true
		}
		return out
	}
	if got := seen(); got["198.51.100.77"] || !got["203.0.113.9"] {
		t.Errorf("accused %v, want only the address in the server's log", got)
	}
	for i := range domlogMaxFiles {
		writeAccessLogLines(t, filepath.Join(forged, fmt.Sprintf("s%d.example", i)), now.Add(24*time.Hour), "x")
	}
	if got := seen(); !got["203.0.113.9"] {
		t.Error("account-written files pushed the server's log out of the scan")
	}
}

// Elsewhere the operator's globs can reach logs an account can write. They
// alert, but accuse no address, and never displace the server's own logs.
func TestAccountWritableDomlogsAlertWithoutAddress(t *testing.T) {
	root, now := t.TempDir(), time.Now()
	logins := func(ip string, n int) []string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf(`%s - - [%s] "POST /wp-login.php HTTP/1.1" 200 1 "-" "Mozilla/5.0"`,
				ip, now.Add(time.Duration(i-60)*time.Second).Format("02/Jan/2006:15:04:05 -0700")))
		}
		return out
	}
	writeAccessLogLines(t, filepath.Join(root, "real.example.com_log"), now.Add(-time.Minute), logins("203.0.113.9", 20)...)
	// One genuine request must not lend its evidence to forged ones.
	writeAccessLogLines(t, filepath.Join(root, "one.example.com_log"), now.Add(-time.Minute), logins("198.51.100.77", 1)...)
	forge := func(name string, lines ...string) {
		path := filepath.Join(root, name)
		writeAccessLogLines(t, path, now, lines...)
		if err := os.Chmod(path, 0o666); err != nil {
			t.Fatal(err)
		}
	}
	forge("forged.example.com_log", append(logins("198.51.100.77", 20), logins("198.51.100.78", 20)...)...)
	for i := range 5 {
		forge(fmt.Sprintf("pad%d.example.com_log", i), "x")
	}

	platform.ResetForTest()
	platform.SetOverrides(platform.Overrides{AccessLogPaths: []string{filepath.Join(root, "none")}, DomlogGlobs: []string{filepath.Join(root, "*_log")}})
	t.Cleanup(platform.ResetForTest)
	cfg := &config.Config{}
	run := func() (named, unnamed []string) {
		for _, f := range CheckWPBruteForce(context.Background(), cfg, nil) {
			if f.Check != "wp_login_bruteforce" {
				continue
			}
			if f.SourceIP != "" {
				named = append(named, f.SourceIP)
				continue
			}
			unnamed = append(unnamed, f.Message)
			if strings.Contains(f.Message+f.Details, "198.51.100.7") {
				t.Errorf("alert names the forged address: %+v", f)
			}
			if _, _, err := AdmissionEvidence(f); err == nil {
				t.Errorf("alert carries block evidence: %+v", f)
			}
		}
		return named, unnamed
	}
	named, unnamed := run()
	if len(named) != 1 || named[0] != "203.0.113.9" || len(unnamed) != 1 {
		t.Errorf("named %v unnamed %v, want only the server's address named and one unnamed alert", named, unnamed)
	}
	cfg.Thresholds.DomlogMaxFiles = 2
	if named, _ = run(); len(named) != 1 || named[0] != "203.0.113.9" {
		t.Errorf("account-written logs displaced the server's: %v", named)
	}
}

type ownedLog struct {
	os.FileInfo
	mode os.FileMode
	stat syscall.Stat_t
}

func (o ownedLog) Mode() os.FileMode { return o.mode }
func (o ownedLog) Sys() any          { return &o.stat }

func TestAccountWritableLog(t *testing.T) {
	account := uint32(os.Geteuid()) + 100000
	for _, tc := range []struct {
		name     string
		uid, gid uint32
		mode     os.FileMode
		want     bool
	}{
		{"root", 0, 0, 0o644, false},
		{"root, readable by the account", 0, account, 0o640, false},
		{"web server user", 33, 4, 0o640, false},
		{"LiteSpeed", 65534, 65534, 0o660, false},
		{"account", account, account, 0o600, true},
		{"account group", 0, account, 0o660, true},
		{"everyone", 0, 0, 0o666, true},
	} {
		info := ownedLog{mode: tc.mode, stat: syscall.Stat_t{Uid: tc.uid, Gid: tc.gid}}
		if got := accountWritableLog(info, 1000); got != tc.want {
			t.Errorf("%s: account-writable = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Logs an account can write take turns by owner, so one account's files
// cannot push out another's.
func TestAccountLogsShareTheFileCap(t *testing.T) {
	now := time.Now()
	entries := []domlogEntry{
		{path: "e1", mtime: now, writer: 1001, byAccount: true},
		{path: "e2", mtime: now.Add(-1), writer: 1001, byAccount: true},
		{path: "e3", mtime: now.Add(-2), writer: 1001, byAccount: true},
		{path: "b1", mtime: now.Add(-3), writer: 1002, byAccount: true},
		{path: "s1", mtime: now.Add(-4)},
		{path: "s2", mtime: now.Add(-5)},
	}
	rankDomlogs(entries)
	var got []string
	for _, e := range entries {
		got = append(got, e.path)
	}
	if want := "s1 s2 e1 b1 e2 e3"; strings.Join(got, " ") != want {
		t.Errorf("order = %v, want %s", got, want)
	}
}
