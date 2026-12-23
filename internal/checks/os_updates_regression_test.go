package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

func TestOSUpdatesIncompletePreservesEarlierFinding(t *testing.T) {
	h := newDNFHost(t, osUpdateCapture{"repos": "repo id   repo name\nbaseos    BaseOS\n"})
	h.repo("baseos", "a4ba83fa826b3b88", false, time.Hour)
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	prior := osUpdatesFinding([]osUpdate{{"tool.x86_64", "2", "Important"}})
	st.SetLatestFindings([]alert.Finding{prior})
	checks := []namedCheck{{osUpdatesCheck, func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
		return checkOSUpdates(ctx, platform.Info{OS: platform.OSAlma})
	}}}
	got, purge := runParallel(&config.Config{}, st, checks, "test", false)
	StoreLatestScanFindings(st, purge, got)
	if slices.Contains(purge, osUpdatesCheck) || len(got) != 1 || got[0].Check != "os_security_updates_unknown" || len(st.LatestFindings()) != 2 {
		t.Fatalf("incomplete coverage retired findings: %v, %v", purge, st.LatestFindings())
	}
	n := len(h.commands)
	runParallel(&config.Config{}, st, checks, "test", false)
	if len(h.commands) != n {
		t.Fatal("retried the full scan before its interval")
	}
}

func TestOSUpdatesRejectsUntrustedFields(t *testing.T) {
	const invalid = "https://invalid@example.org"
	for section, row := range map[string]string{
		"repos":      "repo id   repo name\n" + invalid + "   Repo\n",
		"upgrades":   "csm baseos " + invalid + " 1-2 x86_64\n",
		"updateinfo": "X Important/Sec. " + invalid + "-1-2.x86_64\n",
	} {
		t.Run(section, func(t *testing.T) {
			c := osUpdateCapture{"repos": "repo id   repo name\nbaseos    BaseOS\n"}
			c[section] = row
			h := newDNFHost(t, c)
			h.repo("baseos", "a4ba83fa826b3b88", true, time.Hour)
			pending, unknown, incomplete := runOSUpdates(t, platform.OSAlma)
			if pending != nil || unknown == nil || !incomplete || strings.Contains(unknown.Details, "invalid@") {
				t.Fatal("unsafe or malformed output accepted")
			}
		})
	}
	for name, edit := range map[string]func(osUpdateCapture){
		"truncated": func(c osUpdateCapture) { c["policy"] = strings.Split(c["policy"], "tar:")[0] + "tar:\n" },
		"duplicate": func(c osUpdateCapture) { c["policy"] = strings.Replace(c["policy"], "tar:\n", "apt:\n", 1) },
		"candidate": func(c osUpdateCapture) {
			c["policy"] = strings.Replace(c["policy"], "Candidate: 3.0.22-1~deb12u2", "Candidate: "+invalid, 1)
		},
		"header": func(c osUpdateCapture) { c["policy"] = strings.Replace(c["policy"], "openssl:\n", invalid+":\n", 1) },
		"origin": func(c osUpdateCapture) {
			c["sources"] = strings.Replace(c["sources"], "origin nginx.org", "origin "+invalid, 1)
		},
		"long": func(c osUpdateCapture) { c["policy"] += strings.Repeat(" ", 1<<17) + "x\n" },
	} {
		t.Run(name, func(t *testing.T) {
			c := loadOSUpdateCapture(t, "debian12")
			edit(c)
			newAPTHost(t, c, time.Now(), nil)
			pending, unknown, incomplete := runOSUpdates(t, platform.OSDebian)
			if unknown == nil || !incomplete || strings.Contains(unknown.Details, "invalid@") || pending != nil && strings.Contains(pending.Details, "invalid@") {
				t.Fatal("malformed policy accepted or exposed")
			}
		})
	}
}

func TestOSUpdatesQueryErrorsArePrivate(t *testing.T) {
	newAPTHost(t, nil, time.Now(), map[string]error{"packages": errors.New("https://invalid@example.org")})
	_, unknown, incomplete := runOSUpdates(t, platform.OSDebian)
	if unknown == nil || !incomplete || strings.Contains(unknown.Details, "invalid@") {
		t.Fatal("query diagnostics exposed")
	}
}

func TestOSUpdatesDNFUsesHighestEVR(t *testing.T) {
	h := newDNFHost(t, osUpdateCapture{"repos": "repo id   repo name\nbaseos    BaseOS\n", "updateinfo": "A Important/Sec. tool-2:1.0-10.x86_64\nB Low/Sec. tool-2:1.0-9.x86_64\n", "upgrades": "csm baseos tool 1:2.0-2 x86_64\n"})
	h.repo("baseos", "a4ba83fa826b3b88", true, time.Hour)
	p, _, _ := runOSUpdates(t, platform.OSAlma)
	if p == nil || !strings.HasPrefix(p.Details, "tool.x86_64 2:1.0-10 (Important)\n") {
		t.Fatalf("pending = %+v", p)
	}
}

func TestOSUpdatesPrivateCopy(t *testing.T) {
	h := newDNFHost(t, loadOSUpdateCapture(t, "alma9"))
	h.standardRepos()
	runner := cmdExec.(*mockCmd)
	inner := runner.runContextStdout
	runner.runContextStdout = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "dnf" {
			for _, opt := range []string{"-C", "--noplugins", "--setopt=*.skip_if_unavailable=False"} {
				if !slices.Contains(args, opt) {
					t.Errorf("missing %s", opt)
				}
			}
			for _, arg := range args {
				if dir, ok := strings.CutPrefix(arg, "--setopt=cachedir="); ok && !slices.Contains(args, "repolist") {
					f := "baseos-a4ba83fa826b3b88/repodata/repomd.xml"
					src, e1 := os.Stat(filepath.Join(h.cache, f))
					dst, e2 := os.Stat(filepath.Join(dir, f))
					if e1 != nil || e2 != nil || os.SameFile(src, dst) {
						t.Fatal("metadata must be a separate regular file")
					}
				}
			}
		}
		return inner(ctx, name, args...)
	}
	if p, _, _ := runOSUpdates(t, platform.OSAlma); p == nil {
		t.Fatal("query did not run")
	}
}

func TestOSUpdatesLargeHost(t *testing.T) {
	var packages, policy strings.Builder
	for i := range 2000 {
		name := fmt.Sprintf("pkg%d", i)
		if i == 0 {
			name = "dpkg"
		}
		fmt.Fprintln(&packages, "installed", name)
		fmt.Fprintf(&policy, "%s:\n  Installed: 1\n  Candidate: 2\n  Version table:\n     2 500\n        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\n *** 1 100\n        100 /var/lib/dpkg/status\n", name)
	}
	commands := newAPTHost(t, osUpdateCapture{"packages": packages.String(), "sources": aptTestSources, "policy": policy.String()}, time.Now(), nil)
	p, u, incomplete := runOSUpdates(t, platform.OSUbuntu)
	if p == nil || u != nil || incomplete || !strings.HasPrefix(p.Message, "2000 ") || len(*commands) != 3 || len(p.Details) > 16<<10 {
		t.Fatal("large package query not bounded or incomplete")
	}
}

func TestOSUpdatesRejectStaleSecurityIndex(t *testing.T) {
	c := loadOSUpdateCapture(t, "debian12")
	newAPTHost(t, c, time.Now(), nil)
	old := t.TempDir()
	stamp := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(old, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	mock := osFS.(*mockOS)
	stat := mock.stat
	mock.stat = func(name string) (os.FileInfo, error) {
		if strings.Contains(name, "bookworm-security") {
			return os.Stat(old)
		}
		return stat(name)
	}
	_, unknown, incomplete := runOSUpdates(t, platform.OSDebian)
	if unknown == nil || !incomplete || !strings.Contains(unknown.Details, "7 days") {
		t.Fatal("a recent refresh attempt hid a stale security index")
	}
}

func TestOSUpdatesCommandOutputLimit(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "apt-cache"), []byte("#!/bin/sh\nhead -c 200000 /dev/zero\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	if lines, err := queryLines(context.Background(), "apt-cache", "policy"); err == nil || len(lines) != 0 {
		t.Fatal("overlong output accepted")
	}
}

func TestOSUpdatesPrivateDatabaseRecovery(t *testing.T) {
	src := mockRPMDB(t)
	root, err := privateRPMRoot(t.Context(), osUpdatesCheck)
	if err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(root.path, src, "rpmdb.sqlite")
	if err = os.WriteFile(db, []byte("modified"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = privateRPMRoot(t.Context(), osUpdatesCheck); err == nil {
		t.Fatal("second scan replaced active snapshot")
	}
	if err = root.lock.Close(); err != nil {
		t.Fatal(err)
	} // simulate a killed process
	next, err := privateRPMRoot(t.Context(), osUpdatesCheck)
	if err != nil {
		t.Fatal(err)
	}
	defer next.close()
	for _, file := range []string{filepath.Join(src, "rpmdb.sqlite"), filepath.Join(next.path, src, "rpmdb.sqlite")} {
		if data, err := os.ReadFile(file); err != nil || string(data) != "rpm" {
			t.Fatal("snapshot or live database changed")
		}
	}
}

func TestOSUpdatesRejectsLinkedMetadata(t *testing.T) {
	h := newDNFHost(t, osUpdateCapture{"repos": "repo id   repo name\nbaseos    BaseOS\n"})
	dir := h.repo("baseos", "a4ba83fa826b3b88", true, time.Hour)
	if err := os.Symlink("repomd.xml", filepath.Join(dir, "repodata", "alias")); err != nil {
		t.Fatal(err)
	}
	if p, u, incomplete := runOSUpdates(t, platform.OSAlma); p != nil || u == nil || !incomplete {
		t.Fatalf("linked metadata was trusted: %v %v", p, u)
	}
}

func TestOSUpdatesVersions(t *testing.T) {
	for _, pair := range [][2]string{{"2:1.0-1", "1:3.0-2"}, {"1.2-1", "1.2~rc1-1"}, {"1.2^git-1", "1.2-1"}, {"1.2.1-1", "1.2^git-1"}, {"1-11", "1-9"}} {
		if compareRPMVersion(pair[0], pair[1]) <= 0 || compareRPMVersion(pair[1], pair[0]) >= 0 {
			t.Errorf("RPM order %v", pair)
		}
	}
	for _, pair := range [][2]string{{"1:1.0-1", "3.0-2"}, {"1.2-1", "1.2-1~bpo1"}, {"1.2+deb12u10", "1.2+deb12u2"}, {"1.2-1", "1.2"}, {"1.2a", "1.2~"}} {
		if compareDebVersion(pair[0], pair[1]) <= 0 || compareDebVersion(pair[1], pair[0]) >= 0 {
			t.Errorf("Debian order %v", pair)
		}
	}
}

func TestOSUpdatesUnratedListBound(t *testing.T) {
	names := make([]string, 2000)
	for i := range names {
		names[i] = fmt.Sprintf("package%04d", i)
	}
	got := updateDetails(unratedGaps(map[string][]string{"vendor": names}))
	if len(got) > 16<<10 || !strings.Contains(got, "vendor") || !strings.Contains(got, "package0000") || !strings.Contains(got, "more") {
		t.Fatal("large repository lost its reason or exceeded the display bound")
	}
}

func TestOSUpdatesDiscardToolDiagnostics(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "apt-cache"), []byte("#!/bin/sh\necho 'incomplete metadata' >&2\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	_, err := queryLines(t.Context(), "apt-cache", "policy")
	if err == nil || strings.Contains(err.Error(), "incomplete metadata") {
		t.Fatal("diagnostics accepted or exposed")
	}
}

func TestOSUpdatesTruncatedDNFCache(t *testing.T) {
	h := newDNFHost(t, osUpdateCapture{"repos": "repo id   repo name\nbaseos    BaseOS\n"})
	dir := h.repo("baseos", "a4ba83fa826b3b88", true, time.Hour)
	if err := os.WriteFile(filepath.Join(dir, "repodata", "repomd.xml"), []byte("<repomd/>"), 0600); err != nil {
		t.Fatal(err)
	}
	if p, u, incomplete := runOSUpdates(t, platform.OSAlma); p != nil || u == nil || !incomplete {
		t.Fatal("orphaned updateinfo counted as current")
	}
}

func TestOSUpdatesMultiarch(t *testing.T) {
	var policy strings.Builder
	for _, name := range []string{"dpkg", "libtest", "libtest:i386"} {
		fmt.Fprintf(&policy, "%s:\n  Installed: 1\n  Candidate: 2\n  Version table:\n     2 500\n        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\n *** 1 100\n        100 /var/lib/dpkg/status\n", name)
	}
	newAPTHost(t, osUpdateCapture{"packages": "installed dpkg\ninstalled libtest:amd64\ninstalled libtest:i386\n", "sources": aptTestSources, "policy": policy.String()}, time.Now(), nil)
	p, u, incomplete := runOSUpdates(t, platform.OSUbuntu)
	if p == nil || u != nil || incomplete || !strings.HasPrefix(p.Message, "3 ") {
		t.Fatal("native name consumed the foreign architecture")
	}
}

func TestOSUpdatesPartialListDoesNotOverwriteComplete(t *testing.T) {
	h := newDNFHost(t, osUpdateCapture{"repos": "repo id   repo name\nbaseos    BaseOS\n", "updateinfo": "A Important/Sec. tool-2-1.x86_64\n"})
	h.repo("baseos", "a4ba83fa826b3b88", true, 8*24*time.Hour)
	p, u, incomplete := runOSUpdates(t, platform.OSAlma)
	full := osUpdatesFinding([]osUpdate{{"tool.x86_64", "2-1", "Important"}, {"other.x86_64", "3-1", "Important"}})
	if !incomplete || u == nil || p == nil || p.Key() == full.Key() {
		t.Fatal("partial result overwrites the last complete list")
	}
}

func TestOSUpdatesUnknownDismissalRearmsAfterRecovery(t *testing.T) {
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	unknown := []alert.Finding{{Check: "os_security_updates_unknown", DedupKey: "host", Severity: alert.Warning}}
	st.SetBaseline(unknown)
	StoreLatestScanFindings(st, nil, unknown)
	if len(st.FilterNew(unknown)) != 0 {
		t.Fatal("incomplete scan dropped dismissal")
	}
	StoreLatestScanFindings(st, latestPurgeCheckNamesForChecks([]namedCheck{{name: osUpdatesCheck}}), nil)
	if len(st.FilterNew(unknown)) != 1 {
		t.Fatal("recovered query left a permanent dismissal")
	}
}
