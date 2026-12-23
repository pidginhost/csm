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

func TestOSUpdatesEarlierFindingClearsOnlyAfterAnAnswer(t *testing.T) {
	h := newDNFHost(t, osUpdateCapture{"repos": "repo id   repo name\nbaseos    BaseOS\nextras    Extras\n"})
	h.repo("baseos", "a4ba83fa826b3b88", true, time.Hour)
	h.repo("extras", "51010d403f6dc12e", false, time.Hour)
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
	scan := func() (names []string) {
		got, purge := runParallel(&config.Config{}, st, checks, "test", false)
		StoreLatestScanFindings(st, purge, got)
		for _, f := range st.LatestFindings() {
			names = append(names, f.Check)
		}
		slices.Sort(names)
		return names
	}
	h.fail["updateinfo"] = failedCommand(t, "1")
	if got := scan(); !slices.Equal(got, []string{osUpdatesCheck, "os_security_updates_unknown"}) {
		t.Fatalf("after a failed query: %v", got)
	}
	// The stock extras repository never publishes advisories. It must not
	// keep the finding once the updates are installed.
	h.fail["updateinfo"] = nil
	if got := scan(); len(got) != 0 {
		t.Fatalf("after the updates were installed: %v", got)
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
			pending, unknown, _ := runOSUpdates(t, platform.OSDebian)
			if unknown == nil || strings.Contains(unknown.Details, "invalid@") || pending != nil && strings.Contains(pending.Details, "invalid@") {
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
	_, unknown, _ := runOSUpdates(t, platform.OSDebian)
	if unknown == nil || !strings.Contains(unknown.Details, "7 days") {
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

func TestOSUpdatesIgnoreToolDiagnostics(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "apt-cache"), []byte("#!/bin/sh\necho 'Failed loading plugin' >&2\necho answer\nexit $CODE\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("CODE", "0")
	if lines, err := queryLines(t.Context(), "apt-cache", "policy"); err != nil || !slices.Equal(lines, []string{"answer"}) {
		t.Fatalf("a warning on stderr: %q, %v", lines, err)
	}
	t.Setenv("CODE", "1")
	if _, err := queryLines(t.Context(), "apt-cache", "policy"); err == nil || strings.Contains(err.Error(), "plugin") {
		t.Fatalf("a failure: %v", err)
	}
}

func TestOSUpdatesOrphanedAdvisoriesAreNotCurrent(t *testing.T) {
	h := newDNFHost(t, osUpdateCapture{"repos": "repo id   repo name\nbaseos    BaseOS\n", "upgrades": "csm baseos tool 0:2-1 x86_64\n"})
	dir := h.repo("baseos", "a4ba83fa826b3b88", true, time.Hour)
	if err := os.WriteFile(filepath.Join(dir, "repodata", "repomd.xml"), []byte("<repomd/>"), 0600); err != nil {
		t.Fatal(err)
	}
	if p, u, _ := runOSUpdates(t, platform.OSAlma); p != nil || u == nil || !strings.Contains(u.Details, "tool.x86_64") {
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

func TestOSUpdatesAcceptsHalfConfiguredPackage(t *testing.T) {
	c := loadOSUpdateCapture(t, "debian12")
	c["packages"] = strings.Replace(c["packages"], "installed tar", "half-configured tar", 1)
	if !strings.Contains(c["packages"], "half-configured tar") {
		t.Fatal("capture lists no tar")
	}
	newAPTHost(t, c, time.Now(), nil)
	if pending, _, incomplete := runOSUpdates(t, platform.OSDebian); pending == nil || incomplete {
		t.Fatal("one broken package hid the updates of the others")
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
