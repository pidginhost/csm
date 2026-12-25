//go:build linux

package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/yara"
)

func TestPlainSiteFixesIgnoreStalePanelMap(t *testing.T) {
	h := newPlainSiteHost(t)
	main := h.dir(t, "home/alice/public_html")
	addon := h.dir(t, "home/alice/shop.example.test")
	h.cfg.AccountRoots = []string{main}
	h.conf(t, "etc/nginx/c.conf", "server {\n root @/home/alice/shop.example.test;\n}\n")
	withMockOS(t, wpCronUserdataOverlay{OS: osFS, content: "shop.example.test: alice==root==addon==example.test==" + addon + "==192.0.2.10:80==192.0.2.10:443====0==ea-php82"})
	if roots, _, _ := validatedDocrootSet(context.Background(), h.cfg); !slices.Contains(webRootPaths(roots), addon) {
		t.Fatal("expected the server to declare the addon")
	}
	if got := ResolveValidatedDocroots(h.cfg); !slices.Equal(got, []string{main}) {
		t.Fatalf("plain fix roots %v, want configured site only", h.rel(got))
	}
}

func TestPlainSiteCronKeepsBothWindowsWithCompleteDiscovery(t *testing.T) {
	h := newPlainSiteHost(t)
	for i := 0; i <= wpCronFindingLimit; i++ {
		h.wordpress(t, fmt.Sprintf("var/www/c/s%02d", i), "c_wp", "")
	}
	st := errorLogTestStore(t)
	checks := []namedCheck{{"perf_wp_cron", func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
		return CheckWPCron(ctx, cfg, st)
	}}}
	for _, want := range []int{wpCronFindingLimit, wpCronFindingLimit + 1, wpCronFindingLimit + 1} {
		purge := h.cycle(t, st, checks)
		if got := len(st.LatestFindings()); got != want || purge["perf_wp_cron"] {
			t.Errorf("got %d, want %d without a full purge, purge=%v", got, want, purge)
		}
	}
}

func TestPlainSiteVanishedDuringWalkIsIncomplete(t *testing.T) {
	h := newPlainSiteHost(t)
	prev := osFS
	lost := h.p("var/www/c")
	withMockOS(t, &faultingYARADeepOS{OS: prev, readDir: func(path string) ([]os.DirEntry, error) {
		if path == lost {
			return nil, os.ErrNotExist
		}
		return prev.ReadDir(path)
	}})
	for name, fn := range map[string]CheckFunc{"perf_wp_config": CheckWPConfig, "perf_wp_transients": CheckWPTransientBloat, "perf_wp_cron": CheckWPCron, "perf_error_logs": CheckErrorLogBloat} {
		ctx, inc := withIncompleteCheckCollector(context.Background())
		ctx, paths := withCoveragePathCollector(ctx)
		fn(ctx, h.cfg, nil)
		if !inc.contains(name) || paths.completedScopes(name)[webRootCoverageScope(lost)] {
			t.Errorf("%s considered a vanished site covered", name)
		}
	}
}

// A site may share its settings through links, as deploy tools set up.
func TestPlainSiteConfigReadsFollowLinks(t *testing.T) {
	h := newPlainSiteHost(t)
	site := filepath.Dir(h.wordpress(t, "var/www/c", "c_wp", ""))
	shared := t.TempDir()
	heavy := strings.Replace(sampleWPConfig, "$table_prefix", "define( 'WP_MEMORY_LIMIT', '2048M' );\n$table_prefix", 1)
	for name, body := range map[string]string{
		"wp-config.php": heavy,
		".htaccess":     "php_flag display_errors on\n",
		"php.ini":       "display_errors = On\n",
		".user.ini":     "display_errors = On\n",
	} {
		target := filepath.Join(shared, name)
		if err := os.WriteFile(target, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(filepath.Join(site, name))
		if err := os.Symlink(target, filepath.Join(site, name)); err != nil {
			t.Fatal(err)
		}
	}
	ctx, inc := withIncompleteCheckCollector(context.Background())
	got := CheckWPConfig(ctx, h.cfg, nil)
	if inc.contains("perf_wp_config") {
		t.Error("linked settings left the scan incomplete")
	}
	for _, name := range []string{"wp-config.php", ".htaccess", "php.ini", ".user.ini"} {
		if !slices.ContainsFunc(got, func(f alert.Finding) bool { return strings.Contains(f.Details, filepath.Join(site, name)) }) {
			t.Errorf("linked %s not read: %+v", name, got)
		}
	}
}

// Special files must neither block the scan nor count as read, directly or
// behind a link.
func TestPlainSiteConfigReadsRejectSpecialAndOversize(t *testing.T) {
	h := newPlainSiteHost(t)
	path := h.wordpress(t, "var/www/c", "c_wp", "")
	settings := filepath.Join(filepath.Dir(path), ".user.ini")
	fifo := filepath.Join(t.TempDir(), "settings")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{fifo, "/dev/zero", t.TempDir(), "/proc/self/status"} {
		_ = os.Remove(settings)
		if err := os.Symlink(target, settings); err != nil {
			t.Fatal(err)
		}
		done := make(chan bool, 1)
		go func() {
			ctx, inc := withIncompleteCheckCollector(context.Background())
			done <- len(CheckWPConfig(ctx, h.cfg, nil)) == 0 && inc.contains("perf_wp_config")
		}()
		select {
		case ok := <-done:
			if !ok {
				t.Errorf("config scan used %s or claimed coverage", target)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("config scan blocked on %s", target)
		}
	}
	if err := os.WriteFile(path, []byte(wpCronScanConfig+strings.Repeat(" ", maxCMSConfigBytes)), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, inc := withIncompleteCheckCollector(context.Background())
	if got := CheckWPCron(ctx, h.cfg, nil); len(got) != 0 || !inc.contains("perf_wp_cron") {
		t.Errorf("cron scan accepted oversized input or claimed coverage")
	}
}

// Files in /proc and similar trees are regular files, but reading one can
// wait forever or consume what another reader needs. The refusal comes
// before the readable open: /proc/1/environ would fail that with EACCES.
func TestReadLinkedFileHeadRefusesKernelFiles(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "wp-config.php")
	for _, target := range []string{"/proc/self/status", "/proc/1/environ", "/sys/kernel/mm/transparent_hugepage/enabled", dir} {
		if info, err := os.Stat(target); err != nil || !info.Mode().IsRegular() && target != dir {
			continue // hidden or masked in this environment
		}
		_ = os.Remove(link)
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if data, _, err := readLinkedFileHead(link, 1000); !errors.Is(err, errNonRegularFile) || len(data) != 0 {
			t.Errorf("%s: read %d bytes, err %v, want a refusal", target, len(data), err)
		}
	}
	shared := filepath.Join(dir, "shared.php")
	if err := os.WriteFile(shared, []byte("settings"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(link)
	if err := os.Symlink(shared, link); err != nil {
		t.Fatal(err)
	}
	if data, truncated, err := readLinkedFileHead(link, 1000); err != nil || truncated || string(data) != "settings" {
		t.Errorf("shared file: %q truncated=%t err=%v", data, truncated, err)
	}
}

// One site's refused link leaves only that site unfinished.
func TestPlainSiteRefusedLinkHoldsBackItsSiteOnly(t *testing.T) {
	h := newPlainSiteHost(t)
	heavy := "define( 'WP_MEMORY_LIMIT', '2048M' );\n"
	fixed := h.wordpress(t, "var/www/a", "a_wp", heavy)
	linked := h.wordpress(t, "var/www/c", "c_wp", heavy)
	st := errorLogTestStore(t)
	checks := []namedCheck{{"perf_wp_config", CheckWPConfig}}
	h.cycle(t, st, checks)
	h.wordpress(t, "var/www/a", "a_wp", "")
	if err := os.Remove(linked); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/proc/self/status", linked); err != nil {
		t.Fatal(err)
	}
	h.cycle(t, st, checks)
	var got []string
	for _, f := range st.LatestFindings() {
		got = append(got, f.Details)
	}
	if len(got) != 1 || !strings.Contains(got[0], linked) {
		t.Fatalf("kept %q, want only the finding of %s, not %s", got, linked, fixed)
	}
}

func TestPlainSiteTransientProofRequiresQuery(t *testing.T) {
	h := newPlainSiteHost(t)
	path := h.wordpress(t, "var/www/c", "c_wp", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx, inc := withIncompleteCheckCollector(ctx)
	mysqlclient.SetPerAccountQueryForTest(func(queryCtx context.Context, _ mysqlclient.Creds, _ string, _ ...any) ([]string, error) {
		if queryCtx.Done() != ctx.Done() {
			t.Error("query lost scan cancellation")
		}
		return []string{"_transient_two words\t5242880", "_transient_bad\tinvalid"}, nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	got := CheckWPTransientBloat(ctx, h.cfg, nil)
	if len(got) != 1 || !strings.Contains(got[0].Message, "_transient_two words") || !inc.contains("perf_wp_transients") {
		t.Errorf("malformed result should preserve state alongside the valid row, got %v", got)
	}
	if err := os.WriteFile(path, []byte("<?php require 'settings.php';"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, inc = withIncompleteCheckCollector(ctx)
	CheckWPTransientBloat(ctx, h.cfg, nil)
	if !inc.contains("perf_wp_transients") {
		t.Error("unresolved database counted as queried")
	}
}

func TestPlainSiteConfiguredReplacementCannotClaimCoverage(t *testing.T) {
	h := newPlainSiteHost(t)
	h.modelConfiguredPaths(t, nil)
	c := h.p("var/www/c")
	h.cfg.AccountRoots = []string{c}
	ctx := WithSiteRoots(context.Background(), h.cfg)
	if !siteRootsFrom(ctx, h.cfg).Complete {
		t.Fatal("initial discovery incomplete")
	}
	if err := os.Rename(c, c+".old"); err != nil {
		t.Fatal(err)
	}
	h.dir(t, "var/www/c")
	roots, complete := resolveWebRootsChecked(ctx, h.cfg)
	if complete || slices.Contains(roots, c) {
		t.Fatalf("replaced site accepted, complete=%t roots=%v", complete, h.rel(roots))
	}
}

func TestPlainSiteAliasDoesNotDuplicateNestedSite(t *testing.T) {
	h := newPlainSiteHost(t)
	h.modelConfiguredPaths(t, nil)
	h.link(t, h.p("var/www/a"), "srv/link")
	h.cfg.AccountRoots = []string{h.p("srv/link")}
	h.wordpress(t, "var/www/a/b", "b_wp", "")
	got := CheckWPCron(context.Background(), h.cfg, nil)
	if len(got) != 1 || got[0].Message != "WP-Cron not disabled for alice" {
		t.Fatalf("nested site reported under multiple roots: %v", got)
	}
}

func TestPlainSiteProcessUsesServedPathAndRetiresOnExit(t *testing.T) {
	h := newPlainSiteHost(t)
	h.modelConfiguredPaths(t, nil)
	h.link(t, h.p("var/www/c"), "srv/link")
	h.cfg.AccountRoots = []string{h.p("srv/link")}
	h.set(func(info *platform.Info) { info.WebServer = platform.WSLiteSpeed })
	program := h.p("var/www/c/program")
	if err := os.WriteFile(program, []byte(testELFHeader+"program"), 0755); err != nil {
		t.Fatal(err)
	}
	procs := map[string]string{"500": program}
	withMockOS(t, procTableOS{OS: osFS, procs: procs})
	st := errorLogTestStore(t)
	checks := []namedCheck{{"suspicious_processes", CheckSuspiciousProcesses}}
	h.cycle(t, st, checks)
	if !containsFindingCheck(st.LatestFindings(), "docroot_binary_exec") {
		t.Fatal("missed program at canonical site path")
	}
	delete(procs, "500")
	if h.cycle(t, st, checks)["docroot_binary_exec"] || containsFindingCheck(st.LatestFindings(), "docroot_binary_exec") {
		t.Fatal("exited program must retire by scope")
	}
}

func TestPlainSiteUnreachableProgramKeepsFinding(t *testing.T) {
	h := newPlainSiteHost(t)
	program := h.p("var/www/c/program")
	withMockOS(t, procTableOS{OS: osFS, procs: map[string]string{"500": program}})
	st := errorLogTestStore(t)
	st.SetLatestFindings([]alert.Finding{{Check: "docroot_binary_exec", FilePath: program, CoverageScope: webRootCoverageScope(filepath.Dir(program))}})
	h.cycle(t, st, []namedCheck{{"suspicious_processes", CheckSuspiciousProcesses}})
	if !containsFindingCheck(st.LatestFindings(), "docroot_binary_exec") {
		t.Error("unreadable program retired")
	}
}

func TestPlainSiteNoReentryThroughParent(t *testing.T) {
	h := newPlainSiteHost(t)
	ctx := WithSiteRoots(context.Background(), h.cfg)
	if !siteRootsFrom(ctx, h.cfg).Complete {
		t.Fatal("initial discovery incomplete")
	}
	b := h.p("var/www/a/b")
	if err := os.Rename(b, h.p("var/www/old")); err != nil {
		t.Fatal(err)
	}
	h.wordpress(t, "var/www/a/b", "b_wp", "")
	ctx, collector := withCoveragePathCollector(ctx)
	if got := CheckWPCron(ctx, h.cfg, nil); len(got) != 0 {
		t.Error("walk entered a replaced site through its parent")
	}
	if collector.completedScopes("perf_wp_cron")[webRootCoverageScope(filepath.Dir(b))] {
		t.Error("parent claimed coverage across changed root")
	}
}

func TestPlainSiteSkipsConfiguredJailAlias(t *testing.T) {
	h := newPlainSiteHost(t)
	jail := h.dir(t, "home/jail")
	withJailMountRoots(t, jail)
	alias := h.link(t, jail, "srv/jail")
	h.cfg.AccountRoots = []string{alias}
	roots, complete := resolveWebRootsChecked(context.Background(), h.cfg)
	if !complete || !slices.Equal(roots, h.sites()) {
		t.Fatalf("jail alias accepted: %v, complete=%t", h.rel(roots), complete)
	}
}

func TestPlainSiteIdenticalTransientsStaySeparate(t *testing.T) {
	h := newPlainSiteHost(t)
	for _, dir := range []string{"var/www/a/b", "var/www/c"} {
		h.wordpress(t, dir, "shared_wp", "")
	}
	mysqlclient.SetPerAccountQueryForTest(func(context.Context, mysqlclient.Creds, string, ...any) ([]string, error) {
		return []string{"_transient_big\t5242880"}, nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	st := errorLogTestStore(t)
	h.cycle(t, st, []namedCheck{{"perf_wp_transients", CheckWPTransientBloat}})
	if got := st.LatestFindings(); len(got) != 2 || got[0].CoverageScope == got[1].CoverageScope {
		t.Errorf("different sites merged into %d finding(s)", len(got))
	}
}

func TestPanelConfiguredNestedRootsKeepIndependentPasses(t *testing.T) {
	h := newPlainSiteHost(t)
	withInventoryPanel(t, platform.PanelCPanel)
	h.cfg.AccountRoots = h.sites()[:2]
	h.wordpress(t, "var/www/a/b", "b_wp", "define('WP_MEMORY_LIMIT', '2048M');\n")
	queries := 0
	mysqlclient.SetPerAccountQueryForTest(func(context.Context, mysqlclient.Creds, string, ...any) ([]string, error) { queries++; return nil, nil })
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	configs := CheckWPConfig(context.Background(), h.cfg, nil)
	CheckWPTransientBloat(context.Background(), h.cfg, nil)
	if len(configs) != 2 || queries != 2 {
		t.Fatalf("panel scan got %d configs and %d queries, want one per configured root", len(configs), queries)
	}
}

// Either finding name turns off the whole scheduled process check on every
// host, automatic process kills included. The exec poller runs the check
// itself and has never read disabled_checks.
func TestDocrootDisableStopsScheduledProcessCheck(t *testing.T) {
	for _, panel := range []platform.Panel{platform.PanelNone, platform.PanelCPanel, platform.PanelDA, platform.PanelPlesk} {
		for _, name := range []string{"docroot_binary_exec", "suspicious_process", "suspicious_processes"} {
			t.Run(string(panel)+"/"+name, func(t *testing.T) {
				h := newPlainSiteHost(t)
				h.modelConfiguredPaths(t, nil)
				withInventoryPanel(t, panel)
				h.cfg.AccountRoots = []string{h.p("var/www/c")}
				h.cfg.DisabledChecks = []string{name}
				program := h.p("var/www/c/gsocket")
				if err := os.WriteFile(program, []byte(testELFHeader+"program"), 0o755); err != nil {
					t.Fatal(err)
				}
				withMockOS(t, procTableOS{OS: osFS, procs: map[string]string{"500": program}})
				st := errorLogTestStore(t)
				st.SetLatestFindings([]alert.Finding{
					{Check: "suspicious_process", Severity: alert.Critical, Message: "prior"},
					{Check: "docroot_binary_exec", Severity: alert.Critical, Message: "prior"},
				})
				h.cycle(t, st, []namedCheck{{"suspicious_processes", CheckSuspiciousProcesses}})
				if got := st.LatestFindings(); len(got) != 0 {
					t.Errorf("disabled check left %+v", got)
				}
				polled := CheckSuspiciousProcesses(context.Background(), h.cfg, nil)
				for _, check := range []string{"suspicious_process", "docroot_binary_exec"} {
					if !containsFindingCheck(polled, check) {
						t.Errorf("exec poller lost %s: %+v", check, polled)
					}
				}
			})
		}
	}
}

func TestPlainSiteChangedDuringDirectoryRead(t *testing.T) {
	h := newPlainSiteHost(t)
	c := h.p("var/www/c")
	ctx := WithSiteRoots(context.Background(), h.cfg)
	prev := osFS
	withMockOS(t, &faultingYARADeepOS{OS: prev, readDir: func(path string) ([]os.DirEntry, error) {
		entries, readErr := prev.ReadDir(path)
		if path == c {
			if err := os.Rename(c, c+".old"); err != nil {
				t.Fatal(err)
			}
			h.dir(t, "var/www/c")
		}
		return entries, readErr
	}})
	ctx, inc := withIncompleteCheckCollector(ctx)
	ctx, collector := withCoveragePathCollector(ctx)
	CheckWPConfig(ctx, h.cfg, nil)
	if !inc.contains("perf_wp_config") || collector.completedScopes("perf_wp_config")[webRootCoverageScope(c)] {
		t.Fatal("scan claimed a root replaced during enumeration")
	}
}

func TestPlainSiteConfiguredLinkChangedDuringRead(t *testing.T) {
	h := newPlainSiteHost(t)
	h.modelConfiguredPaths(t, nil)
	alias := h.link(t, h.p("var/www/c"), "srv/link")
	h.cfg.AccountRoots = []string{alias}
	prev := osFS
	withMockOS(t, &faultingYARADeepOS{OS: prev, readDir: func(path string) ([]os.DirEntry, error) {
		if path == alias {
			if err := os.Rename(alias, alias+".old"); err != nil {
				t.Fatal(err)
			}
			h.wordpress(t, "srv/link", "other_wp", "")
		}
		return prev.ReadDir(path)
	}})
	ctx, inc := withIncompleteCheckCollector(WithSiteRoots(context.Background(), h.cfg))
	ctx, coverage := withCoveragePathCollector(ctx)
	got := CheckWPCron(ctx, h.cfg, nil)
	if len(got) != 0 || !inc.contains("perf_wp_cron") || coverage.completedScopes("perf_wp_cron")[webRootCoverageScope(alias)] {
		t.Fatal("configured alias claimed coverage or attributed a different site's install")
	}
}

func TestPlainSiteReplacedDuringQuery(t *testing.T) {
	h := newPlainSiteHost(t)
	h.wordpress(t, "var/www/c", "c_wp", "")
	c := h.p("var/www/c")
	mysqlclient.SetPerAccountQueryForTest(func(context.Context, mysqlclient.Creds, string, ...any) ([]string, error) {
		if err := os.Rename(c, c+".old"); err != nil {
			t.Fatal(err)
		}
		h.dir(t, "var/www/c")
		return nil, nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	ctx, inc := withIncompleteCheckCollector(context.Background())
	ctx, coverage := withCoveragePathCollector(ctx)
	CheckWPTransientBloat(ctx, h.cfg, nil)
	if !inc.contains("perf_wp_transients") || coverage.completedScopes("perf_wp_transients")[webRootCoverageScope(c)] {
		t.Fatal("query for a former site retired the replacement's findings")
	}
}

func TestPlainSiteProgramNeedsParentForPHPVerdict(t *testing.T) {
	h := newPlainSiteHost(t)
	program := h.p("var/www/c/program")
	if err := os.WriteFile(program, []byte(testELFHeader+"program"), 0755); err != nil {
		t.Fatal(err)
	}
	old := activeYARABackend
	activeYARABackend = func() yara.Backend { return &docrootExecBackend{} }
	t.Cleanup(func() { activeYARABackend = old })
	procs := procTableOS{OS: osFS, procs: map[string]string{"500": program}}
	withMockOS(t, unreadableFileOS{OS: procs, deny: map[string]bool{"/proc/400/comm": true}})
	ctx, inc := withIncompleteCheckCollector(context.Background())
	ctx, coverage := withCoveragePathCollector(ctx)
	CheckSuspiciousProcesses(ctx, h.cfg, nil)
	done := coverage.completedScopes(logicalOwnerDocrootProcesses)
	if !inc.contains(logicalOwnerDocrootProcesses) || done[webRootCoverageScope(filepath.Dir(program))] || !done[webRootCoverageScope(h.p("var/www/a"))] {
		t.Errorf("missing parent should hold only its own root, completed=%v", done)
	}
}

func TestPlainSiteChangedAfterRootListing(t *testing.T) {
	for _, owner := range []string{"perf_error_logs", "yara_deep"} {
		t.Run(owner, func(t *testing.T) {
			h := newPlainSiteHost(t)
			st := errorLogTestStore(t)
			c := h.p("var/www/c")
			child := h.dir(t, "var/www/c/sub")
			previous := osFS
			withMockOS(t, &faultingYARADeepOS{OS: previous, readDir: func(path string) ([]os.DirEntry, error) {
				if path == child {
					if err := os.Rename(c, c+".old"); err != nil {
						t.Fatal(err)
					}
					h.dir(t, "var/www/c/sub")
				}
				return previous.ReadDir(path)
			}})
			ctx, inc := withIncompleteCheckCollector(context.Background())
			ctx, coverage := withCoveragePathCollector(ctx)
			var scope string
			switch owner {
			case "perf_error_logs":
				log := filepath.Join(child, "error_log")
				storeErrorLogSizes(st, map[string]errorLogObservation{log: {Size: 1234}})
				CheckErrorLogBloat(ctx, h.cfg, st)
				scope = errorLogCoverageScope(log)
				if loadErrorLogSizes(st)[log].Size != 1234 {
					t.Error("changed site lost its baseline")
				}
			case "yara_deep":
				yara.SetActive(&deepYARATestBackend{})
				t.Cleanup(func() { yara.SetActive(nil) })
				file := filepath.Join(child, "prior.dat")
				scope = deepFileCoverageScope(file)
				st.SetLatestFindings([]alert.Finding{{Check: "yara_match_scheduled", FilePath: file, CoverageScope: scope}})
				CheckYARADeep(ctx, h.cfg, st)
			}
			if !inc.contains(owner) || coverage.completedScopes(owner)[scope] {
				t.Fatal("changed site authorized a purge")
			}
		})
	}
}

type siteProcessListOS struct {
	OS
	afterList func()
}

func (o siteProcessListOS) ReadDir(path string) ([]os.DirEntry, error) {
	if path == "/proc" {
		o.afterList()
		return nil, nil
	}
	return o.OS.ReadDir(path)
}

func TestPlainSiteChangedWhileListingPrograms(t *testing.T) {
	h := newPlainSiteHost(t)
	c := h.p("var/www/c")
	withMockOS(t, siteProcessListOS{OS: osFS, afterList: func() {
		if err := os.Rename(c, c+".old"); err != nil {
			t.Fatal(err)
		}
		h.dir(t, "var/www/c")
	}})
	ctx, inc := withIncompleteCheckCollector(context.Background())
	ctx, coverage := withCoveragePathCollector(ctx)
	CheckSuspiciousProcesses(ctx, h.cfg, nil)
	done := coverage.completedScopes(logicalOwnerDocrootProcesses)
	if !inc.contains(logicalOwnerDocrootProcesses) || done[webRootCoverageScope(c)] || !done[webRootCoverageScope(h.p("var/www/a"))] {
		t.Fatalf("changed root should hold only its own programs, completed=%v", done)
	}
}

func TestPlainSiteMissingNestedRootKeepsPriorScopes(t *testing.T) {
	h := newPlainSiteHost(t)
	ctx := WithSiteRoots(context.Background(), h.cfg)
	if !siteRootsFrom(ctx, h.cfg).Complete {
		t.Fatal("initial discovery incomplete")
	}
	b := h.p("var/www/a/b")
	if err := os.Rename(b, h.p("var/www/old")); err != nil {
		t.Fatal(err)
	}
	withMockOS(t, procTableOS{OS: osFS})
	st := errorLogTestStore(t)
	file := filepath.Join(b, "prior.php")
	st.SetLatestFindings([]alert.Finding{{Check: "yara_match_scheduled", FilePath: file, CoverageScope: deepFileCoverageScope(file)}})
	yara.SetActive(&deepYARATestBackend{})
	t.Cleanup(func() { yara.SetActive(nil) })
	for name, fn := range map[string]CheckFunc{
		"perf_wp_config": CheckWPConfig, "perf_wp_transients": CheckWPTransientBloat,
		"perf_wp_cron": CheckWPCron, logicalOwnerDocrootProcesses: CheckSuspiciousProcesses,
		"yara_deep": CheckYARADeep,
	} {
		checkCtx, inc := withIncompleteCheckCollector(ctx)
		checkCtx, collector := withCoveragePathCollector(checkCtx)
		fn(checkCtx, h.cfg, st)
		done := collector.completedScopes(name)
		if !inc.contains(name) || done[webRootCoverageScope(filepath.Dir(b))] || done[deepFileCoverageScope(file)] {
			t.Errorf("%s credited a missing nested site, scopes=%v", name, done)
		}
		if name != "yara_deep" && !done[webRootCoverageScope(h.p("var/www/c"))] {
			t.Errorf("%s lost independent site coverage", name)
		}
	}
}

func TestPlainSiteNewConfiguredRootWaitsForDiscovery(t *testing.T) {
	h := newPlainSiteHost(t)
	late := h.p("srv/late")
	h.cfg.AccountRoots = []string{late}
	ctx := WithSiteRoots(context.Background(), h.cfg)
	if !siteRootsFrom(ctx, h.cfg).Complete {
		t.Fatal("initial discovery incomplete")
	}
	h.wordpress(t, "srv/late", "late_wp", "")
	ctx, inc := withIncompleteCheckCollector(ctx)
	ctx, coverage := withCoveragePathCollector(ctx)
	got := CheckWPCron(ctx, h.cfg, nil)
	if len(got) != 0 || !inc.contains("perf_wp_cron") || coverage.completedScopes("perf_wp_cron")[webRootCoverageScope(late)] {
		t.Fatal("a new directory bypassed the run's discovery snapshot")
	}
	if next := CheckWPCron(context.Background(), h.cfg, nil); len(next) != 1 || next[0].CoverageScope != webRootCoverageScope(late) {
		t.Fatal("next run missed new site")
	}
}

func TestPlainSiteProcessListingFailureKeepsFindings(t *testing.T) {
	h := newPlainSiteHost(t)
	withMockOS(t, unreadableDirOS{OS: osFS, dir: "/proc"})
	ctx, inc := withIncompleteCheckCollector(context.Background())
	ctx, coverage := withCoveragePathCollector(ctx)
	CheckSuspiciousProcesses(ctx, h.cfg, nil)
	if !inc.contains("suspicious_processes") || !inc.contains(logicalOwnerDocrootProcesses) || len(coverage.completedScopes(logicalOwnerDocrootProcesses)) != 0 {
		t.Fatal("inaccessible process table counted as an empty process table")
	}
}

// A document-root program found before the upgrade is malware evidence and
// names its file. Only a completed pass over the site holding that file
// retires it; another site's pass proves nothing about it.
func TestPreUpgradeDocrootProgramNeedsItsOwnSite(t *testing.T) {
	h := newPlainSiteHost(t)
	h.modelConfiguredPaths(t, nil)
	// Discovery refuses one site of its own and one nested in site a.
	h.fail[h.p("var/www/c")] = syscall.EACCES
	h.fail[h.p("var/www/a/b")] = syscall.EACCES
	h.dir(t, "srv/open/nested")
	h.dir(t, "srv/openly")
	h.cfg.AccountRoots = []string{h.p("srv/open"), h.p("srv/open/nested")}
	for _, tc := range []struct {
		name, path string
		kept       bool
	}{
		{"completed root", h.p("var/www/a/x/program"), false},
		{"deleted program", h.p("var/www/a/program") + " (deleted)", false},
		{"unread root", h.p("var/www/c/program"), true},
		{"nested root discovery refused", h.p("var/www/a/b/program"), true},
		{"nested root with an unreadable program", h.p("srv/open/nested/program"), true},
		{"outside every root", h.p("srv/openly/program"), true},
		{"name shared with a completed root", h.p("var/www/abc/program"), true},
		{"no path", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withMockOS(t, procTableOS{OS: osFS, procs: map[string]string{"500": h.p("srv/open/nested/gone")}})
			st := errorLogTestStore(t)
			st.SetLatestFindings([]alert.Finding{{Check: "docroot_binary_exec", Severity: alert.Critical, Message: "prior", FilePath: tc.path}})
			if h.cycle(t, st, []namedCheck{{"suspicious_processes", CheckSuspiciousProcesses}})["docroot_binary_exec"] {
				t.Fatal("fixture completed discovery")
			}
			if got := containsFindingCheck(st.LatestFindings(), "docroot_binary_exec"); got != tc.kept {
				t.Fatalf("kept=%t, want %t", got, tc.kept)
			}
		})
	}
}

// Account records are read once per discovery, however many sites it
// attributes.
func TestSiteDiscoveryReadsAccountsOnce(t *testing.T) {
	h := newPlainSiteHost(t)
	h.modelConfiguredPaths(t, nil)
	for i := range 20 {
		dir := fmt.Sprintf("srv/site%d", i)
		h.dir(t, dir)
		h.own(uidAlice, dir)
	}
	h.cfg.AccountRoots = []string{h.p("srv/*")}
	h.dir(t, "srv/apache")
	h.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/srv/apache\nUserDir public_html\n")
	h.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
	siteOwner = nil
	prev := siteAccounts
	t.Cleanup(func() { siteAccounts = prev })
	reads := 0
	siteAccounts = func() ([]platform.SiteAccount, error) {
		reads++
		return []platform.SiteAccount{{Name: "alice", UID: uidAlice, Home: h.p("home/alice")}}, nil
	}
	for run := 1; run <= 2; run++ {
		snap := ResolveSiteRoots(context.Background(), h.cfg)
		attributed := 0
		for _, root := range snap.Roots {
			if root.Account == "alice" {
				attributed++
			}
		}
		// The 20 configured sites and the nested nginx site of the fixture.
		if attributed != 21 {
			t.Fatalf("%d attributed sites: %+v", attributed, snap)
		}
		if reads != run {
			t.Fatalf("%d account reads after %d discoveries", reads, run)
		}
	}
}
