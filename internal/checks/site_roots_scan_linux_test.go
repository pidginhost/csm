//go:build linux

package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/yara"
)

// plainSiteHost is a host without a panel whose running Nginx serves a
// root-owned site, an alice-owned site nested inside it and a bob-owned
// site declared in an include of its own. No account_roots are set.
type plainSiteHost struct {
	*siteDiscovery
	cfg *config.Config
}

const plainSiteC = "server {\n root @/var/www/c;\n}\n"

func newPlainSiteHost(t *testing.T) *plainSiteHost {
	t.Helper()
	withInventoryPanel(t, platform.PanelNone)
	d := newSiteDiscovery(t)
	d.dir(t, "var/www/a/b")
	d.dir(t, "var/www/c")
	d.own(uidAlice, "var/www/a/b")
	d.own(uidBob, "var/www/c")
	d.conf(t, "etc/nginx/nginx.conf", "http {\n include @/etc/nginx/sites/*.conf;\n include @/etc/nginx/c.conf;\n}\n")
	d.conf(t, "etc/nginx/sites/a.conf", "server {\n root @/var/www/a;\n}\nserver {\n root @/var/www/a/b;\n}\n")
	d.conf(t, "etc/nginx/c.conf", plainSiteC)
	d.set(func(i *platform.Info) { i.NginxState = platform.ServiceActive })
	enabled := true
	cfg := &config.Config{}
	cfg.Performance.Enabled = &enabled
	cfg.Performance.ErrorLogWarnSizeMB = 1
	cfg.Performance.ErrorLogCriticalSizeMB = 4
	cfg.Performance.WPMemoryLimitMaxMB = 512
	cfg.Performance.WPTransientWarnMB = 1
	cfg.Performance.WPTransientCriticalMB = 10
	return &plainSiteHost{siteDiscovery: d, cfg: cfg}
}

func (h *plainSiteHost) sites() []string {
	return []string{h.p("var/www/a"), h.p("var/www/a/b"), h.p("var/www/c")}
}

// wordpress plants a minimal install the WP-Cron check accepts.
func (h *plainSiteHost) wordpress(t *testing.T, rel, db, extra string) string {
	t.Helper()
	dir := h.p(rel)
	for _, sub := range []string{"wp-admin", "wp-includes"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"wp-settings.php", "wp-cron.php", "wp-load.php"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("<?php\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	body := strings.ReplaceAll(sampleWPConfig, "alice_wp", db)
	body = strings.Replace(body, "$table_prefix", extra+"$table_prefix", 1)
	path := filepath.Join(dir, "wp-config.php")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func (h *plainSiteHost) rel(paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = strings.ReplaceAll(p, h.root, "@")
	}
	return out
}

func docrootRows(h *plainSiteHost, roots []docrootScanRoot) []string {
	rows := make([]string, len(roots))
	for i, r := range roots {
		rows[i] = strings.ReplaceAll(r.path, h.root, "@") + " account=" + r.account
	}
	return rows
}

// Every scan adapter and the realtime mapping see the served sites without
// account_roots. Fixes stay on the configuration.
func TestPlainHostScanRootsAddDiscoveredSites(t *testing.T) {
	h := newPlainSiteHost(t)
	want := h.sites()

	got, complete := resolveWebRootsChecked(context.Background(), h.cfg)
	if !complete || !slices.Equal(got, want) {
		t.Fatalf("checked roots %q complete=%t, want %q", h.rel(got), complete, h.rel(want))
	}
	if got := ResolveWebRoots(h.cfg); !slices.Equal(got, want) {
		t.Fatalf("realtime roots %q, want the discovered %q", h.rel(got), h.rel(want))
	}
	if got := ResolveFixWebRoots(h.cfg); len(got) != 0 {
		t.Fatalf("fix roots %q, want none: discovered sites carry no fix authority", h.rel(got))
	}
	roots, complete := validatedDocrootSet(context.Background(), h.cfg)
	if rows, want := docrootRows(h, roots), []string{"@/var/www/a account=", "@/var/www/a/b account=alice", "@/var/www/c account=bob"}; !complete || !slices.Equal(rows, want) {
		t.Fatalf("docroot set %q complete=%t, want %q", rows, complete, want)
	}
}

// Configured roots keep their own paths and join the discovered ones. A
// configured link to a discovered site is one site, and an owner known only
// through a source without account authority stays unattributed.
func TestPlainHostScanRootsJoinConfiguredRoots(t *testing.T) {
	h := newPlainSiteHost(t)
	h.modelConfiguredPaths(t, nil)
	h.dir(t, "srv/extra")
	h.dir(t, "srv/alice-only")
	h.own(uidAlice, "srv/alice-only")
	h.link(t, h.p("var/www/c"), "srv/c-link")
	h.link(t, h.p("srv/alice-only"), "srv/alice-link")
	h.cfg.AccountRoots = []string{h.p("srv/extra"), h.p("srv/c-link"), h.p("srv/alice-link")}

	want := []string{h.p("srv/extra"), h.p("srv/c-link"), h.p("srv/alice-link"), h.p("var/www/a"), h.p("var/www/a/b")}
	got, complete := resolveWebRootsChecked(context.Background(), h.cfg)
	if !complete || !slices.Equal(got, want) {
		t.Fatalf("checked roots %q complete=%t, want %q", h.rel(got), complete, h.rel(want))
	}
	configured := want[:3]
	// Realtime events name resolved paths, so the link targets join too.
	realtime := append(slices.Clone(configured), h.p("srv/alice-only"), h.p("var/www/a"), h.p("var/www/a/b"), h.p("var/www/c"))
	if got := ResolveWebRoots(h.cfg); !slices.Equal(got, realtime) {
		t.Fatalf("realtime roots %q, want %q", h.rel(got), h.rel(realtime))
	}
	if got := ResolveFixWebRoots(h.cfg); !slices.Equal(got, configured) {
		t.Fatalf("fix roots %q, want the configured %q", h.rel(got), h.rel(configured))
	}
	roots, _ := validatedDocrootSet(context.Background(), h.cfg)
	wantRows := []string{"@/srv/alice-link account=", "@/srv/c-link account=bob", "@/srv/extra account=", "@/var/www/a account=", "@/var/www/a/b account=alice"}
	if rows := docrootRows(h, roots); !slices.Equal(rows, wantRows) {
		t.Fatalf("docroot set %q, want %q", rows, wantRows)
	}
}

// A cPanel domain map left on a host without a panel says nothing about
// what is served there; on cPanel the same map adds its addon root.
func TestPlainHostDocrootSetIgnoresPanelMap(t *testing.T) {
	h := newPlainSiteHost(t)
	main := h.dir(t, "home/alice/public_html")
	addon := h.dir(t, "home/alice/shop.example.test")
	mapPath := filepath.Join(t.TempDir(), "userdatadomains")
	row := fmt.Sprintf("shop.example.test: alice==root==addon==example.test==%s==192.0.2.10:80==192.0.2.10:443====0==ea-php82\n", addon)
	if err := os.WriteFile(mapPath, []byte(row), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(SetUserdataDomainsPathForTest(mapPath))
	h.cfg.AccountRoots = []string{main}

	roots, complete := validatedDocrootSet(context.Background(), h.cfg)
	if !complete || slices.Contains(webRootPaths(roots), addon) {
		t.Fatalf("plain docroot set %q complete=%t took a root from the panel map", docrootRows(h, roots), complete)
	}
	if got := h.rel(webRootPaths(roots)); !slices.Equal(got, []string{"@/home/alice/public_html", "@/var/www/a", "@/var/www/a/b", "@/var/www/c"}) {
		t.Fatalf("plain docroot set %q", got)
	}

	withInventoryPanel(t, platform.PanelCPanel)
	h.takeReads()
	roots, _ = validatedDocrootSet(context.Background(), h.cfg)
	if got := h.rel(webRootPaths(roots)); !slices.Equal(got, []string{"@/home/alice/public_html", "@/home/alice/shop.example.test"}) {
		t.Fatalf("cPanel docroot set %q, want the configured root and its addon", got)
	}
	if reads := h.takeReads(); len(reads) != 0 {
		t.Fatalf("panel host read the web server configuration: %v", reads)
	}
}

// A later consumer of the same run reuses the snapshot, but never walks a
// directory that replaced the discovered one, even a link back to it.
func TestPlainHostScanRootsRecheckIdentityAfterCacheHit(t *testing.T) {
	h := newPlainSiteHost(t)
	ctx := WithSiteRoots(context.Background(), h.cfg)
	if got, complete := resolveWebRootsChecked(ctx, h.cfg); !complete || !slices.Equal(got, h.sites()) {
		t.Fatalf("first consumer %q complete=%t", h.rel(got), complete)
	}
	c := h.p("var/www/c")
	if err := os.Rename(c, c+".old"); err != nil {
		t.Fatal(err)
	}
	h.dir(t, "var/www/c")
	h.own(uidBob, "var/www/c")
	want := h.sites()[:2]
	for _, replaced := range []string{"directory", "link"} {
		if replaced == "link" {
			if err := os.Remove(c); err != nil {
				t.Fatal(err)
			}
			h.link(t, c+".old", "var/www/c")
		}
		got, complete := resolveWebRootsChecked(ctx, h.cfg)
		if complete || !slices.Equal(got, want) {
			t.Fatalf("%s replacement: %q complete=%t, want %q incomplete", replaced, h.rel(got), complete, h.rel(want))
		}
	}
	if h.detections != 1 {
		t.Fatalf("run discovered %d times, want once", h.detections)
	}
}

// errorLogsFor returns the paths of the error_log findings, sorted.
func errorLogsFor(findings []alert.Finding) []string {
	var out []string
	for _, f := range findings {
		if f.Check == "perf_error_logs" {
			out = append(out, strings.TrimPrefix(f.Message, "Bloated error_log: "))
		}
	}
	sort.Strings(out)
	return out
}

// Each web-root performance check visits every discovered site once, under
// its deepest root, and completes on good input.
func TestPlainHostPerformanceChecksVisitDiscoveredSites(t *testing.T) {
	h := newPlainSiteHost(t)
	st := errorLogTestStore(t)
	for _, rel := range []string{"var/www/a", "var/www/a/b"} {
		writeSizedFile(t, h.p(rel+"/error_log"), 2*testMiB)
	}
	cronA := h.wordpress(t, "var/www/a", "a_wp", "")
	cronB := h.wordpress(t, "var/www/a/b", "ab_wp", "define( 'WP_MEMORY_LIMIT', '2048M' );\n")
	cronC := h.wordpress(t, "var/www/c", "c_wp", "")
	var queried []string
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, creds mysqlclient.Creds, _ string, _ ...any) ([]string, error) {
		queried = append(queried, creds.DBName)
		return []string{"_transient_big 5242880"}, nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })

	run := func(name string, check CheckFunc) []alert.Finding {
		t.Helper()
		ctx, incomplete := withIncompleteCheckCollector(context.Background())
		findings := check(ctx, h.cfg, st)
		if incomplete.contains(name) {
			t.Fatalf("%s marked incomplete on good input", name)
		}
		return findings
	}

	logs := errorLogsFor(run("perf_error_logs", CheckErrorLogBloat))
	if want := []string{h.p("var/www/a/b/error_log"), h.p("var/www/a/error_log")}; !slices.Equal(logs, want) {
		t.Fatalf("error logs %q, want each once: %q", h.rel(logs), h.rel(want))
	}

	var crons []string
	for _, f := range run("perf_wp_cron", CheckWPCron) {
		crons = append(crons, strings.TrimPrefix(f.Message, "WP-Cron not disabled for ")+" "+strings.Fields(f.Details)[1])
	}
	sort.Strings(crons)
	if want := []string{filepath.Dir(cronA) + " " + cronA, "alice " + cronB, "bob " + cronC}; !slices.Equal(crons, want) {
		t.Fatalf("WP-Cron candidates %q, want %q", h.rel(crons), h.rel(want))
	}

	var configs []string
	for _, f := range run("perf_wp_config", CheckWPConfig) {
		configs = append(configs, f.Message+" | "+f.Details)
	}
	if want := []string{"Excessive WP_MEMORY_LIMIT for alice | File: " + cronB + ", Value: 2048M"}; !slices.Equal(configs, want) {
		t.Fatalf("wp-config findings %q, want %q", h.rel(configs), h.rel(want))
	}

	transients := run("perf_wp_transients", CheckWPTransientBloat)
	sort.Strings(queried)
	if want := []string{"a_wp", "ab_wp", "c_wp"}; !slices.Equal(queried, want) || len(transients) != 3 {
		t.Fatalf("transient queries %q, %d findings; want %q once each", queried, len(transients), want)
	}
}

// Scheduled YARA walks every discovered site with the injected backend.
func TestPlainHostDeepScanCoversDiscoveredSites(t *testing.T) {
	h := newPlainSiteHost(t)
	for _, rel := range []string{"var/www/a/b/up/x.dat", "var/www/c/y.dat"} {
		if err := os.MkdirAll(filepath.Dir(h.p(rel)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(h.p(rel), []byte("dormant malware"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	yara.SetActive(&deepYARATestBackend{})
	t.Cleanup(func() { yara.SetActive(nil) })
	ctx, incomplete := withIncompleteCheckCollector(context.Background())
	var got []string
	for _, f := range CheckYARADeep(ctx, h.cfg, nil) {
		if f.Check == "yara_match_scheduled" {
			got = append(got, f.FilePath)
		}
	}
	sort.Strings(got)
	if want := []string{h.p("var/www/a/b/up/x.dat"), h.p("var/www/c/y.dat")}; !slices.Equal(got, want) {
		t.Fatalf("YARA matches %q, want %q", h.rel(got), h.rel(want))
	}
	if incomplete.contains("yara_deep") || incomplete.contains(logicalOwnerJSTaintDeep) {
		t.Fatal("complete deep pass marked incomplete")
	}
}

// procTableOS serves one fixture process table and passes every other read
// to the real filesystem.
type procTableOS struct {
	OS
	procs map[string]string
}

func (o procTableOS) ReadDir(path string) ([]os.DirEntry, error) {
	if path != "/proc" {
		return o.OS.ReadDir(path)
	}
	var out []os.DirEntry
	for pid := range o.procs {
		out = append(out, dirEntry(pid, true))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

func (o procTableOS) ReadFile(name string) ([]byte, error) {
	for pid := range o.procs {
		switch name {
		case "/proc/" + pid + "/status":
			return []byte("Name:\tx\nPPid:\t400\nUid:\t1002\t1002\t1002\t1002\n"), nil
		case "/proc/" + pid + "/cmdline":
			return []byte("./x\x00"), nil
		}
	}
	if name == "/proc/400/comm" {
		return []byte("php-fpm\n"), nil
	}
	if strings.HasPrefix(name, "/proc/") {
		return nil, os.ErrNotExist
	}
	return o.OS.ReadFile(name)
}

func (o procTableOS) Readlink(name string) (string, error) {
	for pid, exe := range o.procs {
		if name == "/proc/"+pid+"/exe" {
			return exe, nil
		}
	}
	return o.OS.Readlink(name)
}

func (o procTableOS) Open(name string) (*os.File, error) {
	for pid, exe := range o.procs {
		if name == "/proc/"+pid+"/exe" {
			return os.Open(exe)
		}
	}
	return o.OS.Open(name)
}

// Process inspection classifies a program started from a discovered site.
func TestPlainHostProcessesSeeDiscoveredDocroot(t *testing.T) {
	h := newPlainSiteHost(t)
	resetDocrootBinaryCache()
	t.Cleanup(resetDocrootBinaryCache)
	program := h.p("var/www/c/uploads/x")
	if err := os.MkdirAll(filepath.Dir(program), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(program, []byte(testELFHeader+"payload-fetcher"), 0o755); err != nil {
		t.Fatal(err)
	}
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = procTableOS{OS: prev, procs: map[string]string{"500": program}}
	old := activeYARABackend
	activeYARABackend = func() yara.Backend { return &docrootExecBackend{} }
	t.Cleanup(func() { activeYARABackend = old })

	ctx, incomplete := withIncompleteCheckCollector(context.Background())
	var got []string
	for _, f := range CheckSuspiciousProcesses(ctx, h.cfg, nil) {
		if f.Check == "docroot_binary_exec" {
			got = append(got, f.FilePath)
		}
	}
	if !slices.Equal(got, []string{program}) {
		t.Fatalf("docroot programs %q, want %q", h.rel(got), h.rel([]string{program}))
	}
	if incomplete.contains("suspicious_processes") {
		t.Fatal("complete process pass marked incomplete")
	}
}

// plainSiteBreaks are the ways one site's declaration can stop resolving.
var plainSiteBreaks = map[string]func(t *testing.T, h *plainSiteHost){
	"include": func(t *testing.T, h *plainSiteHost) {
		if err := os.Remove(h.p("etc/nginx/c.conf")); err != nil {
			t.Fatal(err)
		}
	},
	"parse error": func(t *testing.T, h *plainSiteHost) {
		h.conf(t, "etc/nginx/c.conf", "server {\n root \"@/var/www/c;\n}\n")
	},
	"variable": func(t *testing.T, h *plainSiteHost) {
		h.conf(t, "etc/nginx/c.conf", "server {\n root @/var/www/$host;\n}\n")
	},
	"refused root": func(t *testing.T, h *plainSiteHost) {
		h.link(t, h.p("var/www/a/b"), "var/www/c-link")
		h.own(uidBob, "var/www/c-link")
		h.conf(t, "etc/nginx/c.conf", "server {\n root @/var/www/c-link;\n}\n")
	},
	"EACCES": func(_ *testing.T, h *plainSiteHost) {
		h.fail[h.p("var/www/c")] = syscall.EACCES
	},
}

func (h *plainSiteHost) restore(t *testing.T) {
	t.Helper()
	_ = os.Remove(h.p("var/www/c-link"))
	delete(h.fail, h.p("var/www/c"))
	h.conf(t, "etc/nginx/c.conf", plainSiteC)
}

// cycle runs checks through the runner and stores the result the way the
// daemon does. It reports whether each owner was eligible for its purge.
func (h *plainSiteHost) cycle(t *testing.T, st *state.Store, checks []namedCheck) map[string]bool {
	t.Helper()
	ctx, gaps := WithCoverageGaps(context.Background())
	findings, purge := runParallelWithContext(ctx, h.cfg, nil, checks, "test", true)
	st.PurgeAndMergeFindingsDerivedWithCoverage(purge, findings, gaps.Snapshot(), nil, nil)
	purged := make(map[string]bool, len(purge))
	for _, name := range purge {
		purged[name] = true
	}
	return purged
}

func latestErrorLogs(st *state.Store) []string {
	var out []string
	for _, f := range st.LatestFindings() {
		if f.Check == "perf_error_logs" {
			out = append(out, f.DedupKey)
		}
	}
	sort.Strings(out)
	return out
}

// A site that stops resolving keeps its old finding and baseline while the
// readable sites still update. A later complete cycle retires it normally.
func TestPlainHostLostSiteKeepsFindingsUntilCompleteCycle(t *testing.T) {
	for name, breakSite := range plainSiteBreaks {
		t.Run(name, func(t *testing.T) {
			h := newPlainSiteHost(t)
			st := errorLogTestStore(t)
			checks := []namedCheck{{name: "perf_error_logs", fn: func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
				return CheckErrorLogBloat(ctx, cfg, st)
			}}}
			a, b, c := h.p("var/www/a/error_log"), h.p("var/www/a/b/error_log"), h.p("var/www/c/error_log")
			for _, path := range []string{a, b, c} {
				writeSizedFile(t, path, 2*testMiB)
			}
			if purged := h.cycle(t, st, checks); !purged["perf_error_logs"] {
				t.Fatal("complete cycle was not eligible for its purge")
			}
			want := []string{"warning:" + b, "warning:" + c, "warning:" + a}
			sort.Strings(want)
			if got := latestErrorLogs(st); !slices.Equal(got, want) {
				t.Fatalf("first cycle %q, want %q", h.rel(got), h.rel(want))
			}
			baseline := loadErrorLogSizes(st)[c]

			breakSite(t, h)
			writeSizedFile(t, a, 5*testMiB)
			writeSizedFile(t, c, 5*testMiB)
			if purged := h.cycle(t, st, checks); purged["perf_error_logs"] {
				t.Fatal("cycle with a lost site was eligible for its purge")
			}
			want = []string{"critical:" + a, "warning:" + b, "warning:" + c}
			sort.Strings(want)
			if got := latestErrorLogs(st); !slices.Equal(got, want) {
				t.Fatalf("gap cycle %q, want the lost site kept and the others updated: %q", h.rel(got), h.rel(want))
			}
			if got := loadErrorLogSizes(st)[c]; got != baseline {
				t.Fatalf("lost site's baseline %+v, want %+v", got, baseline)
			}

			h.restore(t)
			if err := os.Remove(c); err != nil {
				t.Fatal(err)
			}
			if purged := h.cycle(t, st, checks); !purged["perf_error_logs"] {
				t.Fatal("recovered cycle was not eligible for its purge")
			}
			want = []string{"critical:" + a, "warning:" + b}
			sort.Strings(want)
			if got := latestErrorLogs(st); !slices.Equal(got, want) {
				t.Fatalf("recovered cycle %q, want %q", h.rel(got), h.rel(want))
			}
			if _, kept := loadErrorLogSizes(st)[c]; kept {
				t.Fatal("removed log kept its baseline after a complete cycle")
			}
		})
	}
}

// One incomplete snapshot reaches every check that depends on it, each a
// copy of the run's single discovery.
func TestPlainHostSnapshotGapReachesEveryDependentCheck(t *testing.T) {
	h := newPlainSiteHost(t)
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = procTableOS{OS: prev}
	yara.SetActive(&deepYARATestBackend{})
	t.Cleanup(func() { yara.SetActive(nil) })
	st := errorLogTestStore(t)
	// One finding name per owner: the purge list names findings.
	owners := []string{"perf_error_logs", "perf_wp_cron", "perf_wp_config", "perf_wp_transients",
		"yara_match_scheduled", "js_keylogger_dataflow", "docroot_binary_exec"}
	var checks []namedCheck
	for _, c := range []struct {
		name string
		fn   CheckFunc
	}{
		{"perf_error_logs", CheckErrorLogBloat}, {"perf_wp_cron", CheckWPCron}, {"perf_wp_config", CheckWPConfig},
		{"perf_wp_transients", CheckWPTransientBloat}, {"yara_deep", CheckYARADeep}, {"suspicious_processes", CheckSuspiciousProcesses},
	} {
		fn := c.fn
		checks = append(checks, namedCheck{name: c.name, fn: func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
			return fn(ctx, cfg, st)
		}})
	}
	for _, broken := range []bool{false, true} {
		if broken {
			plainSiteBreaks["include"](t, h)
		}
		h.detections = 0
		purged := h.cycle(t, st, checks)
		for _, owner := range owners {
			if purged[owner] == broken {
				t.Errorf("broken=%t: %s purge eligibility %t", broken, owner, purged[owner])
			}
		}
		if h.detections != 1 {
			t.Errorf("broken=%t: run discovered %d times, want once", broken, h.detections)
		}
	}
}

// slowDiscovery holds platform detection until release closes.
func (h *plainSiteHost) slowDiscovery(t *testing.T) chan struct{} {
	t.Helper()
	release := make(chan struct{})
	inner := siteRootsPlatform
	siteRootsPlatform = func() platform.Info {
		<-release
		return inner()
	}
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	return release
}

// A check whose budget ends while discovery runs, or a cancelled run, must
// not retire anything: the check is incomplete and keeps its baselines.
func TestPlainHostDiscoveryCutoffKeepsState(t *testing.T) {
	for _, mode := range []string{"budget", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			h := newPlainSiteHost(t)
			st := errorLogTestStore(t)
			c := h.p("var/www/c/error_log")
			writeSizedFile(t, c, 2*testMiB)
			CheckErrorLogBloat(context.Background(), h.cfg, st)
			before, _ := st.GetRaw(errorLogSizesKey)
			if !strings.Contains(before, c) {
				t.Fatalf("baseline %s lacks %s", before, c)
			}
			release := h.slowDiscovery(t)
			if err := os.Remove(c); err != nil {
				t.Fatal(err)
			}

			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			run := WithSiteRoots(parent, h.cfg)
			ctx := run
			if mode == "budget" {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(run, 20*time.Millisecond)
				defer stop()
			} else {
				time.AfterFunc(20*time.Millisecond, cancel)
			}
			ctx, incomplete := withIncompleteCheckCollector(ctx)
			if got := CheckErrorLogBloat(ctx, h.cfg, st); len(got) != 0 {
				t.Fatalf("cut-off check returned %+v", got)
			}
			if !incomplete.contains("perf_error_logs") {
				t.Fatal("cut-off check was not marked incomplete")
			}
			if after, _ := st.GetRaw(errorLogSizesKey); after != before {
				t.Fatalf("cut-off check changed the baseline: %s", after)
			}
			close(release)
			<-run.Value(siteRootsRunKey{}).(*siteRootsRun).done
			// The run's own discovery finishes; a cancelled run still
			// cannot use it to prove anything absent.
			if mode == "cancel" {
				if snap := siteRootsFrom(context.Background(), h.cfg); !snap.Complete {
					t.Fatal("fresh discovery after the cut-off was incomplete")
				}
				if _, complete := resolveWebRootsChecked(run, h.cfg); complete {
					t.Fatal("cancelled run's snapshot was complete")
				}
			}
		})
	}
}

// Discovered sites get scans and findings in this stage, but neither an
// automatic quarantine nor a performance fix may act inside one.
func TestPlainHostDiscoveredSiteGetsNoFileActions(t *testing.T) {
	cfg, _ := fileResponseFixture(t, "")
	h := newPlainSiteHost(t)
	shell := h.p("var/www/c/shell.php")
	body := []byte("dormant malware")
	if err := os.WriteFile(shell, body, 0o644); err != nil {
		t.Fatal(err)
	}
	yara.SetActive(&deepYARATestBackend{})
	t.Cleanup(func() { yara.SetActive(nil) })
	findings, _ := runParallelWithContext(context.Background(), cfg, nil, []namedCheck{{name: "yara_deep", fn: CheckYARADeep}}, "deep", false)
	matched := false
	for _, f := range findings {
		matched = matched || f.Check == "yara_match_scheduled" && f.FilePath == shell && f.Severity == alert.Critical
		if f.Check == "auto_response" {
			t.Fatalf("automatic response acted on a discovered site: %+v", f)
		}
	}
	if !matched {
		t.Fatalf("scheduled scan missed the discovered site: %+v", findings)
	}
	assertResponseFile(t, shell, body)

	wpConfig := h.wordpress(t, "var/www/c", "c_wp", "")
	original, err := os.ReadFile(wpConfig)
	if err != nil {
		t.Fatal(err)
	}
	if roots := ResolveValidatedDocroots(h.cfg); len(roots) != 0 {
		t.Fatalf("fix roots %q, want none without account_roots", h.rel(roots))
	}
	withMockCmd(t, &mockCmd{})
	h.cfg.AutoResponse.Enabled, h.cfg.AutoResponse.FixWPCron = true, true
	cron := alert.Finding{Check: "perf_wp_cron", Severity: alert.Warning, Message: "WP-Cron not disabled for bob",
		Details: "File: " + wpConfig + " - add define('DISABLE_WP_CRON', true); and use a real cron job instead"}
	if actions, fixed := AutoFixWPCron(h.cfg, []alert.Finding{cron}); len(actions) != 0 || len(fixed) != 0 {
		t.Fatalf("WP-Cron fix acted inside a discovered site: %+v %q", actions, fixed)
	}
	assertResponseFile(t, wpConfig, original)
}

// The deep scan retires matches it examined on readable sites while a lost
// site keeps its match until a complete pass.
func TestPlainHostDeepScanLostSiteKeepsMatches(t *testing.T) {
	h := newPlainSiteHost(t)
	st := errorLogTestStore(t)
	yara.SetActive(&deepYARATestBackend{})
	t.Cleanup(func() { yara.SetActive(nil) })
	checks := []namedCheck{{name: "yara_deep", fn: func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
		return CheckYARADeep(ctx, cfg, st)
	}}}
	b, c := h.p("var/www/a/b/x.dat"), h.p("var/www/c/y.dat")
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	matches := func() []string {
		var out []string
		for _, f := range st.LatestFindings() {
			if f.Check == "yara_match_scheduled" {
				out = append(out, f.FilePath)
			}
		}
		sort.Strings(out)
		return out
	}
	write(b, "dormant malware")
	write(c, "dormant malware")
	if purged := h.cycle(t, st, checks); !purged["yara_match_scheduled"] || !slices.Equal(matches(), []string{b, c}) {
		t.Fatalf("first pass purge=%t matches %q", purged["yara_match_scheduled"], h.rel(matches()))
	}

	plainSiteBreaks["include"](t, h)
	write(b, "clean")
	write(c, "clean")
	if purged := h.cycle(t, st, checks); purged["yara_match_scheduled"] {
		t.Fatal("pass with a lost site was eligible for its purge")
	}
	if got := matches(); !slices.Equal(got, []string{c}) {
		t.Fatalf("gap pass matches %q, want only the lost site's", h.rel(got))
	}

	h.restore(t)
	if purged := h.cycle(t, st, checks); !purged["yara_match_scheduled"] || len(matches()) != 0 {
		t.Fatalf("recovered pass purge=%t matches %q", purged["yara_match_scheduled"], h.rel(matches()))
	}
}

// A discovery gap holds back only the document-root program findings;
// process checks that never read web roots still retire stale state.
func TestPlainHostDiscoveryGapKeepsOnlyDocrootProcessFindings(t *testing.T) {
	h := newPlainSiteHost(t)
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = procTableOS{OS: prev}
	st := errorLogTestStore(t)
	st.SetLatestFindings([]alert.Finding{
		{Check: "suspicious_process", Severity: alert.Critical, Message: "prior process"},
		{Check: "docroot_binary_exec", Severity: alert.Critical, Message: "prior docroot program", CoverageScope: webRootCoverageScope(h.p("var/www/c"))},
	})
	plainSiteBreaks["include"](t, h)

	checks := []namedCheck{{name: "suspicious_processes", fn: CheckSuspiciousProcesses}}
	purged := h.cycle(t, st, checks)
	if !purged["suspicious_process"] || purged["docroot_binary_exec"] {
		t.Fatalf("purge list %v, want suspicious_process only", purged)
	}
	got := st.LatestFindings()
	if containsFindingCheck(got, "suspicious_process") {
		t.Errorf("stale suspicious_process survived a complete process pass: %+v", got)
	}
	if !containsFindingCheck(got, "docroot_binary_exec") {
		t.Errorf("docroot_binary_exec purged across a discovery gap: %+v", got)
	}
}

// A configured pattern discovery could not prove leaves the scan
// incomplete, even when the scan's own expansion saw nothing wrong.
func TestPlainHostScanRootsCountConfiguredPatternGaps(t *testing.T) {
	h := newPlainSiteHost(t)
	h.cfg.AccountRoots = []string{"m/."}
	run := WithSiteRoots(context.Background(), h.cfg)
	if _, complete := scanWebRoots(run, h.cfg); complete {
		t.Fatal("scan roots complete across an account_roots gap")
	}
	if _, complete := validatedDocrootSet(run, h.cfg); complete {
		t.Fatal("docroot set complete across an account_roots gap")
	}
}

// A host whose primary server is LiteSpeed never completes discovery. A
// root read completely still retires its own stale findings there, while
// an unreadable root keeps its findings.
func TestPlainHostLiteSpeedRetiresFindingsPerRoot(t *testing.T) {
	h := newPlainSiteHost(t)
	h.set(func(i *platform.Info) {
		i.WebServer = platform.WSLiteSpeed
		i.NginxState = platform.ServiceInactive
	})
	h.dir(t, "srv/b")
	a, b := h.p("var/www/c"), h.p("srv/b")
	h.cfg.AccountRoots = []string{a, b}
	h.modelConfiguredPaths(t, nil)
	heavy := "define( 'WP_MEMORY_LIMIT', '2048M' );\n"
	configA := h.wordpress(t, "var/www/c", "a_wp", heavy)
	configB := h.wordpress(t, "srv/b", "b_wp", heavy)
	transients := []string{"_transient_big 5242880"}
	mysqlclient.SetPerAccountQueryForTest(func(context.Context, mysqlclient.Creds, string, ...any) ([]string, error) {
		return transients, nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	st := errorLogTestStore(t)
	checks := []namedCheck{
		{name: "perf_wp_config", fn: CheckWPConfig},
		{name: "perf_wp_transients", fn: CheckWPTransientBloat},
		{name: "perf_wp_cron", fn: func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
			return CheckWPCron(ctx, cfg, st)
		}},
	}
	// Each finding names its site by its file or its database.
	sites := func() map[string][]string {
		out := map[string][]string{}
		for _, f := range st.LatestFindings() {
			for site, marks := range map[string][]string{"A": {configA, "a_wp"}, "B": {configB, "b_wp"}} {
				for _, mark := range marks {
					if strings.Contains(f.Message+" "+f.Details, mark) {
						out[f.Check] = append(out[f.Check], site)
					}
				}
			}
		}
		for _, v := range out {
			sort.Strings(v)
		}
		return out
	}
	names := []string{"perf_wp_config", "perf_wp_transients", "perf_wp_cron"}

	purged := h.cycle(t, st, checks)
	got := sites()
	for _, name := range names {
		if purged[name] {
			t.Fatalf("%s eligible for its purge on a LiteSpeed host", name)
		}
		if !slices.Equal(got[name], []string{"A", "B"}) {
			t.Fatalf("%s first cycle sites %q, want A and B", name, got[name])
		}
	}

	// Both sites are fixed, but only A can be read to prove it.
	fixed := "define( 'DISABLE_WP_CRON', true );\n"
	h.wordpress(t, "var/www/c", "a_wp", fixed)
	h.wordpress(t, "srv/b", "b_wp", fixed)
	transients = nil
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = unreadableDirOS{OS: prev, dir: b}
	h.cycle(t, st, checks)
	got = sites()
	for _, name := range names {
		if !slices.Equal(got[name], []string{"B"}) {
			t.Errorf("%s second cycle sites %q, want only unreadable B", name, got[name])
		}
	}
}

// A WP-Cron pass that resumes inside a root reports only part of it, so
// the findings of the earlier window stay.
func TestPlainHostLiteSpeedKeepsEarlierWPCronWindow(t *testing.T) {
	h := newPlainSiteHost(t)
	h.set(func(i *platform.Info) {
		i.WebServer = platform.WSLiteSpeed
		i.NginxState = platform.ServiceInactive
	})
	h.cfg.AccountRoots = []string{h.p("var/www/c")}
	h.modelConfiguredPaths(t, nil)
	for i := 0; i <= wpCronFindingLimit; i++ {
		h.wordpress(t, fmt.Sprintf("var/www/c/s%02d", i), "c_wp", "")
	}
	st := errorLogTestStore(t)
	checks := []namedCheck{{name: "perf_wp_cron", fn: func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
		return CheckWPCron(ctx, cfg, st)
	}}}
	count := func() int {
		n := 0
		for _, f := range st.LatestFindings() {
			if f.Check == "perf_wp_cron" {
				n++
			}
		}
		return n
	}
	h.cycle(t, st, checks)
	if got := count(); got != wpCronFindingLimit {
		t.Fatalf("first window %d findings, want %d", got, wpCronFindingLimit)
	}
	h.cycle(t, st, checks)
	if got := count(); got != wpCronFindingLimit+1 {
		t.Fatalf("after the resumed window %d findings, want %d", got, wpCronFindingLimit+1)
	}
}

// A site no account owns is named by its directory.
func TestPlainHostUnownedSiteNamedByPath(t *testing.T) {
	h := newPlainSiteHost(t)
	a := h.p("var/www/a")
	h.wordpress(t, "var/www/a", "a_wp", "define( 'WP_MEMORY_LIMIT', '2048M' );\n")
	if err := os.WriteFile(filepath.Join(a, ".user.ini"), []byte("display_errors = On\nmax_execution_time = 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range CheckWPConfig(context.Background(), h.cfg, nil) {
		got = append(got, f.Message)
	}
	for _, f := range CheckWPCron(context.Background(), h.cfg, errorLogTestStore(t)) {
		if strings.Contains(f.Details, a+"/") {
			got = append(got, f.Message)
		}
	}
	sort.Strings(got)
	want := []string{
		"Excessive WP_MEMORY_LIMIT for " + a,
		"Unlimited max_execution_time for " + a,
		"WP-Cron not disabled for " + a,
		"display_errors enabled in production for " + a,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("messages %q, want %q", h.rel(got), h.rel(want))
	}
}

// A cancelled run reports its cancellation once, also when discovery had
// already found a gap of its own.
func TestPlainHostCancelledRunReportsCancellation(t *testing.T) {
	h := newPlainSiteHost(t)
	h.set(func(i *platform.Info) { i.WebServer = platform.WSLiteSpeed })
	cancellations := func(s SiteRoots) int {
		n := 0
		for _, issue := range s.Issues {
			if strings.HasPrefix(issue.Reason, "discovery cancelled") {
				n++
			}
		}
		return n
	}
	parent, cancel := context.WithCancel(context.Background())
	run := WithSiteRoots(parent, h.cfg)
	if snap := siteRootsFrom(run, h.cfg); snap.Complete || cancellations(snap) != 0 {
		t.Fatalf("LiteSpeed snapshot complete=%t cancellations=%d, want a gap without cancellation", snap.Complete, cancellations(snap))
	}
	cancel()
	if snap := siteRootsFrom(context.Background(), h.cfg); cancellations(snap) != 0 {
		t.Fatal("fresh discovery reported a cancellation")
	}
	if snap := siteRootsFrom(run, h.cfg); cancellations(snap) != 1 {
		t.Fatalf("cancelled run reported %d cancellations, want 1: %+v", cancellations(snap), snap.Issues)
	}

	cancelled, stop := context.WithCancel(context.Background())
	stop()
	early := WithSiteRoots(cancelled, h.cfg)
	if snap := siteRootsFrom(early, h.cfg); snap.Complete || cancellations(snap) != 1 {
		t.Fatalf("run cancelled before discovery complete=%t cancellations=%d, want 1", snap.Complete, cancellations(snap))
	}
	<-early.Value(siteRootsRunKey{}).(*siteRootsRun).done
	if snap := siteRootsFrom(early, h.cfg); cancellations(snap) != 1 {
		t.Fatalf("finished cancelled run reported %d cancellations, want 1: %+v", cancellations(snap), snap.Issues)
	}
}

// unreadableFileOS refuses reads of the listed files.
type unreadableFileOS struct {
	OS
	deny map[string]bool
}

func (o unreadableFileOS) ReadFile(name string) ([]byte, error) {
	if o.deny[name] {
		return nil, &os.PathError{Op: "open", Path: name, Err: syscall.EACCES}
	}
	return o.OS.ReadFile(name)
}

func (o unreadableFileOS) Open(name string) (*os.File, error) {
	if o.deny[name] {
		return nil, &os.PathError{Op: "open", Path: name, Err: syscall.EACCES}
	}
	return o.OS.Open(name)
}

// A root whose files or database could not be read proves nothing fixed,
// so it keeps its findings while a readable root retires its own.
func TestPlainHostLiteSpeedKeepsFindingsOnReadErrors(t *testing.T) {
	for _, tc := range []struct {
		name, check string
		deny        []string // relative to site B
		dbError     bool
	}{
		{name: "transient query error", check: "perf_wp_transients", dbError: true},
		{name: "wp-config EACCES transients", check: "perf_wp_transients", deny: []string{"wp-config.php"}},
		{name: "wp-config EACCES config", check: "perf_wp_config", deny: []string{"wp-config.php"}},
		{name: "user.ini EACCES", check: "perf_wp_config", deny: []string{".user.ini"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newPlainSiteHost(t)
			h.set(func(i *platform.Info) {
				i.WebServer = platform.WSLiteSpeed
				i.NginxState = platform.ServiceInactive
			})
			h.dir(t, "srv/b")
			a, b := h.p("var/www/c"), h.p("srv/b")
			h.cfg.AccountRoots = []string{a, b}
			h.modelConfiguredPaths(t, nil)
			for _, dir := range []string{a, b} {
				h.wordpress(t, h.rel([]string{dir})[0][2:], filepath.Base(dir)+"_wp", "")
				if err := os.WriteFile(filepath.Join(dir, ".user.ini"), []byte("display_errors = On\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			queryErr := map[string]bool{}
			transients := []string{"_transient_big 5242880"}
			mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, creds mysqlclient.Creds, _ string, _ ...any) ([]string, error) {
				if queryErr[creds.DBName] {
					return nil, fmt.Errorf("connection refused")
				}
				return transients, nil
			})
			t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
			st := errorLogTestStore(t)
			fn := map[string]CheckFunc{"perf_wp_config": CheckWPConfig, "perf_wp_transients": CheckWPTransientBloat}[tc.check]
			checks := []namedCheck{{name: tc.check, fn: fn}}
			sites := func() []string {
				var out []string
				for _, f := range st.LatestFindings() {
					if f.Check != tc.check {
						continue
					}
					text := f.Message + " " + f.Details
					switch {
					case strings.Contains(text, a+"/") || strings.Contains(text, "c_wp"):
						out = append(out, "A")
					case strings.Contains(text, b+"/") || strings.Contains(text, "b_wp"):
						out = append(out, "B")
					}
				}
				sort.Strings(out)
				return out
			}
			h.cycle(t, st, checks)
			if got := sites(); !slices.Equal(got, []string{"A", "B"}) {
				t.Fatalf("first cycle sites %q, want A and B", got)
			}

			// Both sites are fixed, but B cannot be read to prove it.
			transients = nil
			for _, dir := range []string{a, b} {
				if err := os.Remove(filepath.Join(dir, ".user.ini")); err != nil {
					t.Fatal(err)
				}
			}
			queryErr["b_wp"] = tc.dbError
			deny := map[string]bool{}
			for _, rel := range tc.deny {
				deny[filepath.Join(b, rel)] = true
			}
			if deny[filepath.Join(b, ".user.ini")] {
				// The neighbour still exists but cannot be read.
				if err := os.WriteFile(filepath.Join(b, ".user.ini"), nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			prev := osFS
			t.Cleanup(func() { osFS = prev })
			osFS = unreadableFileOS{OS: prev, deny: deny}
			h.cycle(t, st, checks)
			if got := sites(); !slices.Equal(got, []string{"B"}) {
				t.Fatalf("second cycle sites %q, want only unreadable B", got)
			}
		})
	}
}

// Findings stored before the upgrade name no root. A plain host whose
// discovery never completes would keep them for good, so a partial pass
// that read at least one root retires them. Findings of an unread root stay.
func TestPartialPassRetiresPreUpgradeFindings(t *testing.T) {
	for _, tc := range []struct {
		runner, finding string
		fn              CheckFunc
		legacyStays     bool
	}{
		{"perf_wp_config", "perf_wp_config", CheckWPConfig, false},
		{"perf_wp_transients", "perf_wp_transients", CheckWPTransientBloat, false},
		{"perf_wp_cron", "perf_wp_cron", CheckWPCron, false},
		{"suspicious_processes", "docroot_binary_exec", CheckSuspiciousProcesses, true},
		{"perf_error_logs", "perf_error_logs", CheckErrorLogBloat, true},
	} {
		for _, readable := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/readable=%t", tc.finding, readable), func(t *testing.T) {
				withInventoryPanel(t, platform.PanelNone)
				base := t.TempDir()
				good, bad := filepath.Join(base, "good"), filepath.Join(base, "bad")
				for _, dir := range []string{good, filepath.Join(bad, "site")} {
					if err := os.MkdirAll(dir, 0o755); err != nil {
						t.Fatal(err)
					}
				}
				withMockOS(t, procTableOS{OS: unreadableDirOS{OS: osFS, dir: bad}})
				enabled := true
				cfg := &config.Config{AccountRoots: []string{filepath.Join(bad, "*")}}
				if readable {
					cfg.AccountRoots = append(cfg.AccountRoots, good)
				}
				cfg.Performance.Enabled = &enabled
				st := errorLogTestStore(t)
				st.SetLatestFindings([]alert.Finding{
					{Check: tc.finding, Severity: alert.High, Message: "legacy"},
					{Check: tc.finding, Severity: alert.High, Message: "unread", CoverageScope: webRootCoverageScope(filepath.Join(bad, "site"))},
				})
				ctx, gaps := WithCoverageGaps(context.Background())
				findings, purge := runParallelWithContext(ctx, cfg, nil, []namedCheck{{name: tc.runner,
					fn: func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
						return tc.fn(ctx, cfg, st)
					}}}, "test", true)
				st.PurgeAndMergeFindingsDerivedWithCoverage(purge, findings, gaps.Snapshot(), nil, nil)
				var got []string
				for _, f := range st.LatestFindings() {
					if f.Check == tc.finding {
						got = append(got, f.Message)
					}
				}
				slices.Sort(got)
				want := []string{"legacy", "unread"}
				if readable && !tc.legacyStays {
					want = want[1:]
				}
				if !slices.Equal(got, want) {
					t.Fatalf("kept %q, want %q: purge=%v", got, want, purge)
				}
			})
		}
	}
}

// A web server that failed to start still owns its sites: a scan during the
// outage must neither lose them nor clear what was found there.
func TestPlainHostFailedServerKeepsSites(t *testing.T) {
	h := newPlainSiteHost(t)
	h.dir(t, "srv/apache")
	h.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/srv/apache\n")
	h.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
	log := h.p("srv/apache/error_log")
	writeSizedFile(t, log, 2*testMiB)
	st := errorLogTestStore(t)
	checks := []namedCheck{{"perf_error_logs", func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
		return CheckErrorLogBloat(ctx, cfg, st)
	}}}
	want := []string{"warning:" + log}
	h.cycle(t, st, checks)
	if got := latestErrorLogs(st); !slices.Equal(got, want) {
		t.Fatalf("running server: %q, want %q", got, want)
	}
	h.set(func(i *platform.Info) { i.ApacheState = platform.ServiceFailed })
	if !h.cycle(t, st, checks)["perf_error_logs"] {
		t.Fatal("failed server left discovery incomplete")
	}
	if got := latestErrorLogs(st); !slices.Equal(got, want) {
		t.Fatalf("failed server: %q, want %q", got, want)
	}
}

// A failed nginx left beside the server in use is read like any other, so
// it does not by itself leave discovery incomplete.
func TestFailedLeftoverServerKeepsDiscoveryComplete(t *testing.T) {
	h := newPlainSiteHost(t)
	h.set(func(i *platform.Info) { i.NginxState = platform.ServiceFailed })
	got := ResolveSiteRoots(context.Background(), h.cfg)
	var paths []string
	for _, root := range got.Roots {
		paths = append(paths, root.Path)
	}
	if !got.Complete || !slices.Equal(paths, h.sites()) {
		t.Fatalf("complete=%t roots=%v issues=%+v", got.Complete, got.Roots, got.Issues)
	}
}
