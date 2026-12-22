package daemon

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// Scans repeat discovery all day. The log records a problem set once, when
// it appears or changes, and once more when it is gone.
func TestSiteProblemsLoggedOnChange(t *testing.T) {
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	panel := platform.PanelNone
	if !platform.SetOverrides(platform.Overrides{Panel: &panel}) {
		t.Fatal("panel fixture refused")
	}
	var snap checks.SiteRoots
	t.Cleanup(checks.StubSiteDiscoveryForTest(func() checks.SiteRoots { return snap }))
	var lines []string
	var log siteProblemLog
	log.warn = func(msg string, args ...any) {
		lines = append(lines, "WARN "+fmt.Sprint(append([]any{msg}, args...)...))
	}
	log.info = func(msg string, args ...any) {
		lines = append(lines, "INFO "+fmt.Sprint(append([]any{msg}, args...)...))
	}
	checks.ObserveSiteDiscovery(log.observe)
	t.Cleanup(func() { checks.ObserveSiteDiscovery(nil) })

	issue := func(line int, severity checks.SiteIssueSeverity) checks.SiteIssue {
		return checks.SiteIssue{Source: checks.SiteSource{File: "/etc/nginx/a.conf", Line: line}, Path: `/srv/a\x1b`, Reason: "permission denied", Severity: severity}
	}
	scan := func() []string {
		lines = nil
		checks.RefreshDocrootIndex(&config.Config{}, nil)
		return lines
	}
	quiet := func(when string) {
		t.Helper()
		if got := scan(); len(got) != 0 {
			t.Fatalf("%s: logged %q", when, got)
		}
	}

	snap = checks.SiteRoots{Complete: true}
	quiet("no problems")

	snap = checks.SiteRoots{Issues: []checks.SiteIssue{issue(1, checks.SiteIssueWarn), issue(2, checks.SiteIssueGap), issue(3, checks.SiteIssueGap), issue(4, checks.SiteIssueGap), issue(5, checks.SiteIssueGap)}}
	got := scan()
	if len(got) != 1 || !strings.HasPrefix(got[0], "WARN ") {
		t.Fatalf("new problems logged as %q", got)
	}
	for _, want := range []string{"count5", "a.conf:2", "a.conf:3", "a.conf:4", `\x1b`} {
		if !strings.Contains(strings.ReplaceAll(got[0], " ", ""), want) {
			t.Errorf("line %q lacks %q", got[0], want)
		}
	}
	for _, hidden := range []string{"a.conf:1", "a.conf:5"} {
		if strings.Contains(got[0], hidden) {
			t.Errorf("line %q lists %q beyond the first few", got[0], hidden)
		}
	}
	quiet("same problems")
	snap.Issues[0], snap.Issues[4] = snap.Issues[4], snap.Issues[0]
	quiet("same problems in another order")

	// A problem beyond the listed ones is still a change.
	snap.Issues = append(snap.Issues, issue(9, checks.SiteIssueGap))
	if got := scan(); len(got) != 1 {
		t.Fatalf("changed problems logged as %q", got)
	}
	snap = checks.SiteRoots{Complete: true}
	if got := scan(); len(got) != 1 || !strings.HasPrefix(got[0], "INFO ") {
		t.Fatalf("recovery logged as %q", got)
	}
	quiet("still resolved")

	// Panel hosts take their sites from the panel.
	snap = checks.SiteRoots{Issues: []checks.SiteIssue{issue(1, checks.SiteIssueGap)}}
	panel = platform.PanelCPanel
	platform.ResetForTest()
	if !platform.SetOverrides(platform.Overrides{Panel: &panel}) {
		t.Fatal("panel fixture refused")
	}
	quiet("panel host")
}

func TestSiteProblemLogBoundsAndUnlocks(t *testing.T) {
	log := newSiteProblemLog()
	calls := 0
	record := func(msg string, args ...any) {
		calls++
		if !log.mu.TryLock() {
			t.Error("log callback holds the discovery lock")
		} else {
			log.mu.Unlock()
		}
		if n := len(fmt.Sprint(args...)); n > 4096 {
			t.Errorf("logged %d bytes for one problem", n)
		}
	}
	log.warn, log.info = record, record
	snap := checks.SiteRoots{Issues: []checks.SiteIssue{{Reason: strings.Repeat("x", 8192)}}}
	log.observe(snap)
	snap.Issues[0].Reason += "y"
	log.observe(snap)
	snap.Complete = true
	snap.Issues[0].Severity = checks.SiteIssueWarn
	log.observe(snap)
	log.observe(checks.SiteRoots{Complete: true})
	if calls != 4 {
		t.Errorf("logged %d of 4 changes", calls)
	}
}

func TestSiteProblemRecoveryFollowsWarning(t *testing.T) {
	log := newSiteProblemLog()
	var lines []string
	log.warn = func(string, ...any) {
		// A second discovery finishes while this message is in flight.
		log.observe(checks.SiteRoots{Complete: true})
		lines = append(lines, "warning")
	}
	log.info = func(string, ...any) { lines = append(lines, "resolved") }
	log.observe(checks.SiteRoots{Issues: []checks.SiteIssue{{Reason: "unreadable"}}})
	if strings.Join(lines, " ") != "warning resolved" {
		t.Fatalf("logged out of order: %v", lines)
	}
}

// Startup runs the real critical tier before dispatch starts. Its merge
// must carry the same site boundaries as the periodic tier.
func TestInitialScanCarriesSiteCoverage(t *testing.T) {
	source, err := os.ReadFile("daemon.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{
		"initialCtx, initialGaps := checks.WithCoverageGaps(d.scanContext())",
		"initialFindings, initialPurge := checks.RunTierWithContext(initialCtx, initialCfg, d.store, checks.TierCritical)",
		"checks.StoreLatestScanFindingsWithCoverage(d.store, initialPurge, initialFindings, initialGaps.Snapshot())",
	} {
		if !strings.Contains(string(source), step) {
			t.Errorf("startup loses scan coverage at %q", step)
		}
	}
}
