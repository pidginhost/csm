package checks

import (
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

func outdatedPluginReport(t *testing.T, path, version string) alert.Finding {
	t.Helper()
	plugin := store.SitePluginEntry{Slug: "forms", Name: "forms", InstalledVersion: version, UpdateVersion: "2.0", Status: "active"}
	site := store.SitePlugins{Domain: "example.com", Account: "alice", Plugins: []store.SitePluginEntry{plugin}}
	rows := evaluatePluginSites(nil, map[string]store.SitePlugins{path: site})
	if len(rows) != 1 {
		t.Fatalf("got %d outdated plugin findings, want one", len(rows))
	}
	return rows[0]
}

func vulnerablePluginReport(path, domain string) alert.Finding {
	site := store.SitePlugins{Domain: domain, Account: "alice"}
	plugin := store.SitePluginEntry{Slug: "forms", InstalledVersion: "1.0", Status: "active"}
	vuln := pluginVuln{Title: "Injection", CVE: "CVE-2099-0001", FixedIn: "2.0"}
	return buildVulnPluginFinding(path, site, plugin, vuln)
}

// A line break alone is not a field. Once the scanner names the same
// installation again, a gap on another site must not keep this row forever.
func TestLegacyPluginRefreshWithLineBreak(t *testing.T) {
	const root = "/home/alice/shop\nwest"
	const other = "/home/alice/shop"
	for _, fresh := range []alert.Finding{outdatedPluginReport(t, root, "1.0"), vulnerablePluginReport(root, "example.com")} {
		t.Run(fresh.Check, func(t *testing.T) {
			old := fresh
			old.CoverageScope = ""
			if fresh.CoverageScope != state.SiteScopes(root) || old.Key() != fresh.Key() || old.DedupKey != "" || old.FilePath != "" {
				t.Fatal("expected a site report with the same identity as its unscoped predecessor")
			}
			st := newCrontabTestStore(t)
			st.SetLatestFindings([]alert.Finding{old})
			merge := func(unread string, findings ...alert.Finding) ([]alert.Finding, []string) {
				gaps := &state.ScanCoverage{UnreadSites: map[string]map[string]bool{fresh.Check: {unread: true}}}
				return st.PurgeAndMergeFindingsDerivedWithCoverage([]string{fresh.Check}, findings, gaps, nil, nil)
			}
			retired, kept := merge(other, fresh)
			got := st.LatestFindings()
			if len(retired) != 0 || !slices.Equal(kept, []string{old.Key()}) || len(got) != 1 || got[0].CoverageScope != fresh.CoverageScope {
				t.Errorf("refresh lost the reported installation: %v", got)
			}
			if retired, kept = merge(root); len(retired) != 0 || !slices.Equal(kept, []string{old.Key()}) {
				t.Fatal("lost the finding while its site was unread")
			}
			if retired, kept = merge(other); len(kept) != 0 || len(retired) != 1 || retired[0].Key() != old.Key() || len(st.LatestFindings()) != 0 {
				t.Error("kept the finding after its site checked clean")
			}
		})
	}
}

// The same list header can occur in a directory or in the installed
// version. A fresh report cannot establish which one the old report meant.
func TestLegacyOutdatedPluginRefreshWithTwoHeaders(t *testing.T) {
	const root = "/home/alice/shop"
	const extra = "\nOutdated plugins (1):\n- forms (forms): 1.0"
	old := outdatedPluginReport(t, root, "1.0"+extra)
	fresh := outdatedPluginReport(t, root+extra, "1.0")
	checkAmbiguousPluginRefresh(t, root, old, root+extra, fresh)
}

// A failed site URL lookup can use the first directory below public_html
// as the domain. Both the message and the path can then look annotated.
func TestLegacyPluginRefreshWithLossyNoteInPath(t *testing.T) {
	const domain = "shop -- unprotected: copy"
	const unread = "/home/alice/public_html/" + domain + "/blog\n\nUnprotected: \xff\nPatch the plugin now, or restore filtering for this scope first."
	old := vulnerablePluginReport(unread, domain)
	read := strings.ReplaceAll(unread, "\xff", "\ufffd")
	checkAmbiguousPluginRefresh(t, unread, old, read, vulnerablePluginReport(read, domain))
}

func TestLegacyPluginRefreshWithModSecurityNote(t *testing.T) {
	const root = "/home/alice/site"
	plain := vulnerablePluginReport(root, "example.com")
	annotated := annotateOne(vulnMatch{finding: plain, active: true}, vpCoverage{
		disabled: []modsecDisabledScope{{User: "alice", Source: "/config/modsec.conf"}},
	})
	longRoot := root + strings.TrimPrefix(annotated.Details, plain.Details)
	unannotated := vulnerablePluginReport(longRoot, plain.Domain+strings.TrimPrefix(annotated.Message, plain.Message))
	t.Run("note in unread path", func(t *testing.T) {
		checkAmbiguousPluginRefresh(t, longRoot, unannotated, root, annotated)
	})
	t.Run("note in reported path", func(t *testing.T) {
		checkAmbiguousPluginRefresh(t, root, annotated, longRoot, unannotated)
	})
}

func checkAmbiguousPluginRefresh(t *testing.T, unread string, old alert.Finding, read string, fresh alert.Finding) {
	t.Helper()
	if unread == read || old.CoverageScope != state.SiteScopes(unread) || fresh.CoverageScope != state.SiteScopes(read) {
		t.Fatal("expected reports for different installations")
	}
	if old.DedupKey != "" || fresh.DedupKey != "" || old.FilePath != "" || fresh.FilePath != "" {
		t.Fatal("expected reports identified by their message and details")
	}
	old.CoverageScope = ""
	dir := t.TempDir()
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.SetLatestFindings([]alert.Finding{old})
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	stored := st.LatestFindings()
	if len(stored) != 1 || stored[0].Details != fresh.Details || stored[0].Key() != fresh.Key() {
		t.Fatal("expected the stored report and refresh to have identical details and keys")
	}
	partial := &state.ScanCoverage{
		IncompleteChecks: map[string]bool{old.Check: true},
		UnreadSites:      map[string]map[string]bool{old.Check: {"/home/bob/site": true}},
	}
	st.PurgeAndMergeFindingsDerivedWithCoverage(nil, []alert.Finding{fresh}, partial, nil, nil)
	if got := st.LatestFindings(); len(got) != 1 || got[0].CoverageScope != "" {
		t.Errorf("incomplete refresh narrowed an ambiguous finding: %v", got)
	}
	gaps := &state.ScanCoverage{UnreadSites: map[string]map[string]bool{old.Check: {unread: true}}}
	retired, kept := st.PurgeAndMergeFindingsDerivedWithCoverage([]string{old.Check}, nil, gaps, nil, nil)
	if len(retired) != 0 || !slices.Equal(kept, []string{fresh.Key()}) || len(st.LatestFindings()) != 1 {
		t.Fatal("an incomplete refresh lost the unread installation")
	}
	skipped := map[string]map[string]bool{old.Check: {"/home/alice/": true}}
	gaps = &state.ScanCoverage{
		UnreadSites:     skipped,
		SkippedSites:    skipped,
		DiscoveredSites: map[string]map[string]bool{old.Check: {read: true}},
	}
	st.PurgeAndMergeFindingsDerivedWithCoverage([]string{old.Check}, []alert.Finding{fresh}, gaps, nil, nil)
	retired, kept = st.PurgeAndMergeFindingsDerivedWithCoverage([]string{old.Check}, nil, gaps, nil, nil)
	if len(retired) != 0 || !slices.Equal(kept, []string{fresh.Key()}) {
		t.Fatal("discovering one installation retired the skipped one")
	}
	retired, kept = st.PurgeAndMergeFindingsDerivedWithCoverage([]string{old.Check}, nil, nil, nil, nil)
	if len(kept) != 0 || len(retired) != 1 || retired[0].Key() != fresh.Key() || len(st.LatestFindings()) != 0 {
		t.Fatal("complete clean scan did not retire the finding")
	}
}

// The ModSecurity note already followed the path before findings had scopes.
// A directory can also contain the entire note, including the line breaks.
func TestLegacyPluginFindingWithModSecurityNote(t *testing.T) {
	const root = "/home/alice/site"
	old := vulnerablePluginReport(root, "example.com")
	old.CoverageScope = ""
	matches := []vulnMatch{{finding: old, active: true}}
	annotateUnprotected(matches, vpCoverage{engineMode: "off"})
	annotated := matches[0].finding
	note, ok := strings.CutPrefix(annotated.Details, old.Details)
	if !ok || note == "" {
		t.Fatal("expected a note after the installation path")
	}
	for name, tc := range map[string]struct {
		unread string
		keep   bool
	}{
		"other site":        {"/home/bob/site", false},
		"unread site":       {root, true},
		"note in directory": {root + note, true},
	} {
		t.Run(name, func(t *testing.T) {
			st := newCrontabTestStore(t)
			st.SetLatestFindings([]alert.Finding{annotated})
			gaps := &state.ScanCoverage{UnreadSites: map[string]map[string]bool{old.Check: {tc.unread: true}}}
			retired, kept := st.PurgeAndMergeFindingsDerivedWithCoverage([]string{old.Check}, nil, gaps, nil, nil)
			if (len(kept) == 1) != tc.keep || len(kept)+len(retired) != 1 {
				t.Errorf("keep = %t, kept %v, retired %v", tc.keep, kept, retired)
			}
		})
	}
}
