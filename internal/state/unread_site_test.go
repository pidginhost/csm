package state

import (
	"fmt"
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

// A check that read every site but one replaces the findings of the others.
func TestUnreadSiteKeepsOnlyItsOwnFindings(t *testing.T) {
	const check = "outdated_plugins"
	row := func(key string, sites ...string) alert.Finding {
		return alert.Finding{Check: check, DedupKey: key, CoverageScope: SiteScopes(sites...), Severity: alert.High}
	}
	accounts := row("accounts")
	accounts.CoverageScope = AccountScopes("/home/carol", "/home/alice")
	// A directory name can hold a line break.
	const lost, odd = "/home/alice/public_html", "/home/bob/a\nb"
	for name, tc := range map[string]struct {
		unread []string
		want   []string
	}{
		"one site":      {[]string{lost}, []string{"accounts", "alice", "both", "unscoped"}},
		"odd name":      {[]string{odd}, []string{"odd", "unscoped"}},
		"all read":      {nil, nil},
		"directory":     {[]string{"/home/alice"}, []string{"accounts", "alice", "both", "unscoped"}},
		"neighbour":     {[]string{"/home/alice/public_html/blog", "/home/al"}, []string{"accounts", "unscoped"}},
		"other account": {[]string{"/home/alice2/public_html"}, []string{"unscoped"}},
	} {
		t.Run(name, func(t *testing.T) {
			s := openTestStore(t)
			s.PurgeAndMergeFindings(nil, []alert.Finding{
				row("alice", lost), row("carol", "/home/carol/public_html"), row("both", "/home/carol/public_html", lost),
				row("odd", odd), row("unscoped"), accounts,
			})
			unread := map[string]bool{}
			for _, site := range tc.unread {
				unread[site] = true
			}
			coverage := &ScanCoverage{UnreadSites: map[string]map[string]bool{check: unread}}
			s.PurgeAndMergeFindingsDerivedWithCoverage([]string{check}, nil, coverage, nil, func([]alert.Finding) []alert.Finding { return nil })
			var got []string
			for _, f := range s.LatestFindings() {
				got = append(got, f.DedupKey)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("kept %q, want %q", got, tc.want)
			}
		})
	}
}

func TestUnreadSiteFindingSurvivesTheCap(t *testing.T) {
	const check = "outdated_plugins"
	s := openTestStore(t)
	old := alert.Finding{Check: check, DedupKey: "old", CoverageScope: SiteScopes("/home/alice/public_html"), Severity: alert.Warning}
	s.PurgeAndMergeFindings(nil, []alert.Finding{old})
	fresh := make([]alert.Finding, latestFindingsCap)
	for i := range fresh {
		fresh[i] = alert.Finding{Check: check, DedupKey: fmt.Sprint(i), Severity: alert.High}
	}
	coverage := &ScanCoverage{UnreadSites: map[string]map[string]bool{check: {"/home/alice/public_html": true}}}
	s.PurgeAndMergeFindingsDerivedWithCoverage([]string{check}, fresh, coverage, nil, func([]alert.Finding) []alert.Finding { return nil })
	if !slices.ContainsFunc(s.LatestFindings(), func(f alert.Finding) bool { return f.DedupKey == "old" }) {
		t.Error("new findings pushed out one of an unread site")
	}
}

// A database that was read completely clears its findings, whichever site led
// to it. One that was not stays with the sites that use it.
func TestUnitOfAnUnreadSite(t *testing.T) {
	const check = "db_post_injection"
	row := func(key, scope string) alert.Finding {
		return alert.Finding{Check: check, DedupKey: key, CoverageScope: scope, Severity: alert.High}
	}
	s := openTestStore(t)
	s.PurgeAndMergeFindings(nil, []alert.Finding{
		row("shared", UnitScope("db1", "/home/alice/public_html", "/home/alice/blog")),
		row("unread", UnitScope("db2", "/home/alice/blog")),
		row("removed", UnitScope("db3", "/home/carol/public_html")),
		row("old row, done", "db1"), row("old row, unknown", "db4"),
	})
	coverage := &ScanCoverage{
		CompletedScopes: map[string]map[string]bool{check: {"db1": true}},
		UnreadSites:     map[string]map[string]bool{check: {"/home/alice/blog": true}},
	}
	s.PurgeAndMergeFindingsDerivedWithCoverage([]string{check}, nil, coverage, nil, func([]alert.Finding) []alert.Finding { return nil })
	var got []string
	for _, f := range s.LatestFindings() {
		got = append(got, f.DedupKey)
	}
	slices.Sort(got)
	if want := []string{"old row, unknown", "unread"}; !slices.Equal(got, want) {
		t.Errorf("kept %q, want %q", got, want)
	}
}
