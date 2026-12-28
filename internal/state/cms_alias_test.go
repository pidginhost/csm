package state

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

func TestCMSAliasMergePreservesSharedOwners(t *testing.T) {
	const home, other = "/home/alice", "/home/alice2"
	const root, sibling = home + "/sites/blog", home + "/shop"
	const shared, elsewhere = other + "/blog", "/home/bob/blog"
	var names []string
	for i := range MaxUnreadPathsPerRoot {
		names = append(names, fmt.Sprintf("%s/link%03d", home, i))
	}
	exact := SiteScopes(append([]string{root}, names...)...)
	extra := SiteScopes(home + "/link\xff")
	old := JoinScopes(exact, SiteScopes(elsewhere))
	one := map[string]string{root: home}
	both := map[string]string{root: home, shared: other}
	for _, tc := range []struct {
		name        string
		homes       map[string]string
		fresh, held string
		want        string
	}{
		{"duplicate", one, exact, old, old},
		{"shared", both, JoinScopes(SiteScopes(root, shared), extra), old, JoinScopes(AccountScopes(home), SiteScopes(shared, elsewhere))},
		{"held account", both, SiteScopes(shared, root), AccountScopes(home), JoinScopes(SiteScopes(shared), AccountScopes(home))},
		{"fresh account", one, AccountScopes(home), old, JoinScopes(AccountScopes(home), SiteScopes(elsewhere))},
		{"distinct roots", map[string]string{root: home, sibling: home}, SiteScopes(root, sibling), exact, JoinScopes(SiteScopes(root, sibling), exact)},
		{"unrelated", nil, extra, old, JoinScopes(extra, old)},
		{"legacy", one, exact, "", ""},
		{"unit", one, UnitScope("db", root), AccountScopes(home), JoinScopes(UnitScope("db", root), AccountScopes(home))},
		{"private", one, PrivateUnitScope("db", root), SiteScopes(sibling), PrivateUnitScope("db", root, sibling)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previous := alert.Finding{Check: "shared", DedupKey: "object", CoverageScope: tc.held}
			report := previous
			report.CoverageScope, report.ScanSiteHomes = tc.fresh, tc.homes
			gaps := &ScanCoverage{IncompleteChecks: map[string]bool{report.Check: true}}
			got, _ := purgeAndMergeLatestWithCoverage([]alert.Finding{previous}, nil, []alert.Finding{report}, gaps, true)
			if len(got) != 1 || got[0].CoverageScope != tc.want || got[0].ScanSiteHomes != nil {
				t.Fatal("merge changed the owners or kept the scan's home lookup")
			}
		})
	}
}

func TestCMSAliasHomesStayLocalToScan(t *testing.T) {
	row := alert.Finding{Check: "article", Message: "same", CoverageScope: SiteScopes("/home/alice/site")}
	withHomes := row
	withHomes.ScanSiteHomes = map[string]string{"/home/alice/site": "/home/alice"}
	if row.Key() != withHomes.Key() || row.Fingerprint() != withHomes.Fingerprint() || alert.FindingID(row) != alert.FindingID(withHomes) {
		t.Error("scan homes changed finding identity")
	}
	encode := func(value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if !bytes.Equal(encode(row), encode(withHomes)) {
		t.Error("scan homes changed public finding JSON")
	}
	if !bytes.Equal(encode(toPendingRecords([]alert.Finding{row})), encode(toPendingRecords([]alert.Finding{withHomes}))) {
		t.Error("scan homes changed pending finding JSON")
	}
}
