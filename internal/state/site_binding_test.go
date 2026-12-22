package state

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

func siteBoundFinding() alert.Finding {
	return alert.Finding{Severity: alert.Critical, Check: "webshell", Message: "Webshell found: /srv/shop/x.php",
		FilePath: "/srv/shop/x.php", Timestamp: time.Unix(1700000000, 0).UTC(),
		Site: &alert.SiteBinding{Root: "/srv/shop", Dev: 1<<63 + 5, Ino: 1<<62 + 3, UID: 4294967295}}
}

func TestSiteBindingSurvivesReload(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	bound := siteBoundFinding()
	plain := alert.Finding{Check: "webshell", Message: "plain", FilePath: "/home/alice/x.php", Timestamp: bound.Timestamp}
	st.SetLatestFindings([]alert.Finding{bound, plain})
	if appendErr := st.AppendPendingFindings([]alert.Finding{bound}); appendErr != nil {
		t.Fatal(appendErr)
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []alert.Finding
	for _, f := range reopened.LatestFindings() {
		if f.Key() == bound.Key() {
			got = append(got, f)
		} else if f.Site != nil {
			t.Errorf("binding appeared on %q", f.Message)
		}
	}
	pending, err := reopened.TakePendingFindings()
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, pending...)
	if len(got) != 2 {
		t.Fatalf("reloaded %d bound findings, want the listed and the parked one", len(got))
	}
	for _, f := range got {
		if !reflect.DeepEqual(f.Site, bound.Site) {
			t.Errorf("reloaded binding %+v, want %+v", f.Site, bound.Site)
		}
	}
}

// Inode numbers stay out of everything built from Finding JSON, and the
// stored file stays the plain array earlier versions read and wrote.
func TestSiteBindingStaysInStorage(t *testing.T) {
	bound := siteBoundFinding()
	public, err := json.Marshal(bound)
	if err != nil {
		t.Fatal(err)
	}
	unbound := bound
	unbound.Site = nil
	without, err := json.Marshal(unbound)
	if err != nil {
		t.Fatal(err)
	}
	if string(public) != string(without) {
		t.Fatalf("public finding JSON carries the binding: %s", public)
	}

	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "latest_findings.json")
	st.SetLatestFindings([]alert.Finding{unbound})
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := "[" + string(without) + "]"; string(stored) != want {
		t.Fatalf("file without a binding changed: %s, want %s", stored, want)
	}
	st.SetLatestFindings([]alert.Finding{bound})
	stored, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stored), `"site_binding":{"root":"/srv/shop"`) {
		t.Fatalf("binding not stored: %s", stored)
	}
	// 4.21.0 decodes the file into plain findings.
	var old []alert.Finding
	if err := json.Unmarshal(stored, &old); err != nil || len(old) != 1 || !reflect.DeepEqual(old[0], unbound) {
		t.Fatalf("earlier version reads %+v, %v", old, err)
	}
}

// A finding with and without a binding is one finding: same identity, same
// suppression, one row, and a purge or a resolution takes it either way.
func TestSiteBindingIsNotIdentity(t *testing.T) {
	bound := siteBoundFinding()
	unbound := bound
	unbound.Site = nil
	if bound.Key() != unbound.Key() || bound.Fingerprint() != unbound.Fingerprint() || alert.FindingID(bound) != alert.FindingID(unbound) {
		t.Fatal("binding changes the finding's identity")
	}
	if got := alert.Deduplicate([]alert.Finding{bound, unbound}); len(got) != 1 {
		t.Fatalf("deduplicated to %d findings, want 1", len(got))
	}
	for _, order := range [][2]alert.Finding{{bound, unbound}, {unbound, bound}} {
		st, err := Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		st.Update(order[:1])
		if fresh := st.FilterNew(order[1:]); len(fresh) != 0 {
			t.Fatal("binding makes a known finding new")
		}
		rules := []SuppressionRule{{Check: bound.Check, PathPattern: "/srv/shop/*"}}
		if !st.IsSuppressed(order[0], rules) || !st.IsSuppressed(order[1], rules) {
			t.Fatal("suppression depends on the binding")
		}
		st.SetLatestFindings(order[:1])
		st.SetLatestFindings(order[1:])
		if got := st.LatestFindings(); len(got) != 1 {
			t.Fatalf("%d rows for one finding", len(got))
		}
		if resolve := st.PrepareFindingResolution(order[0]); !resolve() || len(st.LatestFindings()) != 0 {
			t.Fatal("resolution depends on the binding")
		}
		st.SetLatestFindings(order[:1])
		st.PurgeAndMergeFindings([]string{bound.Check}, nil)
		if got := st.LatestFindings(); len(got) != 0 {
			t.Fatalf("purge kept %+v", got)
		}
	}
}

// Not every report knows the site. One that does not must leave the site the
// row already has, or the operator's fix of it stops asking for that site.
func TestUnboundReportKeepsTheBinding(t *testing.T) {
	bound := siteBoundFinding()
	unbound := bound
	unbound.Site = nil
	unbound.Timestamp = bound.Timestamp.Add(time.Hour)
	moved := bound
	moved.Site = &alert.SiteBinding{Root: "/srv/shop", Dev: 1, Ino: 2, UID: 3}
	elsewhere := unbound
	elsewhere.FilePath = "/srv/other/x.php"
	if elsewhere.Key() != bound.Key() {
		t.Fatal("fixture: the two files must share one key")
	}
	for name, merge := range map[string]func(*Store, []alert.Finding){
		"set":   func(s *Store, f []alert.Finding) { s.SetLatestFindings(f) },
		"merge": func(s *Store, f []alert.Finding) { s.PurgeAndMergeFindings(nil, f) },
		"purge": func(s *Store, f []alert.Finding) { s.PurgeAndMergeFindings([]string{"webshell"}, f) },
	} {
		for _, tc := range []struct {
			name    string
			reports []alert.Finding
			want    *alert.SiteBinding
		}{
			{"unbound", []alert.Finding{unbound}, bound.Site},
			{"bound to another", []alert.Finding{moved}, moved.Site},
			{"both in one batch", []alert.Finding{moved, unbound}, moved.Site},
			{"another file", []alert.Finding{elsewhere}, nil},
		} {
			t.Run(name+" "+tc.name, func(t *testing.T) {
				st, err := Open(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				st.SetLatestFindings([]alert.Finding{bound})
				merge(st, tc.reports)
				got := st.LatestFindings()
				if len(got) != 1 || !reflect.DeepEqual(got[0].Site, tc.want) {
					t.Fatalf("rows %+v, want one bound to %+v", got, tc.want)
				}
				if last := tc.reports[len(tc.reports)-1]; !got[0].Timestamp.Equal(last.Timestamp) {
					t.Errorf("row kept time %v, want the report's %v", got[0].Timestamp, last.Timestamp)
				}
			})
		}
	}
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st.SetLatestFindings([]alert.Finding{bound})
	st.PurgeAndMergeFindings([]string{"webshell"}, nil)
	st.SetLatestFindings([]alert.Finding{unbound})
	if got := st.LatestFindings(); len(got) != 1 || got[0].Site != nil {
		t.Errorf("rows %+v, want one without the binding of the resolved row", got)
	}
}
