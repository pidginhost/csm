package state

import (
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

// A finding about a file needs no scope: the file says which unread path it
// belongs to, also for rows an earlier release stored.
func TestUnreadPathKeepsOnlyFindingsOfItsFiles(t *testing.T) {
	const check = "phishing_page"
	files := []string{
		"/home/alice/public_html/a/login.html", "/home/alice/public_html/ab/login.html",
		"/home/alice/public_html/kit.zip", "/home/bob/public_html/login.html",
		// JSON does not keep this byte when the state is read back.
		"/home/carol/public_html/x\xff/login.html",
	}
	for name, tc := range map[string]struct {
		unread string
		want   []string
	}{
		"directory":     {"/home/alice/public_html/a", files[:1]},
		"file":          {"/home/alice/public_html/kit.zip", files[2:3]},
		"site":          {"/home/alice/public_html", files[:3]},
		"other account": {"/home/dave", nil},
		"odd name":      {"/home/carol/public_html/x\xff", []string{"/home/carol/public_html/x\ufffd/login.html"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			st, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			var rows []alert.Finding
			for _, file := range files {
				rows = append(rows, alert.Finding{Check: check, Message: file, FilePath: file, Severity: alert.Critical})
			}
			st.SetLatestFindings(rows)
			if err = st.Close(); err != nil {
				t.Fatal(err)
			}
			if st, err = Open(dir); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			gaps := &ScanCoverage{UnreadSites: map[string]map[string]bool{check: {tc.unread: true}}}
			st.PurgeAndMergeFindingsDerivedWithCoverage([]string{check}, nil, gaps, nil, nil)
			var got []string
			for _, f := range st.LatestFindings() {
				got = append(got, f.FilePath)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("kept %q, want %q", got, tc.want)
			}
		})
	}
}
