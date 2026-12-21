package checks

import (
	"reflect"
	"testing"

	"github.com/pidginhost/csm/internal/platform"
)

func TestEscapeSiteText(t *testing.T) {
	for in, want := range map[string]string{
		"/var/www/shop":       "/var/www/shop",
		"/srv/caf\u00e9":      "/srv/caf\u00e9",
		"a\x1b[31mb":          `a\x1b[31mb`,
		"line\nnext\r":        `line\x0anext\x0d`,
		"tab\there":           `tab\x09here`,
		`back\slash`:          `back\\slash`,
		"bidi\u202eexe.php":   `bidi\u202eexe.php`,
		"c1\u0085":            `c1\x85`,
		"bad\xffbyte":         `bad\xffbyte`,
		"del\x7f":             `del\x7f`,
		"literal \\x1b stays": `literal \\x1b stays`,
	} {
		if got := escapeSiteText(in); got != want {
			t.Errorf("escapeSiteText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSiteIssueEscapesEveryField(t *testing.T) {
	src := SiteSource{Family: platform.WSApache, Kind: "Alias\n", File: "/etc/a\x1b.conf", Line: 4, Path: "/x\ny", Links: []string{"/l\x00"}}
	got := newSiteIssue(src, "/p\r", "reason\x07", "remedy\x1b", SiteIssueWarn)
	want := SiteIssue{
		Source:   SiteSource{Family: platform.WSApache, Kind: `Alias\x0a`, File: `/etc/a\x1b.conf`, Line: 4, Path: `/x\x0ay`, Links: []string{`/l\x00`}},
		Path:     `/p\x0d`,
		Reason:   `reason\x07`,
		Remedy:   `remedy\x1b`,
		Severity: SiteIssueWarn,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("newSiteIssue = %+v, want %+v", got, want)
	}
	if src.Links[0] != "/l\x00" {
		t.Fatal("newSiteIssue changed the caller's link chain")
	}
}

func TestSiteIssueFromConfig(t *testing.T) {
	got := siteIssueFromConfig(platform.WSNginx, webConfigIssue{File: "/etc/nginx/a\nb.conf", Line: 7, Target: "/etc/nginx/x\x1b*.conf", Reason: "no include match"})
	if got.Severity != SiteIssueGap || got.Source.Family != platform.WSNginx || got.Source.File != `/etc/nginx/a\x0ab.conf` ||
		got.Source.Line != 7 || got.Path != `/etc/nginx/x\x1b*.conf` || got.Reason != "no include match" || got.Remedy == "" {
		t.Fatalf("siteIssueFromConfig = %+v", got)
	}
	// A main-file failure carries no invented line.
	if got := siteIssueFromConfig(platform.WSApache, webConfigIssue{File: "/etc/apache2/apache2.conf", Reason: "unreadable"}); got.Source.Line != 0 || got.Severity != SiteIssueGap {
		t.Fatalf("main-file issue = %+v", got)
	}
}

func TestSiteUseBits(t *testing.T) {
	bits := []SiteUse{SiteUseScan, SiteUseGrant, SiteUseFileAction, SiteUseAccountResponse}
	var all SiteUse
	for _, b := range bits {
		if b == 0 || all&b != 0 {
			t.Fatalf("SiteUse bit %b is zero or overlaps %b", b, all)
		}
		all |= b
	}
	if siteSourceUses(false) != all || siteSourceUses(true) != SiteUseScan {
		t.Fatalf("siteSourceUses = %b, %b; want %b and scan only", siteSourceUses(false), siteSourceUses(true), all)
	}
	// The zero severity is a gap, so an unset issue never reads as complete.
	var zero SiteIssue
	if zero.Severity != SiteIssueGap {
		t.Fatal("zero SiteIssue severity is not a gap")
	}
}
