package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// siteRows renders checks as "status name: message | fix", in order.
func siteRows(report []DoctorCheck) string {
	var rows []string
	for _, c := range report {
		rows = append(rows, fmt.Sprintf("%s %s: %s | %s", c.Status, c.Name, c.Message, c.Fix))
	}
	return strings.Join(rows, "\n")
}

func siteRoot(path string, sources ...checks.SiteSource) checks.SiteRoot {
	return checks.SiteRoot{Path: path, Sources: sources}
}

func siteGap(file string, line int, path string) checks.SiteIssue {
	return checks.SiteIssue{Source: checks.SiteSource{Kind: "root", File: file, Line: line, Path: path}, Path: path, Reason: "refused site root", Remedy: "move it"}
}

func variableSiteGap(file string, line int, path string) checks.SiteIssue {
	issue := siteGap(file, line, path)
	issue.Reason, issue.Remedy = "variable-dependent path", "use a literal path"
	return issue
}

func absentSite(file string, line int, path string) checks.SiteIssue {
	issue := siteGap(file, line, path)
	issue.Reason, issue.Remedy, issue.Severity = "directory does not exist", "create it", checks.SiteIssueWarn
	return issue
}

func TestSiteRootsDoctorSummary(t *testing.T) {
	declared := checks.SiteSource{Kind: "root", File: "/etc/nginx/nginx.conf", Line: 3}
	site := siteRoot("/srv/a", declared)
	absent := checks.SiteIssue{Source: checks.SiteSource{Kind: "root", File: "/etc/nginx/nginx.conf", Line: 9, Path: "/srv/gone/public"}, Path: "/srv/gone",
		Reason: "directory does not exist", Remedy: "create it", Severity: checks.SiteIssueWarn}
	for _, tc := range []struct {
		name     string
		snap     checks.SiteRoots
		statuses string
		message  []string
	}{
		{"complete", checks.SiteRoots{Roots: []checks.SiteRoot{site, siteRoot("/srv/b", declared)}, Complete: true},
			"ok", []string{"site directories found: 2", "discovery complete", "scans cover the sites found", "real-time monitoring"}},
		{"complete empty", checks.SiteRoots{Complete: true}, "warn", []string{"site directories found: 0", "discovery complete", "no running Apache or Nginx"}},
		{"absent directory", checks.SiteRoots{Roots: []checks.SiteRoot{site}, Issues: []checks.SiteIssue{absent}, Complete: true},
			"ok warn", []string{"discovery complete"}},
		{"gap beside a good site", checks.SiteRoots{Roots: []checks.SiteRoot{site}, Issues: []checks.SiteIssue{siteGap("/etc/nginx/nginx.conf", 5, "/etc/x")}},
			"warn warn", []string{"site directories found: 1", "discovery incomplete"}},
		{"variable paths only", checks.SiteRoots{Issues: []checks.SiteIssue{variableSiteGap("/etc/nginx/nginx.conf", 5, "/srv/$host")}},
			"warn warn", []string{"site directories found: 0", "discovery incomplete"}},
		{"variable path and gap", checks.SiteRoots{Issues: []checks.SiteIssue{variableSiteGap("/a", 5, "/srv/$host"), siteGap("/b", 1, "/etc/x")}},
			"warn warn warn", []string{"discovery incomplete"}},
		// Never OK, whatever discovery left out.
		{"incomplete without a reason", checks.SiteRoots{Roots: []checks.SiteRoot{site}}, "warn", []string{"discovery incomplete", "no reason"}},
		{"incomplete with only a warning", checks.SiteRoots{Roots: []checks.SiteRoot{site}, Issues: []checks.SiteIssue{absent}}, "warn warn", []string{"discovery incomplete", "no reason"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := siteRootsDoctorChecks(tc.snap)
			var statuses []string
			for _, c := range got {
				statuses = append(statuses, c.Status)
				if (c.Status != "ok") != (c.Fix != "") {
					t.Errorf("check %+v: want a fix exactly when it is not ok", c)
				}
			}
			if strings.Join(statuses, " ") != tc.statuses || got[0].Name != "web server sites" {
				t.Fatalf("statuses %q, want %q:\n%s", statuses, tc.statuses, siteRows(got))
			}
			for _, want := range tc.message {
				if !strings.Contains(got[0].Message, want) {
					t.Errorf("summary %q lacks %q", got[0].Message, want)
				}
			}
			// CSM acts on found sites without an entry, and an entry can
			// make the account root check fail.
			if strings.Contains(got[0].Message, "add it to account_roots") {
				t.Errorf("summary %q sends found sites to account_roots", got[0].Message)
			}
		})
	}
}

func TestSiteIssueDoctorMessages(t *testing.T) {
	for _, tc := range []struct {
		name  string
		issue checks.SiteIssue
		want  string
	}{
		{"declared path", siteGap("/etc/nginx/a.conf", 4, "/etc/x"), "/etc/nginx/a.conf:4: /etc/x: refused site root"},
		{"component of the declared path", checks.SiteIssue{Source: checks.SiteSource{File: "/etc/nginx/a.conf", Line: 4, Path: "/var/www/a/public"}, Path: "/var/www/a", Reason: "path crosses directory owners"},
			"/etc/nginx/a.conf:4: /var/www/a/public: path crosses directory owners at /var/www/a"},
		// No directive exists at that line, so none is named.
		{"implicit nginx root", checks.SiteIssue{Source: checks.SiteSource{Kind: "root", File: "/etc/nginx/a.conf", Line: 2, Path: "html"}, Path: "html", Reason: "no root is set"},
			"/etc/nginx/a.conf:2: html: no root is set"},
		{"main file", checks.SiteIssue{Source: checks.SiteSource{File: "/etc/nginx/nginx.conf"}, Path: "/etc/nginx/nginx.conf", Reason: "main file missing"}, "/etc/nginx/nginx.conf: main file missing"},
		{"include target", checks.SiteIssue{Source: checks.SiteSource{File: "/etc/nginx/nginx.conf", Line: 6}, Path: "/etc/nginx/x.conf", Reason: "unreadable"}, "/etc/nginx/nginx.conf:6: /etc/nginx/x.conf: unreadable"},
		{"configured root", checks.SiteIssue{Source: checks.SiteSource{Kind: "account_roots", Path: "/srv/*/x"}, Path: "/srv/*/x", Reason: "matches no directory"}, "account_roots: /srv/*/x: matches no directory"},
		{"no source", checks.SiteIssue{Reason: "nginx service state is unknown"}, "nginx service state is unknown"},
		{"already escaped", siteGap("/etc/nginx/a.conf", 4, `/srv/a\x1b\\b`), `/etc/nginx/a.conf:4: /srv/a\x1b\\b: refused site root`},
	} {
		if got := tc.issue.Message(); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestSiteRootsDoctorIssueOrder(t *testing.T) {
	got := siteRootsDoctorChecks(checks.SiteRoots{Issues: []checks.SiteIssue{
		siteGap("/b", 1, "/etc/b1"), siteGap("/a", 9, "/etc/a9"), siteGap("/a", 2, "/etc/a2"), siteGap("/a", 2, "/etc/a2second"),
	}})
	var messages []string
	for _, c := range got[1:] {
		messages = append(messages, c.Message)
	}
	want := "/a:2: /etc/a2: refused site root\n/a:2: /etc/a2second: refused site root\n/a:9: /etc/a9: refused site root\n/b:1: /etc/b1: refused site root"
	if strings.Join(messages, "\n") != want {
		t.Fatalf("messages\n%s\nwant\n%s", strings.Join(messages, "\n"), want)
	}
}

// Absent directories cannot push a gap out of the list, and what is left
// out is counted.
func TestSiteRootsDoctorCapsIssues(t *testing.T) {
	var issues []checks.SiteIssue
	for i := range siteIssueCap + 7 {
		issues = append(issues, absentSite("/etc/nginx/a.conf", i+1, "/srv/gone"))
	}
	atCap := siteRootsDoctorChecks(checks.SiteRoots{Issues: issues[:siteIssueCap]})
	if len(atCap) != 1+siteIssueCap || strings.Contains(siteRows(atCap), "not listed") {
		t.Fatalf("a full list hides or miscounts problems:\n%s", siteRows(atCap))
	}
	issues = append(issues, siteGap("/etc/nginx/z.conf", 1, "/etc/x"))
	got := siteRootsDoctorChecks(checks.SiteRoots{Issues: issues})
	if len(got) != 1+siteIssueCap+1 || !strings.Contains(got[1].Message, "/etc/nginx/z.conf:1") {
		t.Fatalf("%d checks, want the summary, the gap, %d warnings and the remainder:\n%s", len(got), siteIssueCap-1, siteRows(got))
	}
	if last := got[len(got)-1]; last.Status != "warn" || !strings.Contains(last.Message, "problems not listed: 8, 0 of which leave discovery incomplete") {
		t.Fatalf("remainder = %+v", last)
	}
	for i := range siteIssueCap {
		issues = append(issues, siteGap("/etc/nginx/z.conf", i+2, "/etc/x"))
	}
	got = siteRootsDoctorChecks(checks.SiteRoots{Issues: issues})
	if last := got[len(got)-1]; last.Status != "warn" || !strings.Contains(last.Message, "problems not listed: 28, 1 of which leave discovery incomplete") {
		t.Fatalf("remainder = %+v", last)
	}
}

// Root paths and their sources carry raw tenant-chosen bytes.
func TestSiteRootsDoctorConditionalSites(t *testing.T) {
	cond := checks.SiteSource{File: "/etc/apache2/ssl\x1b.conf", Line: 7, Conditional: true}
	plain := checks.SiteSource{File: "/etc/apache2/a.conf", Line: 2}
	got := siteRootsDoctorChecks(checks.SiteRoots{Complete: true, Roots: []checks.SiteRoot{
		siteRoot("/srv/both", cond, plain),
		siteRoot("/srv/configured", cond, checks.SiteSource{Kind: "account_roots", Path: "/srv/configured"}),
		siteRoot("/srv/ssl\x1b[31m\u202e\xff", cond),
	}})
	if len(got) != 2 || got[0].Status != "ok" || got[1].Status != "warn" || got[1].Fix == "" {
		t.Fatalf("checks:\n%s", siteRows(got))
	}
	if m := got[1].Message; !strings.Contains(m, `/srv/ssl\x1b[31m\u202e\xff (/etc/apache2/ssl\x1b.conf:7)`) || strings.Contains(m, "scan-only") ||
		strings.Contains(m, "/srv/both") || strings.Contains(m, "/srv/configured") {
		t.Fatalf("message = %q", m)
	}

	var many []checks.SiteRoot
	for i := range 9 {
		many = append(many, siteRoot(fmt.Sprintf("/srv/s%d", i), cond))
	}
	got = siteRootsDoctorChecks(checks.SiteRoots{Complete: true, Roots: many})
	if len(got) != 2 || !strings.Contains(got[1].Message, "conditional configuration: 9") || !strings.Contains(got[1].Message, "and 4 more") {
		t.Fatalf("checks:\n%s", siteRows(got))
	}
}

// The row claims only what the declaration does not authorize: file actions
// in /home work without account_roots, and automatic responses ignore
// discovery everywhere.
func TestSiteRootsDoctorConditionalAdvice(t *testing.T) {
	cond := checks.SiteSource{File: "/etc/apache2/a.conf", Line: 7, Conditional: true}
	for _, tc := range []struct {
		name    string
		paths   []string
		outside bool
	}{
		{"under home", []string{"/home/alice/public_html"}, false},
		{"outside home", []string{"/srv/a"}, true},
		{"both", []string{"/home/alice/public_html", "/srv/a"}, true},
		{"further partition", []string{"/home2/alice/public_html"}, true},
		{"home prefix", []string{"/homestead/a"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var roots []checks.SiteRoot
			for _, path := range tc.paths {
				roots = append(roots, siteRoot(path, cond))
			}
			got := siteRootsDoctorChecks(checks.SiteRoots{Complete: true, Roots: roots})
			if len(got) != 2 || got[1].Status != "warn" {
				t.Fatalf("checks:\n%s", siteRows(got))
			}
			row := got[1]
			if strings.Contains(row.Message, "scan-only") || !strings.Contains(row.Message, "real-time monitoring and automatic responses are unchanged") {
				t.Errorf("message = %q, want coverage and responses unchanged", row.Message)
			}
			if strings.Contains(row.Message, "does not authorize manual cleanup or restore outside /home") != tc.outside {
				t.Errorf("message = %q, want the manual limit %t", row.Message, tc.outside)
			}
			if strings.Contains(row.Fix, "account_roots") != tc.outside || strings.Contains(row.Fix, "no action is needed") == tc.outside {
				t.Errorf("fix = %q, want account_roots %t", row.Fix, tc.outside)
			}
		})
	}
}

func buildSiteReport(cfg *config.Config) (report DoctorReport, sites []DoctorCheck) {
	report = buildDoctorReport(func() (*config.Config, error) { return cfg, nil }, func() ([]byte, error) { return nil, errors.New("daemon down") }, integrityOK)
	for _, c := range report.Checks {
		if strings.HasPrefix(c.Name, "web server site") {
			sites = append(sites, c)
		}
	}
	return report, sites
}

// setDoctorPanel installs panel through the override step of the report, so
// a panel check made before that step would see the test host.
func setDoctorPanel(t *testing.T, panel platform.Panel) {
	t.Helper()
	prev := doctorPlatformOverrides
	platform.ResetForTest()
	t.Cleanup(func() {
		doctorPlatformOverrides = prev
		platform.ResetForTest()
	})
	doctorPlatformOverrides = func(*config.Config) bool { return platform.SetOverrides(platform.Overrides{Panel: &panel}) }
}

func TestDoctorSiteRootsSkipsPanels(t *testing.T) {
	for _, panel := range []platform.Panel{platform.PanelCPanel, platform.PanelPlesk, platform.PanelDA} {
		setDoctorPanel(t, panel)
		if _, sites := buildSiteReport(validDoctorConfig()); len(sites) != 0 {
			t.Errorf("%s: site checks on a panel host:\n%s", panel, siteRows(sites))
		}
	}
	setDoctorPanel(t, platform.PanelNone)
	if _, sites := buildSiteReport(validDoctorConfig()); len(sites) != 1 || sites[0].Status != "warn" {
		t.Errorf("plain host without a server:\n%s", siteRows(sites))
	}
}

// Human and JSON output carry the same checks and exit status.
func TestDoctorSiteRootsOutputAndExit(t *testing.T) {
	snaps := map[string]checks.SiteRoots{
		"ok": {Roots: []checks.SiteRoot{siteRoot("/srv/a")}, Complete: true},
		// Discovery gaps alone never fail the report: a deploy script that
		// runs doctor would roll the upgrade back.
		"warn": {Issues: []checks.SiteIssue{
			siteGap("/etc/nginx/a.conf", 4, `/etc/x\x1b`),
			{Reason: "native LiteSpeed configuration is not read yet", Remedy: "list the sites"},
			{Reason: "nginx service state is unknown", Remedy: "check systemctl"},
		}},
	}
	report := func(name string) DoctorReport {
		rows := siteRootsDoctorChecks(snaps[name])
		return DoctorReport{Checks: rows, OverallStatus: collapseDoctor(rows)}
	}
	if mode := os.Getenv("CSM_TEST_DOCTOR_SITES"); mode != "" {
		name, format, _ := strings.Cut(mode, ",")
		emitDoctor(report(name), format == "json")
		os.Exit(0)
	}
	for name := range snaps {
		want := report(name)
		if want.OverallStatus != name {
			t.Errorf("%s: overall %q", name, want.OverallStatus)
		}
		for _, format := range []string{"human", "json"} {
			cmd := exec.Command(os.Args[0], "-test.run=^TestDoctorSiteRootsOutputAndExit$")
			cmd.Env = append(os.Environ(), "CSM_TEST_DOCTOR_SITES="+name+","+format)
			out, err := cmd.Output()
			if err != nil {
				t.Errorf("%s %s: exit %v, want 0", name, format, err)
			}
			if format == "human" {
				if string(out) != want.Human() {
					t.Errorf("%s human output:\n%s\nwant\n%s", name, out, want.Human())
				}
				continue
			}
			var got DoctorReport
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatalf("%s: %v: %s", name, err, out)
			}
			if got.OverallStatus != want.OverallStatus || siteRows(got.Checks) != siteRows(want.Checks) {
				t.Errorf("%s json checks:\n%s\nwant\n%s", name, siteRows(got.Checks), siteRows(want.Checks))
			}
		}
	}
}

func TestDoctorSiteNamesEscapedOnce(t *testing.T) {
	cond := checks.SiteSource{File: "/a\u2029.conf", Line: 5, Conditional: true, Links: []string{"/link\x1b"}}
	rows := siteRootsDoctorChecks(checks.SiteRoots{
		Roots:  []checks.SiteRoot{siteRoot("/srv/\u2028\xff\\x1b", cond)},
		Issues: []checks.SiteIssue{siteGap("/a.conf", 6, `/srv/b\x1b`)},
	})
	report := DoctorReport{Checks: rows, OverallStatus: collapseDoctor(rows)}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var decoded DoctorReport
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{report.Human(), siteRows(decoded.Checks)} {
		if !strings.Contains(out, `/srv/\u2028\xff\\x1b (/a\u2029.conf:5)`) || !strings.Contains(out, `/srv/b\x1b: refused`) || strings.ContainsAny(out, "\u2028\u2029\x1b") {
			t.Errorf("unsafe or double-escaped site name in %q", out)
		}
	}
}
