package checks

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
)

const (
	elementorUnknown = `[{"elements":[{"widgetType":"html","settings":{"html":"<script src=\"https:\/\/cdn.example.net\/widget.js\"><\/script>"}}]}]`
	elementorLocal   = `[{"settings":{"html":"<script>const size = 8;<\/script><script src=\"\/theme.js\"><\/script><script src=\"https:\/\/shop.example.org\/theme.js\"><\/script>"}}]`
	elementorKnown   = `[{"settings":{"html":"<script src=\"https:\/\/www.googletagmanager.com\/tag.js\"><\/script>"}}]`
)

// The driver escapes backslashes again when it formats a result row.
func elementorRow(meta, post int, data string) string {
	return fmt.Sprintf("%d\t%d\t%s", meta, post, strings.ReplaceAll(data, `\`, `\\`))
}

func scanElementorPosts(t *testing.T, creds wpDBCreds) ([]alert.Finding, bool) {
	t.Helper()
	ctx, incomplete := withIncompleteCheckCollector(t.Context())
	creds.dbName, creds.queryCtx = "alice_wp", ctx
	found := checkWPPosts("alice", creds, "wp_7_")
	return found, incomplete.contains("db_content")
}

func TestElementorPublishedPageScripts(t *testing.T) {
	withSiteQuery(t, func(db, query string, _ ...any) ([]string, error) {
		if db != "alice_wp" {
			t.Fatal("wrong site database")
		}
		switch {
		case strings.Contains(query, "wp_7_postmeta"):
			if strings.Contains(query, "meta_id > 98") {
				return nil, nil
			}
			return []string{
				elementorRow(91, 10, elementorKnown),
				elementorRow(92, 11, elementorLocal),
				elementorRow(93, 12, elementorUnknown),
				elementorRow(94, 12, elementorUnknown),
				elementorRow(95, 13, `[{"settings":{"editor":"\u003cscript src='\/\/cdn.example.com\/widget.js'\u003e\u003c\/script\u003e"}}]`),
				elementorRow(96, 14, `[{"settings":{"html":"<script>String.fromCharCode(38)<\/script>"}}]`),
				elementorRow(97, 15, `[{"settings":{"html":"base64\u005fdecode"}}]`),
				elementorRow(98, 16, `[{"settings":{"html":"String.fromCharCode(65)"}}]`),
			}, nil
		case strings.Contains(query, "wp_7_options"):
			return []string{"https://shop.example.org"}, nil
		}
		return nil, nil
	})
	found, incomplete := scanElementorPosts(t, wpDBCreds{})
	if incomplete || len(found) != 3 {
		t.Fatalf("got %d findings, incomplete=%t", len(found), incomplete)
	}
	want := map[string]string{"<script": "12, 13", "base64_decode": "15", "String.fromCharCode": "16"}
	for _, f := range found {
		pattern := detailField(f.Details, "Pattern")
		if f.Check != "db_post_injection" || !strings.Contains(f.Message, "Elementor") ||
			detailField(f.Details, "Table prefix") != "wp_7_" || detailField(f.Details, "Source") != "_elementor_data" ||
			want[pattern] == "" || detailField(f.Details, "Affected post IDs") != want[pattern] {
			t.Errorf("unexpected finding %q %q", f.Message, f.Details)
		}
		delete(want, pattern)
	}
	cfg := &config.Config{}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.CleanDatabase = true, true
	cfg.AutoResponse.DryRun = new(false)
	if actions := AutoRespondDBMalware(cfg, found); len(actions) != 0 {
		t.Errorf("page review triggered %d automatic actions", len(actions))
	}
}

func TestElementorRecheckUsesPageData(t *testing.T) {
	withWPVerifyMultisiteDiscovery(t, "alice", "alice_wp", "wp_")
	rows := []string{elementorRow(100, 7, elementorUnknown)}
	var queryError error
	withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
		if strings.Contains(query, "wp_7_postmeta") {
			return rows, queryError
		}
		return nil, nil
	})
	found, incomplete := scanElementorPosts(t, wpDBCreds{})
	if incomplete || len(found) != 1 {
		t.Fatalf("got %d findings, incomplete=%t", len(found), incomplete)
	}
	f := found[0]
	check := func(checked, resolved bool) {
		t.Helper()
		result := verifyDBPostInjection(f.Message, f.Details)
		if result.Checked != checked || result.Resolved != resolved {
			t.Errorf("re-check = %+v, want checked=%t, resolved=%t", result, checked, resolved)
		}
	}
	// The sampled post is clean but another one still loads the script.
	rows = []string{elementorRow(101, 19, elementorUnknown)}
	check(true, false)
	rows = []string{elementorRow(101, 19, `[{"settings":`)}
	check(false, false)
	rows, queryError = nil, errors.New("unavailable")
	check(false, false)
	rows, queryError = []string{elementorRow(101, 19, elementorKnown)}, nil
	check(true, true)
}

func TestElementorUnreadRowKeepsCoverageIncomplete(t *testing.T) {
	for name, broken := range map[string]string{
		"bad JSON":         elementorRow(1, 21, `[{"html":"base64_decode"}`),
		"trailing JSON":    elementorRow(1, 21, elementorUnknown+"[]"),
		"wrong shape":      elementorRow(1, 21, `"hello"`),
		"deep nesting":     elementorRow(1, 21, strings.Repeat("[", 1024)+strings.Repeat("]", 1024)),
		"invalid text":     elementorRow(1, 21, "[\"\xff\"]"),
		"oversized":        elementorRow(1, 21, `["`+strings.Repeat("a", 4<<20)+`"]`),
		"absent":           "1\t21\tNULL",
		"missing column":   "1\t21",
		"missing row":      "",
		"invalid ID":       "1\tabc\t[]",
		"duplicate cursor": elementorRow(2, 21, `[]`),
	} {
		t.Run(name, func(t *testing.T) {
			withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
				if strings.Contains(query, "wp_7_postmeta") {
					return []string{broken, elementorRow(2, 22, elementorUnknown)}, nil
				}
				return nil, nil
			})
			found, incomplete := scanElementorPosts(t, wpDBCreds{})
			if !incomplete {
				t.Error("unread page authorized a clean scan")
			}
			if name == "duplicate cursor" {
				if len(found) != 0 {
					t.Errorf("repeated metadata ID supplied a new finding: %v", found)
				}
			} else if len(found) != 1 || detailField(found[0].Details, "Affected post IDs") != "22" {
				t.Errorf("a bad row hid a readable page or produced its own finding: %v", found)
			}
		})
	}
}

func TestElementorPageBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		setRowPageBudget(t, 2*time.Second)
		var pages int
		mysqlclient.SetPerAccountQueryForTest(func(ctx context.Context, _ mysqlclient.Creds, query string, _ ...any) ([]string, error) {
			if !strings.Contains(query, "wp_7_postmeta") {
				return nil, nil
			}
			pages++
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > time.Second {
				t.Fatal("page read can outlive the site's remaining time")
			}
			if pages == 1 {
				rows := []string{elementorRow(7, 42, elementorUnknown)}
				for i := 1; i < 8; i++ {
					rows = append(rows, elementorRow(7+i, 27, elementorKnown))
				}
				return rows, nil
			}
			if pages != 2 || !strings.Contains(query, "meta_id > 14") {
				t.Fatal("page did not continue from its last metadata ID")
			}
			<-ctx.Done()
			return nil, ctx.Err()
		})
		t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
		st := &dbQueryState{rowTime: time.Second}
		found, incomplete := scanElementorPosts(t, wpDBCreds{queryState: st})
		if pages != 2 || !incomplete || len(found) != 1 || detailField(found[0].Details, "Affected post IDs") != "42" {
			t.Errorf("read %d pages, incomplete=%t, findings=%v", pages, incomplete, found)
		}
	})
}

func TestElementorAndPostBodyFindingsStayDistinct(t *testing.T) {
	withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
		switch {
		case strings.Contains(query, "wp_7_postmeta"):
			return []string{elementorRow(7, 12, elementorUnknown)}, nil
		case strings.Contains(query, "AS pattern_index"):
			return []string{"0\t12\t" + injectedScriptRow + "\t"}, nil
		}
		return nil, nil
	})
	found, incomplete := scanElementorPosts(t, wpDBCreds{})
	if incomplete || len(found) != 2 || found[0].Key() == found[1].Key() {
		t.Errorf("one source hid the other: %v, incomplete=%t", found, incomplete)
	}
}

func TestElementorIncompleteScanKeepsPreviousFindings(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice_wp"),
	}, nil)
	rows := []string{elementorRow(7, 42, elementorUnknown)}
	withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
		if strings.Contains(query, "wp_postmeta") {
			return rows, nil
		}
		return databaseCoverageHealthyRows(query), nil
	})
	st := newCrontabTestStore(t)
	run := func() []alert.Finding {
		ctx, gaps := WithCoverageGaps(t.Context())
		found, purge := runParallelWithContext(ctx, &config.Config{}, nil, []namedCheck{{"db_content", CheckDatabaseContent}}, "test", true)
		StoreLatestScanFindingsWithCoverage(st, purge, found, gaps.Snapshot())
		return st.LatestFindings()
	}
	first := run()
	if len(first) != 1 || first[0].Check != "db_post_injection" || first[0].TenantID != "alice" {
		t.Fatalf("unexpected initial findings: %v", first)
	}
	rows = []string{elementorRow(7, 42, "NULL")}
	part := run()
	summary := databaseCoverageSummary(t, part)
	if !strings.Contains(summary.Details, "incomplete_content=1") || len(part) != 2 || !containsFindingCheck(part, "db_post_injection") {
		t.Errorf("incomplete scan lost an earlier finding: %v", part)
	}
	rows = nil
	if got := run(); len(got) != 0 {
		t.Errorf("clean scan retained %v", got)
	}
}

func TestElementorScriptHostSeverity(t *testing.T) {
	script := func(address string) string {
		return `[{"settings":{"html":"<script src=\"` + strings.ReplaceAll(address, "/", `\/`) + `\"><\/script>"}}]`
	}
	for name, tc := range map[string]struct {
		layouts []string
		want    []alert.Severity
	}{
		"booking widget":      {[]string{script("https://assets.widget.example/external.js")}, []alert.Severity{alert.Warning}},
		"subdomain":           {[]string{script("https://cdn.shop.example.org/a.js")}, []alert.Severity{alert.Warning}},
		"address host":        {[]string{script("https://192.0.2.7/a.js")}, []alert.Severity{alert.High}},
		"marker after widget": {[]string{script("https://assets.widget.example/a.js"), script("https://files.example.top/a.js")}, []alert.Severity{alert.High}},
		"both in one widget": {[]string{`[{"html":"<script src='https://assets.widget.example/a.js'></script><script src='https://192.0.2.7/a.js'></script>"}]`},
			[]alert.Severity{alert.High}},
		"www name":      {[]string{script("https://www.shop.example.org/a.js")}, nil},
		"current year":  {[]string{`[{"html":"<script>document.write(new Date().getFullYear())<\/script>"}]`}, nil},
		"plain text":    {[]string{`[{"html":"<script>document.write('Open today')<\/script>"}]`}, nil},
		"split tag":     {[]string{`[{"html":"<script>document.write('<scr'+'ipt src=//192.0.2.7/a.js></scr'+'ipt>')<\/script>"}]`}, []alert.Severity{alert.High}},
		"decoded write": {[]string{`[{"html":"<script>document.write(unescape('%3Cscript'))<\/script>"}]`}, []alert.Severity{alert.High}},
		"year and tag":  {[]string{`[{"html":"<script>document.write(new Date().getFullYear());document.write(x)<\/script>"}]`}, []alert.Severity{alert.High}},
		"other getter":  {[]string{`[{"html":"<script>document.write(new Date().getPayload())<\/script>"}]`}, []alert.Severity{alert.High}},
		"empty layout":  {[]string{"", " "}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
				switch {
				case strings.Contains(query, "wp_7_postmeta"):
					var rows []string
					for i, layout := range tc.layouts {
						rows = append(rows, elementorRow(i+1, i+20, layout))
					}
					return rows, nil
				case strings.Contains(query, "wp_7_options"):
					return []string{"https://shop.example.org"}, nil
				}
				return nil, nil
			})
			found, incomplete := scanElementorPosts(t, wpDBCreds{})
			var got []alert.Severity
			for _, f := range found {
				got = append(got, f.Severity)
			}
			if incomplete || !slices.Equal(got, tc.want) {
				t.Errorf("severities = %v, incomplete=%t, want %v", got, incomplete, tc.want)
			}
		})
	}
}

func TestElementorSeverityUsesConfirmedPages(t *testing.T) {
	const marked = `[{"html":"<script src='https://192.0.2.7/a.js'></script>"}]`
	for name, tc := range map[string]struct {
		db         string
		layouts    []string
		severity   alert.Severity
		posts      string
		incomplete bool
	}{
		"discarded marker":      {"alice_wp", []string{marked + "[]", elementorUnknown}, alert.Warning, "2", true},
		"marker outside sample": {"alice_wp", []string{elementorUnknown, elementorUnknown, elementorUnknown, elementorUnknown, elementorUnknown, marked}, alert.High, "1, 2, 3, 4, 6", false},
		"ordinary widget":       {"alice_wp\nPattern: other", []string{elementorUnknown}, alert.Warning, "1", false},
		"other evidence":        {"alice_wp\nPattern: <script", []string{`[{"html":"base64_decode"}]`}, alert.High, "1", false},
	} {
		t.Run(name, func(t *testing.T) {
			withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
				if !strings.Contains(query, "wp_7_postmeta") {
					return nil, nil
				}
				var rows []string
				for i, layout := range tc.layouts {
					rows = append(rows, elementorRow(i+1, i+1, layout))
				}
				return rows, nil
			})
			ctx, gaps := withIncompleteCheckCollector(t.Context())
			got := checkWPPosts("alice", wpDBCreds{dbName: tc.db, queryCtx: ctx}, "wp_7_")
			if len(got) != 1 || got[0].Severity != tc.severity || detailField(got[0].Details, "Affected post IDs") != tc.posts ||
				gaps.contains("db_content") != tc.incomplete {
				t.Errorf("findings = %v, incomplete = %t, want %v on posts %s, incomplete = %t", got, gaps.contains("db_content"), tc.severity, tc.posts, tc.incomplete)
			}
		})
	}
}
