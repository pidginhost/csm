package checks

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/store"
)

const (
	harmlessScriptRow = `<script src="https://www.googletagmanager.com/gtm.js"></script>`
	injectedScriptRow = `<script src="https://203.0.113.9/x.js"></script>`
)

// wpRowsServer answers the row lookups of one blog the way MySQL does: in ID
// order, after the cursor, at most one page.
type wpRowsServer struct {
	posts, options []string
	queries        int
}

var (
	pagePattern = regexp.MustCompile(`SELECT (\d+) AS pattern_index`)
	pageCursor  = regexp.MustCompile(`(?:ID|option_id) > (\d+)`)
)

func (s *wpRowsServer) serve(t *testing.T) {
	t.Helper()
	previous := runMySQLQuery
	t.Cleanup(func() { runMySQLQuery = previous })
	runMySQLQuery = func(_ wpDBCreds, q string) []string {
		after := 0
		if m := pageCursor.FindStringSubmatch(q); m != nil {
			after, _ = strconv.Atoi(m[1])
		}
		var out []string
		page := func(all []string, contains string, row func(id int, value string) string) {
			sent := 0
			for i, value := range all {
				if id := i + 1; id > after && strings.Contains(value, contains) && sent < 20 {
					out = append(out, row(id, value))
					sent++
				}
			}
		}
		switch {
		case strings.Contains(q, "AS pattern_index"):
			s.queries++
			for _, m := range pagePattern.FindAllStringSubmatch(q, -1) {
				index, _ := strconv.Atoi(m[1])
				page(s.posts, dbMalwarePatterns[index].pattern, func(id int, value string) string {
					return fmt.Sprintf("%d\t%d\t%s\t", index, id, value)
				})
			}
		case strings.Contains(q, "option_value LIKE '%<script%src%'"):
			s.queries++
			page(s.options, "<script src", func(id int, value string) string {
				return fmt.Sprintf("widget_%d\t%s\t%d", id, value, id)
			})
		case strings.Contains(q, "option_value LIKE '%<svg%<script%href%'"):
			s.queries++
			page(s.options, "<svg", func(id int, value string) string {
				return fmt.Sprintf("widget_%d\t%s\t%d", id, value, id)
			})
		}
		return out
	}
}

func scanWPRows(t *testing.T, creds wpDBCreds) (posts, options []string, incomplete bool) {
	t.Helper()
	ctx, collector := withIncompleteCheckCollector(t.Context())
	creds.dbName, creds.queryCtx = "alice_wp", ctx
	for _, f := range checkWPPosts("alice", creds, "wp_") {
		posts = append(posts, f.Check+" "+detailField(f.Details, "Affected post IDs"))
	}
	for _, f := range checkWPOptions("alice", creds, "wp_") {
		options = append(options, f.Check+" "+detailField(f.Details, "Option"))
	}
	return posts, options, collector.contains("db_content")
}

func TestHarmlessRowsDoNotHideAnInjectedScript(t *testing.T) {
	withFreshStore(t)
	for _, harmless := range []int{0, 19, 20, 21, 205} {
		rows := append(slices.Repeat([]string{harmlessScriptRow}, harmless), injectedScriptRow)
		server := &wpRowsServer{posts: rows, options: rows}
		server.serve(t)
		posts, options, incomplete := scanWPRows(t, wpDBCreds{})
		if want := []string{fmt.Sprintf("db_post_injection %d", harmless+1)}; !slices.Equal(posts, want) {
			t.Errorf("%d harmless rows: posts %q, want %q", harmless, posts, want)
		}
		if want := []string{fmt.Sprintf("db_options_injection widget_%d", harmless+1)}; !slices.Equal(options, want) {
			t.Errorf("%d harmless rows: options %q, want %q", harmless, options, want)
		}
		if incomplete {
			t.Errorf("%d harmless rows: complete scan reported as incomplete", harmless)
		}
	}
}

func TestSVGScriptBehindHarmlessOnesIsReported(t *testing.T) {
	withFreshStore(t)
	server := &wpRowsServer{options: append(slices.Repeat([]string{`<svg><script href="/local.js"/></svg>`}, 25),
		`<svg><script href="https://203.0.113.9/x.js"/></svg>`)}
	server.serve(t)
	if _, options, incomplete := scanWPRows(t, wpDBCreds{}); !slices.Equal(options, []string{"db_options_injection widget_26"}) || incomplete {
		t.Errorf("options %q, incomplete=%t", options, incomplete)
	}
}

func setRowPageBudget(t *testing.T, budget time.Duration) {
	t.Helper()
	previous := dbRowPageBudget
	dbRowPageBudget = budget
	t.Cleanup(func() { dbRowPageBudget = previous })
}

func TestRowPagingStopsAtTheSiteBudget(t *testing.T) {
	withFreshStore(t)
	setRowPageBudget(t, 0)
	for _, value := range []string{harmlessScriptRow, "String.fromCharCode(10)"} {
		server := &wpRowsServer{posts: slices.Repeat([]string{value}, 500), options: slices.Repeat([]string{value}, 500)}
		server.serve(t)
		if _, _, incomplete := scanWPRows(t, wpDBCreds{}); !incomplete {
			t.Errorf("%q: unread rows reported as a complete scan", value)
		}
		if server.queries > 4 {
			t.Errorf("%q: %d queries after the budget was spent", value, server.queries)
		}
	}
}

// A site picks its own server, which can promise more rows forever.
func TestEndlessRowsDoNotHoldTheScan(t *testing.T) {
	withFreshStore(t)
	setRowPageBudget(t, 50*time.Millisecond)
	previous := runMySQLQuery
	t.Cleanup(func() { runMySQLQuery = previous })
	id := 0
	runMySQLQuery = func(creds wpDBCreds, q string) []string {
		if creds.queryCtx.Err() != nil {
			t.Fatal("paging ended only with the check itself")
		}
		index, options := fromCharCodePatternIndex(t), strings.Contains(q, "option_value LIKE '%<script%src%'")
		if !options && !strings.Contains(q, "AS pattern_index") {
			return nil
		}
		var out []string
		for range 20 {
			id++
			if options {
				out = append(out, fmt.Sprintf("widget_%d\t%s\t%d", id, harmlessScriptRow, id))
			} else {
				out = append(out, fmt.Sprintf("%d\t%d\tString.fromCharCode(10)\t", index, id))
			}
		}
		return out
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	ctx, collector := withIncompleteCheckCollector(ctx)
	creds := wpDBCreds{dbName: "alice_wp", queryCtx: ctx}
	checkWPPosts("alice", creds, "wp_")
	checkWPOptions("alice", creds, "wp_")
	if !collector.contains("db_content") {
		t.Error("endless rows reported as a complete scan")
	}
}

func TestFloodOfInjectedOptionsIsBounded(t *testing.T) {
	withFreshStore(t)
	server := &wpRowsServer{options: slices.Repeat([]string{injectedScriptRow}, 5000)}
	server.serve(t)
	_, options, incomplete := scanWPRows(t, wpDBCreds{})
	if len(options) < 20 || len(options) > maxOptionScriptFindings+wpMalwarePageSize || !incomplete {
		t.Errorf("%d findings, incomplete=%t", len(options), incomplete)
	}
}

// Earlier releases stopped at the first page, so their inventory lacks the
// hosts behind it. Those are not new.
func TestHostsBehindTheFirstPageAreNotNewAfterAnUpgrade(t *testing.T) {
	host := func(name string) string { return `<script src="https://` + name + `.example.com/a.js"></script>` }
	rows := append(slices.Repeat([]string{harmlessScriptRow}, 20), host("old"))
	server := &wpRowsServer{options: rows}
	server.serve(t)
	site := dbContentDedupKey("alice", wpDBCreds{dbName: "alice_wp"}, "wp_")
	useEarlierScriptInventory(t, site)

	if _, options, _ := scanWPRows(t, wpDBCreds{}); len(options) != 0 {
		t.Errorf("first scan after the upgrade: %q", options)
	}
	server.options = append(server.options, host("later"))
	want := []string{"db_options_new_external_script widget_22"}
	if _, options, _ := scanWPRows(t, wpDBCreds{}); !slices.Equal(options, want) {
		t.Errorf("new host behind the first page: %q, want %q", options, want)
	}
	if _, options, _ := scanWPRows(t, wpDBCreds{}); len(options) != 0 {
		t.Errorf("unchanged site: %q", options)
	}
}

func TestBaselineRecordsHostsBehindTheFirstPage(t *testing.T) {
	withFreshStore(t)
	db := store.Global()
	server := &wpRowsServer{options: append(slices.Repeat([]string{harmlessScriptRow}, 20), `<script src="https://old.example.com/a.js"></script>`)}
	server.serve(t)
	batch := store.NewBaselineBatch(db)
	checkWPOptions("alice", wpDBCreds{dbName: "alice_wp", queryCtx: context.WithValue(t.Context(), baselineBatchKey{}, batch)}, "wp_")
	if err := batch.Commit(func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, options, _ := scanWPRows(t, wpDBCreds{}); len(options) != 0 {
		t.Errorf("host from the baseline reported as new: %q", options)
	}
	server.options = append(server.options, `<script src="https://new.example.com/a.js"></script>`)
	if _, options, _ := scanWPRows(t, wpDBCreds{}); !slices.Equal(options, []string{"db_options_new_external_script widget_22"}) {
		t.Errorf("new host: %q", options)
	}
}
