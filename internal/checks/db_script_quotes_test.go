package checks

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/store"
	bolt "go.etcd.io/bbolt"
)

// storedLoaders are script tags as page builders and block themes store them:
// inside JSON, in JSON inside JSON, and as an SVG script, which loads href.
var storedLoaders = map[string]string{
	"unfinished tag behind it":     `{"html":"<script\nsrc=\"https:\/\/loader.example.tk\/a.js\"><\/script><script","b":"c"}`,
	"unfinished tag behind an SVG": `{"html":"<svg><script\nhref='https:\/\/loader.example.tk\/a.js'><\/script><script","b":"c"}`,
	"tag that never ends":          `{"html":"<script\nsrc=\"https:\/\/loader.example.tk\/a.js\" async"}`,
	"line break, single quotes":    `{"html":"<script\nsrc='https:\/\/loader.example.tk\/a.js'><\/script>"}`,
	"escaped quotes and slashes":   `{"html":"<script src=\"https:\/\/loader.example.tk\/a.js\"><\/script>"}`,
	"escaped quotes only":          `{"html":"<script src=\"https://loader.example.tk/a.js\"></script>"}`,
	"escaped single quotes":        `s='<script src=\'https://loader.example.tk/a.js\'></script>'`,
	"nested JSON":                  `{"a":"{\"html\":\"<script src=\\\"https:\\\/\\\/loader.example.tk\\\/a.js\\\"><\\\/script>\"}"}`,
	"line break in the tag":        `{"html":"<script\n\tasync\n\tsrc=\"https:\/\/loader.example.tk\/a.js\"><\/script>"}`,
	"escaped path in quotes":       `{"html":"<script src=\"\/loader.example.tk\/a.js\"><\/script>"}`,
	"line break inside scheme":     `{"html":"<script src=\"ht\ntps:\/\/loader.example.tk\/a.js\"><\/script>"}`,
	"tab inside host":              `{"html":"<script src=\"https:\/\/load\ter.example.tk\/a.js\"><\/script>"}`,
	"escaped tag separator":        `<script\/src=\"https&#58;\/\/loader.example.tk\/a.js\"><\/script>`,
	"bracket in a value":           `{"html":"<script data-x=\"a>b\" src=\"https:\/\/loader.example.tk\/a.js\"><\/script>"}`,
	"entity in the address":        `{"html":"<script src=\"https&#58;\/\/loader.example.tk\/a.js\"><\/script>"}`,
	"trusted data-src beside it":   `{"html":"<script src=\"https:\/\/loader.example.tk\/a.js\" data-src=\"https:\/\/www.google.com\/a.js\"><\/script>"}`,
	"SVG href":                     `<svg><script href="` + loader + `"></script></svg>`,
	"SVG xlink:href":               `<svg><script xlink:href='` + loader + `'/></svg>`,
	"SVG unquoted href":            `<svg><script href=` + loader + `></script></svg>`,
	"SVG href after a value":       `<svg><script type="a"href="` + loader + `"></script></svg>`,
	"escaped SVG href":             `{"html":"<svg><script\nxlink:href=\"https:\/\/loader.example.tk\/a.js\"><\/script><\/svg>"}`,
}

func TestStoredLoadersAreFound(t *testing.T) {
	for name, content := range storedLoaders {
		t.Run(name, func(t *testing.T) {
			// Reserializing a value can double its backslashes.
			for form, value := range map[string]string{"stored": content, "batch output": batchEscape(content)} {
				if got := extractMaliciousScriptURL(value); !strings.Contains(got, "loader.example.tk") {
					t.Errorf("%s: found %q", form, got)
				}
				if !hasMaliciousExternalScriptInPost(value) {
					t.Errorf("%s: not found in a post", form)
				}
			}
		})
	}
}

// An escaped slash starts a path in stored text, but a browser that gets it
// as it is loads from the host behind it.
func TestEscapedSlashBeforeAHost(t *testing.T) {
	for address, want := range map[string]bool{
		`\/loader.example.tk/a.js`:    true,
		`\/loader.example.tk\/a.js`:   true,
		`\/\/loader.example.tk\/a.js`: true,
		`\/3405803785/a.js`:           true,
		`\/0xcb007109\/a.js`:          true,
		`\/loader.example%2etk\/a`:    true,
		`\/loader.example。tk\/a.js`:   true,
		`\/2026\/a.js`:                false,
		`\/20261226\/a.js`:            false,
		`\/wp-content\/a.js?u=\/x`:    false,
		`\/203.0.113.9\/a.js`:         true,
		`\/[2001:db8::1]\/a.js`:       true,
		`\/example.workers.dev\/a.js`: true,
		`\/wp-content\/a.js`:          false,
		`\/dev\/a.js`:                 false,
		`\/jquery.min.js`:             false,
	} {
		if got := scriptSrcURLs(`<script src="` + address + `"></script>`); (len(got) > 0) != want {
			t.Errorf("%s: found %q", address, got)
		}
	}
}

func batchEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`, "\t", `\t`, "\r", `\r`).Replace(s)
}

func TestStoredMarkupThatLoadsNothing(t *testing.T) {
	for _, content := range []string{
		`{"html":"<script src=\"https:\/\/www.google.com\/a.js\"><\/script>"}`,
		`{"html":"<script>var a = \"https:\/\/loader.example.tk\/a.js\";<\/script>"}`,
		`<script data-href="` + loader + `">var x = 1</script>`,
		`<script src\t="` + loader + `"></script>`,
		`<script>var x = 1</script><a href="` + loader + `">link</a>`,
		`{"html":"<script async>x()<\/script><link href=\"https:\/\/loader.example.tk\/a.css\">"}`,
		`<svg><a href="` + loader + `"><path d="M0 0"/></a></svg>`,
	} {
		if got := scriptSrcURLs(content); extractMaliciousScriptURL(content) != "" {
			t.Errorf("%s: found %q", content, got)
		}
	}
}

func TestStoredLoadersAreLeftForReview(t *testing.T) {
	for name, content := range storedLoaders {
		if !strings.Contains(content, `\`) {
			continue
		}
		if got := removeMaliciousScripts(content); got != content {
			t.Errorf("%s: rewrote escaped markup to %q", name, got)
		}
		if _, refusal := cleanOptionValue("widget_text", content); refusal == "" {
			t.Errorf("%s: claimed a clean", name)
		}
		// Removing the plain copy must not hide the escaped one.
		if _, refusal := cleanOptionValue("widget_text", content+`<script src="`+loader+`"></script>`); refusal == "" {
			t.Errorf("%s: claimed a clean with the escaped loader still there", name)
		}
	}
	if got := removeMaliciousScripts(`<svg><script href="` + loader + `"></script></svg>`); got != "<svg></svg>" {
		t.Errorf("SVG loader: %q", got)
	}
}

func TestCleanupPreservesEscapedOptionBytes(t *testing.T) {
	value := " \t" + `{"html":"<script src=\"https:\/\/cdn.example.com\/a.js\"><\/script>"}` + "\n"
	if got := removeMaliciousScripts(value); got != value {
		t.Errorf("changed an escaped option to %q", got)
	}
	if got, refusal := cleanOptionValue("widget_text", value+`<script src="`+loader+`"></script>`); got != value || refusal != "" {
		t.Errorf("plain loader cleanup returned %q, refusal %q", got, refusal)
	}
}

// Escaped quotes around an ordinary address must not read as a host name, in
// the scan or in the re-check of an earlier finding.
func TestOrdinaryStoredScriptsAreNotMalicious(t *testing.T) {
	for _, content := range []string{
		`{"html":"<script src=\"https:\/\/www.google.com\/a.js\"><\/script>"}`,
		`{"html":"<script src=\"https://cdn.example.com/a.js\"></script>"}`,
		`{"html":"<script src=\"js/a.js\"></script>"}`,
		`{"html":"<script src=\"\/wp-includes\/js\/jquery.js\"><\/script>"}`,
		`{"html":"<script src='\/wp-includes\/js\/jquery.js'><\/script>"}`,
		`{"html":"<script src='\/app.min.js'><\/script>"}`,
		`{"html":"<script src=\/wp-content\/a.js><\/script>"}`,
		`{"a":"{\"html\":\"<script src=\\\"https:\\\/\\\/www.google.com\\\/a.js\\\"><\\\/script>\"}"}`,
		`{"html":"<svg><script href=\"https:\/\/cdn.example.com\/a.js\"><\/script><\/svg>"}`,
	} {
		if got := extractMaliciousScriptURL(content); got != "" || hasMaliciousExternalScriptInPost(content) {
			t.Errorf("%s: found %q", content, got)
		}
		rows := []string{content}
		if got := optionScan(t, &rows)(); len(got) != 0 {
			t.Errorf("%s: scan reports %q", content, got)
		}
		if optionValueStillMalicious("widget_text", mysqlclient.BatchUnescape(batchEscape(content))) {
			t.Errorf("%s: the re-check keeps the finding", content)
		}
	}
}

// optionScan answers the two script lookups with the rows a server would.
func optionScan(t *testing.T, rows *[]string) func() []string {
	t.Helper()
	withFreshStore(t)
	previous := runMySQLQuery
	runMySQLQuery = func(_ wpDBCreds, q string) []string {
		var got []string
		for _, row := range *rows {
			src := strings.Contains(row, "<script") && strings.Contains(row, "src")
			switch {
			case strings.Contains(q, "option_value LIKE '%<script%src%'") && src,
				strings.Contains(q, "option_value LIKE '%<svg%<script%href%'") && !src && strings.Contains(row, "<svg") && strings.Contains(row, "href"):
				got = append(got, "widget_text\t"+batchEscape(row))
			}
		}
		return got
	}
	t.Cleanup(func() { runMySQLQuery = previous })
	return func() []string {
		var got []string
		for _, f := range checkWPOptions("alice", wpDBCreds{dbName: "alice_wp"}, "wp_") {
			host := detailField(f.Details, "Script host")
			if host == "" {
				host = detailField(f.Details, "Malicious URL")
			}
			got = append(got, f.Check+" "+host)
		}
		return got
	}
}

func TestOptionScanReportsStoredLoaders(t *testing.T) {
	for name, content := range storedLoaders {
		rows := []string{content}
		got := optionScan(t, &rows)()
		if len(got) != 1 || !strings.HasPrefix(got[0], "db_options_injection ") || !strings.Contains(got[0], "loader.example.tk") {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// useEarlierScriptInventory leaves the store as earlier releases did: the
// site's first scan is complete and nothing says stored markup was read.
func useEarlierScriptInventory(t *testing.T, site string) {
	t.Helper()
	dir := t.TempDir()
	raw, err := bolt.Open(filepath.Join(dir, "csm.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = raw.Update(func(tx *bolt.Tx) error {
		b, createErr := tx.CreateBucketIfNotExists([]byte("db:external_scripts"))
		if createErr != nil {
			return createErr
		}
		return b.Put([]byte(site+"|"), []byte("2026-12-01T00:00:00Z"))
	}); err != nil {
		t.Fatal(err)
	}
	if err = raw.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	previous := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() { _ = db.Close(); store.SetGlobal(previous) })
}

// A full page can leave a loader out, which must not look like a clean scan.
func TestFullSVGLookupIsIncomplete(t *testing.T) {
	rows := []string{}
	optionScan(t, &rows)
	for range 20 {
		rows = append(rows, `<svg><script>x()</script><a href="/a">a</a></svg>`)
	}
	for _, full := range []bool{true, false} {
		ctx, collector := withIncompleteCheckCollector(t.Context())
		checkWPOptions("alice", wpDBCreds{dbName: "alice_wp", queryCtx: ctx}, "wp_")
		if collector.contains("db_content") != full {
			t.Errorf("full page = %t, incomplete scan = %t", full, !full)
		}
		rows = rows[1:]
	}
}

// A site can always store more SVG scripts than one scan reads. That must not
// keep CSM from reporting new loaders.
func TestFullSVGLookupDoesNotHideNewLoaders(t *testing.T) {
	rows := []string{}
	scan := optionScan(t, &rows)
	for range 20 {
		rows = append(rows, `<svg><script>x()</script><a href="/a">a</a></svg>`)
	}
	if got := scan(); len(got) != 0 {
		t.Errorf("first scan: %q", got)
	}
	rows = append(rows, `<script src="https://new.example.com/a.js"></script>`)
	if got := scan(); !slices.Equal(got, []string{"db_options_new_external_script new.example.com"}) {
		t.Errorf("new loader: %q", got)
	}
	rows = append(rows, `{"html":"<script src=\"https:\/\/stored.example.com\/a.js\"><\/script>"}`)
	if got := scan(); !slices.Equal(got, []string{"db_options_new_external_script stored.example.com"}) {
		t.Errorf("new stored loader: %q", got)
	}
}

// A site scanned by an earlier release has a complete inventory without the
// scripts that release could not read. They are not new.
func TestScriptsReadForTheFirstTimeAreNotNew(t *testing.T) {
	old := `{"html":"<script src=\"https:\/\/old.example.com\/a.js\"><\/script>"}`
	oldSVG := `<svg><script href="https://svg.example.com/a.js"></script></svg>`
	plain := `<script src="https://plain.example.com/a.js"></script>`
	later := `{"html":"<script src=\"https:\/\/later.example.com\/a.js\"><\/script>"}`

	rows := []string{old, oldSVG, `<script src="https://existing.example%2ecom/a.js"></script>`, plain}
	scan := optionScan(t, &rows)
	useEarlierScriptInventory(t, dbContentDedupKey("alice", wpDBCreds{dbName: "alice_wp"}, "wp_"))
	if got := scan(); len(got) != 1 || got[0] != "db_options_new_external_script plain.example.com" {
		t.Errorf("first scan after the upgrade: %q", got)
	}
	if got := scan(); len(got) != 0 {
		t.Errorf("unchanged site: %q", got)
	}
	rows = append(rows, later)
	if got := scan(); len(got) != 1 || got[0] != "db_options_new_external_script later.example.com" {
		t.Errorf("new escaped loader: %q", got)
	}
}

func TestStoredScriptAddresses(t *testing.T) {
	const private = `<script src='\/example.workers.dev\/a.js'></script>`
	if got := extractMaliciousScriptURL(private); !strings.Contains(got, "example.workers.dev") || !hasMaliciousExternalScriptInPost(private) {
		t.Errorf("private suffix: %q", got)
	}
	if _, refusal := cleanOptionValue("widget_text", private+`<script src="`+loader+`"></script>`); refusal == "" {
		t.Error("accepted a partial cleanup")
	}
	const literal = `<script src="\\news.example.tk\a.js"></script>`
	if got := extractMaliciousScriptURL(literal); !strings.Contains(got, "news.example.tk") || !hasMaliciousExternalScriptInPost(literal) {
		t.Errorf("literal backslashes: %q", got)
	}
}

// A break inside a host name gives two hosts: a browser reads the first one in
// plain HTML and the second one in decoded text.
func TestStoredScriptWhitespaceIsNotAHost(t *testing.T) {
	for value, want := range map[string][]string{
		`{"html":"<script src='https://cdn\\n.example.com/a.js'></script>"}`:     {"cdn.example.com"},
		`{"html":"<script src='https://www.google.\ncom/a.js'></script>"}`:       {"www.google"},
		`{"html":"<script src='https://\ncdn.example.com/a.js'></script>"}`:      {"ncdn.example.com", "cdn.example.com"},
		`{"html":"<script src='//cdn.example.co\nm/a.js'></script>"}`:            {"cdn.example.co", "cdn.example.com"},
		`<script src='\\news.example.com\a.js'></script>`:                        {"news.example.com"},
		`<script src="https://cdn.example.com\news.js"></script>`:                {"cdn.example.com"},
		`{"html":"<script src=\\n\\\"\\\/wp-includes\\\/a.js\\\"><\\\/script>"}`: nil,
		`{"html":"<script src='\\r\\n\\\/wp-content\\\/a.js'><\\\/script>"}`:     nil,
		`{"html":"<script src='https://cdn.example.com'\n async></script>"}`:     {"cdn.example.com"},
		`{"html":"<script src=https://cdn.example.com\n async></script>"}`:       {"cdn.example.com"},
		`{"html":"<script src=\"https://cdn\n.example.com/a.js\"></script>"}`:    {"cdn.example.com"},
		`{"html":"<script src='https://cdn\n.example.com/a.js'></script>"}`:      {"cdn.example.com"},
	} {
		if got := extractMaliciousScriptURL(value); got != "" || hasMaliciousExternalScriptInPost(value) {
			t.Errorf("%s: unexpected %q", value, got)
		}
		if hosts := externalScriptHosts(value); !slices.Equal(hosts, want) {
			t.Errorf("%s: hosts %q, want %q", value, hosts, want)
		}
	}
}

func TestStoredScriptNoticeWithEscapedWhitespace(t *testing.T) {
	const option = "litespeed.cdn_setup._summary"
	for _, value := range []string{
		`{"html":"<script\nsrc=\"https:\/\/cdn.example.com\/a.js\"><\/script>"}`,
		`{"html":"<script\/src=\"https:\/\/cdn.example.com\/a.js\"><\/script>"}`,
	} {
		if pluginNoticeInjectionFinding("alice", wpDBCreds{}, "wp_", option, value) == nil {
			t.Errorf("missed script in a notice: %s", value)
		}
		if _, refusal := cleanOptionValue(option, value+`<script src="`+loader+`"></script>`); refusal == "" {
			t.Errorf("accepted a partial notice cleanup: %s", value)
		}
	}
}

func TestStoredScriptInventoryUpgrade(t *testing.T) {
	creds := wpDBCreds{dbName: "alice_wp"}
	for _, site := range []string{dbContentDedupKey("alice", creds, "wp_"), externalScriptSiteKey(creds.dbName, "wp_")} {
		t.Run(site, func(t *testing.T) {
			rows := []string{"<script src=\n'https://old.example.com/a.js'></script>" + `<script src="https://new.example.com/a.js"></script>`}
			scan := optionScan(t, &rows)
			useEarlierScriptInventory(t, site)
			if got := scan(); !slices.Equal(got, []string{"db_options_new_external_script new.example.com"}) {
				t.Errorf("upgrade: %q", got)
			}
			rows = append(rows, `<script src=\"https://later.example.com/a.js\"></script>`)
			if got := scan(); !slices.Equal(got, []string{"db_options_new_external_script later.example.com"}) {
				t.Errorf("second scan: %q", got)
			}
		})
	}
}

func TestStoredScriptInventoryAfterFailedSVGQuery(t *testing.T) {
	creds := wpDBCreds{dbName: "alice_wp"}
	site := dbContentDedupKey("alice", creds, "wp_")
	useEarlierScriptInventory(t, site)
	db := store.Global()
	previous := runMySQLQuery
	t.Cleanup(func() { runMySQLQuery = previous })
	var fail bool
	runMySQLQuery = func(c wpDBCreds, q string) []string {
		switch {
		case strings.Contains(q, "option_value LIKE '%<script%src%'"):
			return []string{"widget_text\t" + batchEscape(storedLoaders["escaped quotes only"])}
		case strings.Contains(q, "option_value LIKE '%<svg%<script%href%'"):
			if fail {
				c.queryState.record("options", mysqlclient.ErrResultTooLarge)
				return nil
			}
			return []string{"widget_svg\t" + `<svg><script href="https://old.example.com/a.js"></script></svg>`}
		}
		return nil
	}
	for _, fail = range []bool{true, false} {
		batch := store.NewBaselineBatch(db)
		creds.queryCtx = context.WithValue(t.Context(), baselineBatchKey{}, batch)
		creds.queryState = new(dbQueryState)
		got := checkWPOptions("alice", creds, "wp_")
		if len(got) != 1 || got[0].Check != "db_options_injection" || creds.queryState.failed != fail {
			t.Fatalf("fail=%t: %v", fail, got)
		}
		if db.StoredScriptsKnown(site) {
			t.Fatal("completed before commit")
		}
		if err := batch.Commit(func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		if db.StoredScriptsKnown(site) == fail {
			t.Fatalf("fail=%t: wrong completion state", fail)
		}
	}
	creds.queryCtx = t.Context()
	if got := checkWPOptions("alice", creds, "wp_"); len(got) != 1 || got[0].Check != "db_options_injection" {
		t.Errorf("first regular scan after baseline: %v", got)
	}
}

func TestFailedScriptQueryInventory(t *testing.T) {
	for _, mode := range []string{"regular", "batch"} {
		for _, failed := range []string{"src", "src with full SVG page", "svg", "halted"} {
			t.Run(mode+"/"+failed, func(t *testing.T) {
				withFreshStore(t)
				db := store.Global()
				creds := wpDBCreds{dbName: "alice_wp", queryState: new(dbQueryState)}
				if failed == "halted" {
					creds.queryState.record("options", context.Canceled)
				}
				site := dbContentDedupKey("alice", creds, "wp_")
				var batch *store.BaselineBatch
				if mode == "batch" {
					batch = store.NewBaselineBatch(db)
					creds.queryCtx = context.WithValue(t.Context(), baselineBatchKey{}, batch)
				}
				mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, q string, _ ...any) ([]string, error) {
					switch {
					case strings.Contains(q, "option_value LIKE '%<svg%<script%href%'"):
						if failed == "svg" {
							return nil, mysqlclient.ErrResultTooLarge
						}
						if failed == "src with full SVG page" {
							return slices.Repeat([]string{"widget_svg\t" + `<svg><script href="/local.js"/></svg>`}, 20), nil
						}
					case strings.Contains(q, "option_value LIKE '%<script%src%'") && strings.HasPrefix(failed, "src"):
						return nil, mysqlclient.ErrResultTooLarge
					}
					return nil, nil
				})
				t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
				checkWPOptions("alice", creds, "wp_")
				if batch != nil {
					if err := batch.Commit(func() error { return nil }); err != nil {
						t.Fatal(err)
					}
				}
				// One oversized SVG option must not hold back reports of new
				// hosts for good.
				finished := mode == "regular" && failed == "svg"
				if !creds.queryState.failed {
					t.Fatal("lost query failure")
				}
				if got := db.StoredScriptsKnown(site); got != finished {
					t.Fatalf("failed %s query: inventory finished=%t, want %t", failed, got, finished)
				}
				if isNew, err := db.MarkExternalScriptSeen(site, "widget_text", "probe.example.com", time.Now()); err != nil || isNew != finished {
					t.Fatalf("first host after failure: new=%t, err=%v", isNew, err)
				}
			})
		}
	}
}

// Blogs on one network share query diagnostics. A failed SVG lookup on
// the first blog must not keep the next blog on its first scan forever.
func TestScriptInventoryAfterEarlierQueryFailure(t *testing.T) {
	withFreshStore(t)
	var rows []string
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, q string, _ ...any) ([]string, error) {
		switch {
		case strings.Contains(q, "FROM wp_options WHERE option_value LIKE '%<svg%<script%href%'"):
			return nil, mysqlclient.ErrResultTooLarge
		case strings.Contains(q, "FROM wp_2_options WHERE option_value LIKE '%<script%src%'"):
			return rows, nil
		case strings.Contains(q, "FROM wp_3_options WHERE option_value LIKE '%<script%src%'"):
			return nil, mysqlclient.ErrResultTooLarge
		}
		return nil, nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	for _, want := range []string{"", "new.example.com", ""} {
		creds := wpDBCreds{dbName: "alice_wp", queryState: new(dbQueryState)}
		checkWPOptions("alice", creds, "wp_")
		got := checkWPOptions("alice", creds, "wp_2_")
		if want == "" {
			if len(got) != 0 {
				t.Errorf("unexpected findings %v", got)
			}
		} else if len(got) != 1 || got[0].Check != "db_options_new_external_script" || detailField(got[0].Details, "Script host") != want {
			t.Errorf("want one warning for %s, got %v", want, got)
		}
		checkWPOptions("alice", creds, "wp_3_")
		if !creds.queryState.failed || creds.queryState.failureCount() != 2 {
			t.Fatal("lost query failure diagnostics")
		}
		if store.Global().StoredScriptsKnown(dbContentDedupKey("alice", creds, "wp_3_")) {
			t.Fatal("failed main query finished the third inventory")
		}
		rows = []string{"widget_text\t" + batchEscape(`<script src="https://new.example.com/a.js"></script>`)}
	}
}

func TestStoredWhitespaceBelongsToOneScriptTag(t *testing.T) {
	for _, value := range []string{
		`<script type="module" src\t="` + loader + `"></script>`,
		`<script src="ht\ntps://loader.example.tk/a.js"></script>`,
		`<script src="https://cdn.example.com\news.tk"></script>`,
	} {
		if got := extractMaliciousScriptURL(value); got != "" || hasMaliciousExternalScriptInPost(value) {
			t.Errorf("literal escape in %s reported as %q", value, got)
		}
		if got := removeMaliciousScripts(value); got != value {
			t.Errorf("changed literal markup to %q", got)
		}
	}

	for _, value := range []string{
		`{"html":"<script\nsrc\t='https:\/\/loader.example.tk\/a.js'><\/script><script"}`,
		`{"html":"<script\nsrc\t='https:\/\/loader.example.tk\/a.js' async"}`,
		`<script\nsrc\t=\"https:\/\/loader.example.tk\/a.js\"><\/script><script type="module"></script>`,
	} {
		if got := extractMaliciousScriptURL(value); !strings.Contains(got, "loader.example.tk") || !hasMaliciousExternalScriptInPost(value) {
			t.Errorf("stored loader in %s reported as %q", value, got)
		}
		if _, refusal := cleanOptionValue("widget_text", value+`<script src="`+loader+`"></script>`); refusal == "" {
			t.Errorf("partial cleanup accepted for %s", value)
		}
	}
}

func TestStoredScriptHostClassification(t *testing.T) {
	for _, path := range []string{`\/0xassets\/a.js`, `\/0x100000000\/a.js`, `\/0x.js`} {
		if got := scriptSrcURLs(`<script src='` + path + `'></script>`); len(got) != 0 {
			t.Errorf("local path %q reported as %q", path, got)
		}
	}
	for _, host := range []string{"loader.example。tk", "loader.example.%74k", "203.28937", "0xcb.0.113.9"} {
		value := `<script src='\/` + host + `\/a.js'></script>`
		if got := extractMaliciousScriptURL(value); got == "" || !hasMaliciousExternalScriptInPost(value) {
			t.Errorf("missed host %q", host)
		}
		if _, refusal := cleanOptionValue("widget_text", value+`<script src="`+loader+`"></script>`); refusal == "" {
			t.Errorf("partial cleanup accepted for %q", host)
		}
	}
	value := `{"html":"<script src=\"https:\/\/cdn.example%2ecom\/a.js\"><\/script>"}`
	if got := externalScriptHosts(value); !slices.Equal(got, []string{"cdn.example.com"}) || extractMaliciousScriptURL(value) != "" {
		t.Errorf("ordinary encoded host reported as %q, inventory %q", extractMaliciousScriptURL(value), got)
	}
}

// A browser reads a short number as an address. The page around a stored value
// can end its tag, so an escaped end tag does not make it a version folder.
func TestShortNumbersInScriptAddresses(t *testing.T) {
	for _, value := range []string{
		`<script src='\/192.0.2\/a.js'></script>`,
		`<script src='\/192.0.521\/a.js'></script>`,
		`<script src='\/192.0.2\/a.js'>`,
		`<script src='\/192.0.2\/a.js'><\/script>`,
		`["<script src='\/192.0.2\/a.js'><\/script>"]`,
	} {
		if extractMaliciousScriptURL(value) == "" || !hasMaliciousExternalScriptInPost(value) {
			t.Errorf("missed %s", value)
		}
	}
}

// A number is a folder only behind a single escaped slash.
func TestNumberHostsBeforeAnEscape(t *testing.T) {
	for _, value := range []string{
		`<script src="https://3405803785\n/a.js"></script>`,
		`<script src="https://user@3405803785:443\n/a.js"></script>`,
		`<script src="//031300070411\t/a.js"></script>`,
		`<script src="\/\/3405803785\n\/a.js"></script>`,
		`<script src="https:\/3405803785\n\/a.js"></script>`,
		`<script src="https:/3405803785\n/a.js"></script>`,
		`<script src="http:3405803785\t/a.js"></script>`,
		`<script src="/\3405803785\n/a.js"></script>`,
		`<script src="\\user@3405803785:443\r/a.js"></script>`,
		`{"html":"<script src=\"https:\/\/3405803785\\n.example.com\/a.js\"><\/script>"}`,
	} {
		got := extractMaliciousScriptURL(value)
		_, rest, _ := strings.Cut(got, "//")
		host := authorityHost(rest)
		if (host != "3405803785" && host != "031300070411") || !hasMaliciousExternalScriptInPost(value) {
			t.Errorf("script in %s reported as %q", value, got)
		}
	}
	for _, value := range []string{
		`<script src="\/2024\n\/a.js"></script>`,
		`<script src="\\\/2024\n\\\/a.js"></script>`,
		`{"html":"<script src=\"\/2024\/12\/a.js\"><\/script>"}`,
		`{"html":"<script src='\/2024\n\/a.js'><\/script>"}`,
	} {
		if got := scriptSrcURLs(value); len(got) != 0 {
			t.Errorf("folder in %s reported as %q", value, got)
		}
	}
}

// A browser stops the host at the backslash. The decoded text names another
// host, which must not hide the first one.
func TestDecodedHostDoesNotHideTheLiteralOne(t *testing.T) {
	for value, want := range map[string]string{
		`<script src='https://news.example.com\n.google.com/a.js'></script>`:                   "news.example.com",
		`<script src='\/\/news.example.com\n.google.com\/a.js'></script>`:                      "news.example.com",
		`<script src='https://news.example.com\n@known.example.org/a.js'></script>`:            "news.example.com",
		`<script src='https://code.jquery.co\nm/a.js'></script>`:                               "code.jquery.co",
		`<script src='https://news.example.com\n%2egoogle.com/a.js'></script>`:                 "news.example.com",
		`<script src='///news.example.com\t.google.com/a.js'></script>`:                        "news.example.com",
		`<script src='/\news.example.com\n.google.com/a.js'></script>`:                         "news.example.com",
		`<script src='https:\\news.example.com\r.google.com/a.js'></script>`:                   "news.example.com",
		`{"html":"<script src=\"https:\/\/news.example.com\\n.google.com\/a.js\"><\/script>"}`: "news.example.com",
	} {
		if got := externalScriptHosts(value); !slices.Contains(got, want) {
			t.Errorf("hosts in %s: %q", value, got)
		}
	}
}

func TestShortScriptAddressBesideOtherFragments(t *testing.T) {
	const stored = `{"html":"<script>init()<\/script>"}`
	const open = `<script src='\/192.0.521\/app.js'>`
	for name, value := range map[string]string{
		"self-closing next to escaped end":    `<svg><script href='\/192.0.521\/app.js'/><\/script></svg>`,
		"previous fragment":                   stored + open,
		"next fragment":                       open + stored,
		"longer tag name":                     open + `<\/scripts>`,
		"unfinished end":                      open + `<\/script`,
		"self-closing SVG":                    `<svg><script href='\/192.0.521\/app.js'/></svg>` + stored,
		"mixed end tags":                      open + `<\/script><script>init()</ScRiPt >`,
		"extra backslash after JSON decoding": `{"html":"<script src='\\\/192.0.521\/app.js'><\/script>"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := extractMaliciousScriptURL(value); !strings.HasPrefix(got, "//192.0.2.9/") || !hasMaliciousExternalScriptInPost(value) {
				t.Errorf("missing short IPv4 address in %s, got %q", value, got)
			}
			if _, refusal := cleanOptionValue("widget_text", value+`<script src="`+loader+`"></script>`); refusal == "" {
				t.Error("accepted a partial cleanup")
			}
		})
	}
}

func TestStoredScriptAuthority(t *testing.T) {
	for _, host := range []string{"203.28937", "0xcb.0.113.9", "0313.0.0161.011", "0xcb007109"} {
		rest := "cdn.example.com@" + host + ":443/a%2fb.js?next=cdn.example%2ecom"
		if got := normalizeScriptAuthority(rest); got != "cdn.example.com@203.0.113.9:443/a%2fb.js?next=cdn.example%2ecom" {
			t.Errorf("%s normalized to %q", host, got)
		}
	}
}

func TestIncompleteScriptInventoryKeepsPriorComparison(t *testing.T) {
	creds := wpDBCreds{dbName: "alice_wp"}
	site := dbContentDedupKey("alice", creds, "wp_")
	previous := externalScriptSiteKey(creds.dbName, "wp_")
	for _, old := range []string{site, previous} {
		for _, mode := range []string{"regular", "batch", "failed batch"} {
			t.Run(old+"/"+mode, func(t *testing.T) {
				rows := []string{`<script src="https://plain.example.com/a.js"></script>`}
				scan := optionScan(t, &rows)
				useEarlierScriptInventory(t, old)
				db := store.Global()
				for range 20 {
					rows = append(rows, `<svg><script href="https://svg.example.com/a.js"></script></svg>`)
				}
				if mode == "regular" {
					if got := scan(); !slices.Equal(got, []string{"db_options_new_external_script plain.example.com"}) {
						t.Errorf("partial scan: %q", got)
					}
				} else {
					batch := store.NewBaselineBatch(db)
					c := creds
					c.queryCtx = context.WithValue(t.Context(), baselineBatchKey{}, batch)
					if mode == "failed batch" {
						rows = rows[:1]
						c.queryState = new(dbQueryState)
						c.queryState.record("options", mysqlclient.ErrResultTooLarge)
					}
					checkWPOptions("alice", c, "wp_")
					if err := batch.Commit(func() error { return nil }); err != nil {
						t.Fatal(err)
					}
				}
				if db.StoredScriptsKnown(old) != (mode == "regular") || db.ExternalScriptInventorySite(site, previous) != old {
					t.Error("wrong inventory after an incomplete scan")
				}
				rows = append(rows[:1], `<svg><script href="https://omitted.example.com/a.js"></script></svg>`)
				// A regular scan has finished the inventory, so a host it had
				// no room for is new once it shows up.
				want := []string{"db_options_new_external_script omitted.example.com"}
				if mode != "regular" {
					want = []string{"db_options_new_external_script plain.example.com"}
				}
				if got := scan(); !slices.Equal(got, want) {
					t.Errorf("first complete scan: %q, want %q", got, want)
				}
				if !db.StoredScriptsKnown(old) {
					t.Error("complete scan did not finish inventory")
				}
			})
		}
	}
}
