package checks

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// A direct panel root is discovered before public_html. A site one level
// below that root is found by the directory walk afterwards. Either can
// share the database of a dormant copy in public_html.
func TestUndecodableDomainSharedDatabase(t *testing.T) {
	for mode, scope := range map[string]string{"host": "", "account": "bob"} {
		for _, mapped := range []string{"bob/sites/shop", "bob/sites"} {
			t.Run(mode+"/"+filepath.Base(mapped), func(t *testing.T) {
				base := writeConfigTree(t, map[string]string{
					"bob/public_html/wp-config.php": databaseCoverageConfig("shared"),
					"bob/sites/old/wp-config.php":   databaseCoverageConfig("shared"),
				})
				old := filepath.Join(base, "bob/sites/old")
				served := filepath.Join(base, "bob/sites/shop")
				st := newCrontabTestStore(t)
				var rows []string
				var reads int
				withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
					if strings.Contains(query, "SELECT option_name, option_value FROM wp_options WHERE option_name IN") {
						reads++
						return rows, nil
					}
					return databaseCoverageHealthyRows(query), nil
				})
				scan := func(name, root string, options ...string) ([]string, []alert.Finding) {
					t.Helper()
					cmsAliasFS(t, base, name+": bob==root==main==bob.example=="+root+"\n")
					rows, reads = options, 0
					ctx, gaps := WithCoverageGaps(ContextWithAccountScope(t.Context(), scope))
					found, purge := runParallelWithContext(ctx, &config.Config{}, st, []namedCheck{{"db_content", CheckDatabaseContent}}, "deep", true)
					if reads != 1 {
						t.Fatalf("read site addresses %d times, want once", reads)
					}
					coverage := gaps.Snapshot()
					if name == undecodableHost {
						unread := coverage.UnreadSites["db_siteurl_foreign_host"]
						if !maps.Equal(unread, map[string]bool{served: true}) {
							t.Errorf("unjudged sites = %v, want only %s", unread, served)
						}
					}
					StoreLatestScanFindingsWithCoverage(st, purge, found, coverage)
					var held []string
					for _, f := range st.LatestFindings() {
						if strings.HasPrefix(f.Check, "db_siteurl_") {
							held = append(held, f.Check)
						}
					}
					slices.Sort(held)
					return held, found
				}

				held, _ := scan("bob.example", old, "siteurl\thttps://foreign.example/", "home\tinvalid")
				if !slices.Equal(held, []string{"db_siteurl_foreign_host", "db_siteurl_invalid"}) {
					t.Fatalf("initial findings = %v", held)
				}
				// The previous finding has only the old path and the dormant
				// copy. Retaining it requires coverage for the database.
				if err := os.Rename(old, served); err != nil {
					t.Fatal(err)
				}
				mapping := filepath.Join(base, mapped)
				held, found := scan(undecodableHost, mapping, "siteurl\thttps://bob.example/", "home\thttps://bob.example/")
				if len(found) != 1 || !slices.Equal(held, []string{"db_siteurl_foreign_host"}) {
					t.Errorf("kept %v, want only the unjudged foreign address and a warning, got %+v", held, found)
				}
				summary := databaseCoverageSummary(t, found)
				if !strings.HasPrefix(summary.Details, "1 of 2 discovered installs") ||
					!strings.Contains(summary.Details, "incomplete_domains=1 (example: "+served+"/wp-config.php)") {
					t.Errorf("wrong coverage for the served alias: %s", summary.Details)
				}
				held, found = scan("bob.example", mapping, "siteurl\thttps://foreign.example/")
				if !containsFindingCheck(found, "db_siteurl_foreign_host") || !slices.Equal(held, []string{"db_siteurl_foreign_host"}) {
					t.Errorf("missed a foreign address on the served alias: %v", held)
				}
				held, _ = scan("bob.example", mapping, "siteurl\thttps://bob.example/")
				if len(held) != 0 {
					t.Errorf("clean scan kept %v", held)
				}
			})
		}
	}
}

func TestUndecodableDomainAccountWarning(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/public_html/wp-config.php": databaseCoverageConfig("shared"),
		"/home/bob/public_html/wp-config.php":   databaseCoverageConfig("shared"),
		userdataDomainsPath:                     alicePanelRow + "*." + undecodableHost + ": bob==root==main==bob.example==/home/bob/public_html\n",
	}, nil)
	withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
		if strings.Contains(query, "SELECT option_name, option_value FROM wp_options WHERE option_name IN") {
			return []string{"siteurl\thttps://foreign.example/"}, nil
		}
		return databaseCoverageHealthyRows(query), nil
	})

	// A direct check has no scheduled runner to collect its coverage gaps.
	host := CheckDatabaseContent(t.Context(), nil, nil)
	summary := databaseCoverageSummary(t, host)
	if len(host) != 2 || !containsFindingCheck(host, "db_siteurl_foreign_host") ||
		!strings.Contains(summary.Details, "1 of 2 discovered installs") || !strings.Contains(summary.Details, `"*.`+undecodableHost+`" (account: bob)`) {
		t.Errorf("host scan should warn for Bob and check Alice: %+v", host)
	}
	for _, account := range []string{"alice", "bob"} {
		ctx := withWPInstallCache(ContextWithAccountScope(t.Context(), account))
		found := CheckDatabaseContent(ctx, nil, nil)
		if account == "alice" {
			if len(found) != 1 || found[0].Check != "db_siteurl_foreign_host" || found[0].TenantID != account {
				t.Errorf("other account's scan = %+v", found)
			}
			continue
		}
		if len(found) != 1 || found[0].Check != "db_content_scan_incomplete" ||
			!strings.Contains(found[0].Details, `"*.`+undecodableHost+`" (account: bob)`) ||
			!strings.Contains(found[0].Details, "1 of 1 discovered installs") {
			t.Errorf("owner's scan should warn about its wildcard: %+v", found)
		}
	}
}

func TestUndecodableDomainWarningBoundsEscapedName(t *testing.T) {
	domain := "shop\"\uff0f" + strings.Repeat("\u202e", 60) + ".example"
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/bob/public_html/wp-config.php": databaseCoverageConfig("site"),
		userdataDomainsPath:                   domain + ": bob==root==main==bob.example==/home/bob/public_html\n",
	}, nil)
	withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
		return databaseCoverageHealthyRows(query), nil
	})
	ctx, _ := withIncompleteCheckCollector(t.Context())
	summary := databaseCoverageSummary(t, CheckDatabaseContent(ctx, nil, nil))
	// The escaped prefix takes 12 bytes. Only 31 complete six-byte
	// escapes fit in the remaining 188.
	want := strconv.QuoteToASCII("shop\"\uff0f" + strings.Repeat("\u202e", 31) + "...")
	if !strings.Contains(summary.Details, "Domain name that cannot be decoded, for example: "+want+" (account: bob)\n") {
		t.Errorf("expected a bounded quoted prefix, got %q", summary.Details)
	}
}

func TestUndecodableDomainAndQueryFailure(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/bob/public_html/wp-config.php": databaseCoverageConfig("site"),
		"/home/bob/copy/wp-config.php":        databaseCoverageConfig("site"),
		userdataDomainsPath:                   undecodableHost + ": bob==root==main==bob.example==/home/bob/public_html\n",
	}, nil)
	queries := 0
	withSiteQuery(t, func(string, string, ...any) ([]string, error) {
		queries++
		return nil, errors.New("unavailable")
	})

	ctx, gaps := WithCoverageGaps(t.Context())
	found, _ := runParallelWithContext(ctx, &config.Config{}, nil, []namedCheck{{"db_content", CheckDatabaseContent}}, "deep", true)
	details := databaseCoverageSummary(t, found).Details
	if queries != 1 || !strings.HasPrefix(details, "2 of 2 discovered installs") ||
		!strings.Contains(details, "query_failed=2") || !strings.Contains(details, strconv.Quote(undecodableHost)) {
		t.Errorf("expected both causes and one count per install after %d queries: %s", queries, details)
	}
	coverage := gaps.Snapshot()
	for _, check := range []string{"db_siteurl_foreign_host", "db_siteurl_invalid"} {
		want := map[string]bool{"/home/bob/public_html": true, "/home/bob/copy": true}
		if !maps.Equal(coverage.UnreadSites[check], want) || len(coverage.CompletedScopes[check]) != 0 {
			t.Errorf("%s lost a database failure: sites %v, completed %v", check, coverage.UnreadSites[check], coverage.CompletedScopes[check])
		}
	}
}

// A read failure can hide the ownership gap on the first account.
// The name shown for incomplete_domains must match its example path.
func TestUndecodableDomainExampleMatchesSite(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/public_html/wp-config.php": databaseCoverageConfig("offline"),
		"/home/bob/public_html/wp-config.php":   databaseCoverageConfig("shared"),
		"/home/bob/shop/wp-config.php":          databaseCoverageConfig("shared"),
		userdataDomainsPath: "xn--0.alice.example: alice==root==main==alice.example==/home/alice/public_html\n" +
			"bob.example: bob==root==main==bob.example==/home/bob/public_html\n" +
			undecodableHost + ": bob==root==addon==bob.example==/home/bob/shop\n",
	}, nil)
	withSiteQuery(t, func(db, query string, _ ...any) ([]string, error) {
		if db == "offline" {
			return nil, errors.New("unavailable")
		}
		return databaseCoverageHealthyRows(query), nil
	})
	ctx, gaps := WithCoverageGaps(t.Context())
	found, _ := runParallelWithContext(ctx, &config.Config{}, nil, []namedCheck{{"db_content", CheckDatabaseContent}}, "deep", true)
	details := databaseCoverageSummary(t, found).Details
	if !strings.HasPrefix(details, "3 of 3 discovered installs") ||
		!strings.Contains(details, "incomplete_domains=2 (example: /home/bob/public_html/wp-config.php)") ||
		!strings.Contains(details, `"`+undecodableHost+`" (account: bob)`) {
		t.Errorf("the warning should name Bob's domain: %s", details)
	}
	coverage := gaps.Snapshot()
	want := map[string]bool{"/home/alice/public_html": true}
	if !maps.Equal(coverage.UnreadSites["db_siteurl_invalid"], want) {
		t.Errorf("address shape gaps = %v, want only Alice", coverage.UnreadSites["db_siteurl_invalid"])
	}
	want["/home/bob/public_html"], want["/home/bob/shop"] = true, true
	if !maps.Equal(coverage.UnreadSites["db_siteurl_foreign_host"], want) {
		t.Errorf("ownership gaps = %v, want all three sites", coverage.UnreadSites["db_siteurl_foreign_host"])
	}
}

// The served site can lose its config at the same time as the domain
// becomes unreadable. A dormant login to the old database cannot answer
// the ownership question for that site.
func TestUndecodableDomainUnreadServedAlias(t *testing.T) {
	const root = "/home/bob/public_html"
	const suffix = ": bob==root==main==bob.example==" + root + "\n"
	files := map[string]string{
		root + "/wp-config.php":        databaseCoverageConfig("shared"),
		"/home/bob/copy/wp-config.php": databaseCoverageConfig("shared"),
		userdataDomainsPath:            "bob.example" + suffix,
	}
	withDatabaseCoverageInstalls(t, files, nil)
	withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
		if strings.Contains(query, "SELECT option_name, option_value FROM wp_options WHERE option_name IN") {
			return []string{"siteurl\thttps://foreign.example/"}, nil
		}
		return databaseCoverageHealthyRows(query), nil
	})
	st := newCrontabTestStore(t)
	scan := func() bool {
		ctx, gaps := WithCoverageGaps(t.Context())
		found, purge := runParallelWithContext(ctx, &config.Config{}, st, []namedCheck{{"db_content", CheckDatabaseContent}}, "deep", true)
		StoreLatestScanFindingsWithCoverage(st, purge, found, gaps.Snapshot())
		return containsFindingCheck(st.LatestFindings(), "db_siteurl_foreign_host")
	}
	if !scan() {
		t.Fatal("initial scan missed the foreign address")
	}
	files[userdataDomainsPath] = undecodableHost + suffix
	files[root+"/wp-config.php"] = "<?php\n"
	if !scan() {
		t.Fatal("the dormant login cleared the unjudged address of an unread site")
	}
}

func TestForeignSiteURL_IncompletePanelRowPreventsRetirement(t *testing.T) {
	for _, row := range []string{
		undecodableHost + ": ==root==addon==bob.example==/home/bob/shop\n",
		"*." + undecodableHost + ": bob==root==addon==bob.example\n",
	} {
		withDatabaseCoverageInstalls(t, map[string]string{
			"/home/alice/public_html/wp-config.php": databaseCoverageConfig("alice"),
			userdataDomainsPath:                     alicePanelRow + row,
		}, nil)
		withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
			return databaseCoverageHealthyRows(query), nil
		})
		for _, scope := range []string{"", "alice"} {
			ctx, gaps := WithCoverageGaps(ContextWithAccountScope(t.Context(), scope))
			_, purge := runParallelWithContext(ctx, &config.Config{}, nil, []namedCheck{{"db_content", CheckDatabaseContent}}, "deep", true)
			coverage := gaps.Snapshot()
			const check = "db_siteurl_foreign_host"
			if slices.Contains(purge, check) || !coverage.IncompleteChecks[check] || len(coverage.CompletedScopes[check]) != 0 {
				t.Errorf("scope %q could clear an unjudged address for panel row %q", scope, row)
			}
			if len(coverage.CompletedScopes["db_siteurl_invalid"]) != 1 {
				t.Errorf("scope %q lost the completed address shape check", scope)
			}
		}
	}
}
