package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/mysqlclient"
)

func TestDBRecheckSpamLimit(t *testing.T) {
	withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
	rows := make([]string, dbSpamSampleLimit+1)
	for i := range rows {
		rows[i] = fmt.Sprintf("%d\tordinary text", i+1)
	}
	for _, size := range []int{dbSpamSampleLimit, dbSpamSampleLimit + 1} {
		withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
			if !strings.HasSuffix(query, fmt.Sprintf("LIMIT %d", dbSpamSampleLimit)) {
				t.Fatal("missing spam sample limit")
			}
			return rows[:size], nil
		})
		res := verifyDBSpamInjection("cloaked spam keyword 'viagra' (account: alice)", "Database: alice_wp")
		want := size == dbSpamSampleLimit
		if res.Checked != want || res.Resolved != want {
			t.Errorf("%d rows: %+v", size, res)
		}
	}
}

// A successful return can race the deadline while the last rows are read.
func TestDBRecheckLateReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
		calls := 0
		late := func() ([]string, error) {
			calls++
			time.Sleep(dbVerifyTimeout + time.Second)
			return nil, nil
		}
		withSiteQuery(t, func(string, string, ...any) ([]string, error) { return late() })
		withRootQuery(t, func(string, string, ...any) ([]string, error) { return late() })
		const db = "Account: alice\nDatabase: alice_wp\nTable prefix: wp_\n"
		for name, res := range map[string]VerifyResult{
			"post":   verifyDBPostInjection("", db+"Pattern: base64_decode"),
			"user":   verifyDBMagicTokenUser("", db+"Schema: alice_wp\nToken: Ab1cdefghij\nUser ID: 5"),
			"object": verifyDBObject("Schema: alice_wp\nKind: trigger\nName: sample", false),
		} {
			if res.Checked || res.Resolved {
				t.Errorf("%s accepted a late reply: %+v", name, res)
			}
		}
		if calls != 3 {
			t.Errorf("got %d queries, want 3", calls)
		}
	})
}

type slowCMSHome struct {
	OS
	delay time.Duration
}

func (s slowCMSHome) ReadDir(path string) ([]os.DirEntry, error) {
	time.Sleep(s.delay)
	return s.OS.ReadDir(path)
}

func TestDBRecheckIncludesCMSDiscovery(t *testing.T) {
	cases := cmsTwoInstallCases()
	cases = append(cases, cmsTwoInstallCase{
		name: "prestashop", db: "shop_db", prefix: "ps_", files: prestashopVerifyFiles(),
		verifies: []cmsCase{
			{name: "settings", verify: verifyPrestaShopSettingsInjection, details: psVerifyDetails("Account: bob\nSetting id: 12")},
			{name: "content", verify: verifyPrestaShopContentInjection, details: psVerifyDetails("Account: bob\nTable: product_lang\nRow id: 42")},
		},
		admin: cmsCase{name: "admin", verify: verifyPrestaShopAdminInjection, details: "Account: bob\nRow: 9"},
	})
	for _, tc := range cases {
		admin := tc.admin
		admin.details = cmsRecordedDetails(tc.db, tc.prefix, admin.details)
		for _, c := range append(tc.verifies, admin) {
			t.Run(tc.name+"/"+c.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					withCMSVerifyOS(t, tc.files, tc.statOK)
					fs := osFS
					withMockOS(t, slowCMSHome{fs, time.Second})
					end := time.Now().Add(dbVerifyTimeout)
					calls := 0
					mysqlclient.SetPerAccountQueryForTest(func(ctx context.Context, _ mysqlclient.Creds, _ string, _ ...any) ([]string, error) {
						calls++
						if got, ok := ctx.Deadline(); !ok || !got.Equal(end) {
							t.Errorf("query %d deadline %v, want %v", calls, got, end)
						}
						return nil, nil
					})
					t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
					want := 2
					if tc.name == "prestashop" || c.name == "admin" {
						want = 1
					}
					if res := c.verify("", c.details); !res.Checked || !res.Resolved || calls != want {
						t.Fatalf("clean re-check: %+v, calls=%d, want %d", res, calls, want)
					}
					calls = 0
					withMockOS(t, slowCMSHome{fs, dbVerifyTimeout + time.Second})
					if res := c.verify("", c.details); res.Checked || res.Resolved || calls != 0 {
						t.Errorf("expired discovery: %+v, calls=%d", res, calls)
					}
				})
			})
		}
	}
}

func TestWPInstalls_CancelledDiscoveryIsNotCached(t *testing.T) {
	cycle := withWPInstallCache(t.Context())
	ctx, cancel := context.WithCancel(cycle)
	defer cancel()
	const path = "/home/alice/public_html/wp-config.php"
	fs := &countingGlobFS{mockOSGlobRoots: mockOSGlobRoots{files: []string{path}}}
	fs.readFile = func(name string) ([]byte, error) {
		if name == userdataDomainsPath {
			cancel()
		}
		return nil, os.ErrNotExist
	}
	withMockOS(t, fs)
	got := lookupWPInstalls(ctx, "alice")
	if !got.incomplete || fs.globs != 0 {
		t.Errorf("cancelled walk: incomplete=%t globs=%d", got.incomplete, fs.globs)
	}
	if _, ok := wpInstallCacheFrom(cycle).byAccount["alice"]; ok {
		t.Error("cancelled walk populated the scan cache")
	}
	if next := lookupWPInstalls(cycle, "alice"); next.incomplete || len(next.installs) != 1 || next.installs[0].ConfigPath != path {
		t.Error("live caller could not discover the install")
	}
}

func TestCMSRecheckDistinctLogins(t *testing.T) {
	files := joomlaFiles()
	files["/home/bob/shop2/configuration.php"] = strings.Replace(joomlaConfig, "'ju'", "'second'", 1)
	withCMSVerifyOS(t, files, nil)
	for _, c := range []cmsCase{
		{name: "content", verify: verifyJoomlaContentInjection, details: "Account: bob\nArticle ID: 7"},
		{name: "admin", verify: verifyJoomlaAdminInjection, details: cmsRecordedDetails("joomla_db", "jos_", "Account: bob\nRow: 7")},
	} {
		calls := 0
		withRecheckQueries(t, func(creds mysqlclient.Creds, _ string, _ ...any) ([]string, error) {
			calls++
			if creds.User == "second" {
				return nil, errors.New("login refused")
			}
			return nil, nil
		})
		if res := c.verify("", c.details); res.Checked || res.Resolved || calls != 2 {
			t.Errorf("%s missed a login failure: %+v, calls=%d", c.name, res, calls)
		}
	}
}

func TestDBRecheckIncompletePost(t *testing.T) {
	withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
	withSiteQuery(t, func(string, string, ...any) ([]string, error) {
		return []string{"1\tclean"}, nil
	})
	res := verifyDBPostInjection("(account: alice)", "Database: alice_wp\nPattern: base64_decode")
	if res.Checked || res.Resolved {
		t.Errorf("missing post_content_filtered: %+v", res)
	}
}

type slowWPConfig struct{ OS }

func (s slowWPConfig) Open(path string) (*os.File, error) {
	time.Sleep(dbVerifyTimeout + time.Second)
	return s.OS.Open(path)
}

func TestDBRecheckStopsReadingWPConfigs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
		withMockOS(t, slowWPConfig{osFS})
		ctx, cancel := context.WithTimeout(t.Context(), dbVerifyTimeout)
		defer cancel()
		if sites, ok := findWPVerifySites(ctx, "alice", "alice_wp", ""); ok || len(sites) > 0 || ctx.Err() == nil {
			t.Errorf("expired config read returned %d sites, ok=%t, err=%v", len(sites), ok, ctx.Err())
		}
	})
}

func TestDBRecheckKeepsCancelledCMSContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	withSiteQuery(t, func(string, string, ...any) ([]string, error) {
		t.Error("attempted a query after cancellation")
		return nil, nil
	})
	installs := []wpDBCreds{{queryCtx: ctx, dbUser: "shop_user", dbName: "shop_db"}}
	res := cmsVerifyEveryInstall(installs, true, func(string) (string, error) { return "SELECT 1", nil })
	if res.Checked || res.Resolved {
		t.Errorf("cancelled CMS re-check: %+v", res)
	}
}

func TestDBRecheckDirectCMSQueriesShareDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		installs := []wpDBCreds{{dbUser: "first"}, {dbUser: "second"}}
		end := time.Now().Add(dbVerifyTimeout)
		calls := 0
		mysqlclient.SetPerAccountQueryForTest(func(ctx context.Context, _ mysqlclient.Creds, _ string, _ ...any) ([]string, error) {
			calls++
			if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(end) {
				t.Errorf("query %d deadline %v, want %v", calls, deadline, end)
			}
			time.Sleep(time.Second)
			return nil, nil
		})
		t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
		res := cmsVerifyEveryInstall(installs, true, func(string) (string, error) { return "SELECT 1", nil })
		if !res.Checked || !res.Resolved || calls != 2 {
			t.Errorf("direct CMS queries: %+v, calls=%d", res, calls)
		}
	})
}
