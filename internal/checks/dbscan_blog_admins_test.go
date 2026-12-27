package checks

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/state"
)

// blogAdminNetwork serves the administrators of the secondary blogs of one
// network, and whether the network lets anyone sign up.
type blogAdminNetwork struct {
	ctx    context.Context
	host   string
	signup []string
	admins []string
	lists  int
}

const (
	blogOldAdmin   = wpOldAdmin + wpFirstUser + "\t0\t0"
	blogBackdated  = wpBackdated + wpFirstUser + "\t0\t0"
	blogFreshAdmin = wpFreshAdmin + wpFirstUser + "\t1\t0"
)

func newBlogAdminNetwork(t *testing.T, st *state.Store) *blogAdminNetwork {
	t.Helper()
	n := &blogAdminNetwork{
		ctx:    context.WithValue(t.Context(), wpAdminStoreKey{}, st),
		host:   "localhost",
		signup: []string{"closed"}, admins: []string{blogOldAdmin},
	}
	withCapturedQueries(t, func(query string) []string {
		switch {
		case strings.Contains(query, "'registration'"):
			return n.signup
		case strings.Contains(query, "[0-9]+)_capabilities"):
			n.lists++
			return n.admins
		}
		return nil
	})
	return n
}

// scan returns the severity and user of each administrator finding, and
// whether the check was complete.
func (n *blogAdminNetwork) scan(ctx context.Context) (got []string, complete bool) {
	ctx, gaps := withIncompleteCheckCollector(ctx)
	creds := wpDBCreds{dbName: "network", dbHost: n.host, multisite: true, queryCtx: ctx,
		queryState: new(dbQueryState)}
	for _, f := range checkWPBlogAdmins("alice", creds, "wp_") {
		got = append(got, f.Severity.String()+" "+detailField(f.Details, "User ID"))
	}
	return got, !creds.queryState.failed && !gaps.contains("db_content")
}

func (n *blogAdminNetwork) expect(t *testing.T, name string, complete bool, want ...string) {
	t.Helper()
	if got, whole := n.scan(n.ctx); !slices.Equal(got, want) || whole != complete {
		t.Errorf("%s: findings %q (complete %t), want %q (%t)", name, got, whole, want, complete)
	}
}

func TestNewBlogAdminOfAClosedNetworkIsReportedOnce(t *testing.T) {
	n := newBlogAdminNetwork(t, newCrontabTestStore(t))
	n.admins = append(n.admins, "70\tyoung\ty@example.com\t2026-07-15 09:00:00"+wpFirstUser+"\t1\t0")
	n.expect(t, "first run", true)
	covered := "80\tnetadmin\tn@example.com\t2026-07-15 09:00:00" + wpFirstUser + "\t1"
	n.admins = append(n.admins, blogFreshAdmin, blogBackdated, covered+"\t1",
		"59\tsetup\ts@example.com\t2019-03-02 08:12:00"+wpFirstUser+"\t1\t0")
	preview := context.WithValue(n.ctx, scanDryRunKey{}, true)
	want := []string{"CRITICAL 58", "HIGH 57", "HIGH 59"}
	if got, _ := n.scan(preview); !slices.Equal(got, want) {
		t.Errorf("preview: %q, want %q", got, want)
	}
	n.expect(t, "new administrators", true, want...)
	// Someone who loses the network role is not new on the blog.
	n.admins[4] = covered + "\t0"
	n.expect(t, "again", true)
}

func TestBlogAdminFindingCanBeChecked(t *testing.T) {
	n := newBlogAdminNetwork(t, newCrontabTestStore(t))
	n.scan(n.ctx)
	n.admins = append(n.admins, blogBackdated)
	n.signup = []string{"open"}
	creds := wpDBCreds{dbName: "network", dbHost: "localhost", multisite: true, queryCtx: n.ctx, queryState: new(dbQueryState)}
	got := scanWPInstall(n.ctx, "alice", creds, "wp_")
	if len(got) != 2 {
		t.Fatalf("findings = %+v, want the administrator and the opened network", got)
	}
	for _, f := range got {
		if dbFindingAccount(f.Message, f.Details) != "alice" || detailField(f.Details, "Database") != "network" ||
			detailField(f.Details, "Table prefix") != "wp_" || f.DedupKey == "" {
			t.Errorf("the re-check cannot locate %+v", f)
		}
	}
}

// On a network with open sign-up everyone who starts a blog is its
// administrator.
func TestBlogAdminsOfAnOpenNetworkAreNotReported(t *testing.T) {
	n := newBlogAdminNetwork(t, newCrontabTestStore(t))
	n.signup = []string{"open"}
	n.expect(t, "first run", true)
	n.admins = append(n.admins, blogFreshAdmin)
	n.expect(t, "new blog", true)
	if n.lists != 0 {
		t.Errorf("read the administrators %d times", n.lists)
	}
	n.signup = []string{"closed"}
	n.expect(t, "closed", true)
	n.admins = append(n.admins, blogBackdated)
	n.expect(t, "new administrator", true, "HIGH 57")
}

// The account writes the setting. Opening the network must not hide an
// administrator added with it, and says that later ones are not reported.
func TestOpeningANetworkIsReported(t *testing.T) {
	for signup, complete := range map[string]bool{"open": true, "unknown": false} {
		t.Run(signup, func(t *testing.T) {
			n := newBlogAdminNetwork(t, newCrontabTestStore(t))
			n.expect(t, "first run", true)
			n.signup, n.admins = []string{signup}, append(n.admins, blogBackdated)
			preview := context.WithValue(n.ctx, scanDryRunKey{}, true)
			want := []string{"HIGH 57", "WARNING "}
			if got, _ := n.scan(preview); !slices.Equal(got, want) {
				t.Errorf("preview: %q, want %q", got, want)
			}
			n.expect(t, "opened", complete, want...)
			n.admins = append(n.admins, blogFreshAdmin)
			n.expect(t, "still open", complete)
			n.signup = []string{"closed"}
			n.expect(t, "closed again", true)
			n.signup = []string{signup}
			n.expect(t, "opened again", complete, "WARNING ")
		})
	}
}

// The account writes the database host. Another spelling of it is not a
// network that was never scanned.
func TestAnotherHostSpellingIsTheSameNetwork(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "LOCALHOST", "localhost:/run/./my.sock", "db.example.com"} {
		t.Run(host, func(t *testing.T) {
			n := newBlogAdminNetwork(t, newCrontabTestStore(t))
			n.expect(t, "first run", true)
			n.host, n.admins = host, append(n.admins, blogFreshAdmin)
			n.expect(t, "new administrator", true, "CRITICAL 58")
			n.host = "localhost"
			n.expect(t, "host changed back", true)
			n.host, n.signup = host, []string{"open"}
			n.expect(t, "opened", true, "WARNING ")
		})
	}
}

// The account can name a server of its own. Main site administrators there
// are recorded without a finding and must not make the same IDs known here.
func TestAnotherServerCannotMakeABlogAdminKnown(t *testing.T) {
	n := newBlogAdminNetwork(t, newCrontabTestStore(t))
	n.expect(t, "first run", true)
	n.host = "db.example.com"
	n.admins = []string{blogOldAdmin, strings.TrimSuffix(blogFreshAdmin, "0") + "1"}
	n.expect(t, "main site administrator elsewhere", true)
	n.admins[1] = blogFreshAdmin
	n.expect(t, "only a blog administrator elsewhere", true)
	n.host = "localhost"
	n.expect(t, "new administrator", true, "CRITICAL 58")
}

// A setting that could not be read must neither report nor forget anything.
func TestUnreadableSignupSettingKeepsTheBlogAdmins(t *testing.T) {
	n := newBlogAdminNetwork(t, newCrontabTestStore(t))
	n.expect(t, "first run", true)
	n.admins = append(n.admins, blogBackdated)
	n.signup = nil
	n.expect(t, "no answer", false)
	n.signup = []string{"closed"}
	n.expect(t, "readable again", true, "HIGH 57")
}

func TestPartialBlogAdminListIsNoReference(t *testing.T) {
	n := newBlogAdminNetwork(t, newCrontabTestStore(t))
	for i := range maxWPBlogAdmins {
		n.admins = append(n.admins, fmt.Sprintf("%d\tuser\tu@example.com\t2019-03-02 08:20:00%s\t0\t0", 1000+i, wpFirstUser))
	}
	n.expect(t, "too many rows", false)
	n.admins = []string{blogOldAdmin, "9\tbroken"}
	n.expect(t, "unusable row", false)
	n.admins = []string{blogOldAdmin, blogBackdated}
	n.expect(t, "first whole list", true)
	n.admins = []string{blogOldAdmin, blogFreshAdmin, "9\tbroken"}
	n.expect(t, "partial list", false, "CRITICAL 58")
	// The administrators of this scan were not all read, so the network
	// still counts as closed in the next one.
	n.signup = []string{"open"}
	n.expect(t, "opened", false, "CRITICAL 58", "WARNING ")
	n.admins = n.admins[:2]
	n.expect(t, "opened and whole", true, "CRITICAL 58", "WARNING ")
	n.expect(t, "still open", true)
}

func TestBlogAdminSeenThroughTwoLogins(t *testing.T) {
	n := newBlogAdminNetwork(t, newCrontabTestStore(t))
	n.scan(n.ctx)
	n.signup, n.admins = []string{"open"}, append(n.admins, blogBackdated)
	for _, delivered := range []bool{false, true} {
		ctx, claims := withCheckClaims(n.ctx)
		if got, _ := n.scan(ctx); !slices.Equal(got, []string{"HIGH 57", "WARNING "}) {
			t.Errorf("first login: %q", got)
		}
		if got, _ := n.scan(ctx); len(got) != 0 {
			t.Errorf("second login repeated %q", got)
		}
		claims.settle(delivered)
	}
	n.expect(t, "delivered", true)
}

// The operator's baseline accepts the network as it is.
func TestBaselineAcceptsAnOpenNetwork(t *testing.T) {
	st := newCrontabTestStore(t)
	n := newBlogAdminNetwork(t, st)
	n.expect(t, "first run", true)
	n.signup = []string{"open"}
	view := st.BeginBaseline()
	if got, _ := n.scan(context.WithValue(n.ctx, wpAdminStoreKey{}, view)); len(got) != 0 {
		t.Errorf("baseline: %q", got)
	}
	if err := view.CommitBaseline(nil); err != nil {
		t.Fatal(err)
	}
	n.expect(t, "after the baseline", true)
}

func TestVerifyBlogAdmin(t *testing.T) {
	const details = "Database: alice_wp\nTable prefix: wp_\nUser ID: 9"
	for _, multisite := range []bool{true, false} {
		for _, listed := range []bool{true, false} {
			withMultiWPVerifyDiscovery(t, []wpVerifySite{{account: "alice", path: "/home/alice/public_html/wp-config.php", dbName: "alice_wp", multisite: multisite}})
			withSiteQuery(t, func(_, query string, args ...any) ([]string, error) {
				if listed && strings.Contains(query, "[0-9]+)_capabilities") && slices.Contains(args, any("9")) {
					return []string{"9"}, nil
				}
				return nil, nil
			})
			res := verifyDBRogueAdmin("(account: alice)", details)
			if !res.Checked || res.Resolved == (multisite && listed) {
				t.Errorf("multisite=%t, listed=%t: %+v", multisite, listed, res)
			}
		}
	}
}

// A single site has no table with network settings.
func TestOnlyANetworkIsAskedForItsBlogAdmins(t *testing.T) {
	for _, multisite := range []bool{true, false} {
		queries := withCapturedQueries(t, func(string) []string { return nil })
		ctx := context.WithValue(t.Context(), wpAdminStoreKey{}, newCrontabTestStore(t))
		scanWPInstall(ctx, "alice", wpDBCreds{dbName: "n", multisite: multisite, queryCtx: ctx, queryState: new(dbQueryState)}, "wp_")
		if got := strings.Contains(strings.Join(*queries, "\n"), "'registration'"); got != multisite {
			t.Errorf("multisite=%t: read the network settings: %t", multisite, got)
		}
	}
}

// A timeout ends the scan of an install. The widest query must not cost the
// secondary blogs their content scan.
func TestBlogContentIsReadBeforeTheBlogAdmins(t *testing.T) {
	ctx := context.WithValue(t.Context(), wpAdminStoreKey{}, newCrontabTestStore(t))
	creds := wpDBCreds{dbName: "n", multisite: true, queryCtx: ctx, queryState: new(dbQueryState)}
	contents, admins := 0, 0
	withCapturedQueries(t, func(query string) []string {
		switch {
		case strings.Contains(query, "SELECT blog_id FROM"):
			return []string{"2"}
		case strings.Contains(query, "'registration'"):
			return []string{"closed"}
		case strings.Contains(query, "[0-9]+)_capabilities"):
			admins++
			creds.queryState.record("blog_admins", context.DeadlineExceeded)
		case strings.Contains(query, "wp_2_posts") && admins == 0:
			contents++
		}
		return nil
	})
	scanWPInstall(ctx, "alice", creds, "wp_")
	if contents == 0 || admins == 0 {
		t.Fatalf("content queries before the administrators = %d, administrator queries = %d", contents, admins)
	}
}

func TestBlogAdminFreshInventoryForgetsAbsentUsers(t *testing.T) {
	for _, mode := range []string{"closed again", "explicit baseline"} {
		t.Run(mode, func(t *testing.T) {
			st := newCrontabTestStore(t)
			n := newBlogAdminNetwork(t, st)
			n.admins = append(n.admins, blogBackdated, strings.TrimSuffix(blogFreshAdmin, "0")+"1")
			n.expect(t, "first run", true)
			n.admins = []string{blogOldAdmin}
			if mode == "closed again" {
				n.signup = []string{"open"}
				n.expect(t, "opened", true, "WARNING ")
				n.signup = []string{"closed"}
				n.expect(t, "new inventory", true)
			} else {
				view := st.BeginBaseline()
				if got, complete := n.scan(context.WithValue(n.ctx, wpAdminStoreKey{}, view)); len(got) != 0 || !complete {
					t.Fatalf("baseline: %q, complete %t", got, complete)
				}
				if err := view.CommitBaseline(nil); err != nil {
					t.Fatal(err)
				}
			}
			n.admins = append(n.admins, blogBackdated, blogFreshAdmin)
			n.expect(t, "returning users", true, "HIGH 57", "CRITICAL 58")
			n.expect(t, "already reported", true)
		})
	}
}

func TestBlogAdminDelayedOpeningCannotReplaceNewInventory(t *testing.T) {
	n := newBlogAdminNetwork(t, newCrontabTestStore(t))
	n.expect(t, "first run", true)
	n.signup = []string{"open"}
	ctx, pending := withCheckClaims(n.ctx)
	if got, complete := n.scan(ctx); !slices.Equal(got, []string{"WARNING "}) || !complete {
		t.Fatalf("delayed opening: %q, complete %t", got, complete)
	}
	n.expect(t, "opened", true, "WARNING ")
	n.signup = []string{"closed"}
	n.expect(t, "closed again", true)
	pending.settle(true)
	n.admins = append(n.admins, blogFreshAdmin)
	n.expect(t, "new administrator", true, "CRITICAL 58")
}

// While the first query is still running, a second scan records its list.
func TestBlogAdminOverlappingFirstScans(t *testing.T) {
	n := newBlogAdminNetwork(t, newCrontabTestStore(t))
	first := true
	withCapturedQueries(t, func(query string) []string {
		if query == wpSignupQuery("wp_") {
			return []string{"closed"}
		}
		if first {
			first = false
			n.expect(t, "earlier completion", true)
			return []string{blogOldAdmin, blogFreshAdmin}
		}
		return []string{blogOldAdmin}
	})
	n.expect(t, "later completion", true, "CRITICAL 58")
}

func TestBlogAdminEarlierQueryKeepsNewBaseline(t *testing.T) {
	st := newCrontabTestStore(t)
	n := newBlogAdminNetwork(t, st)
	n.expect(t, "first run", true)
	rebaseline := true
	withCapturedQueries(t, func(query string) []string {
		if query == wpSignupQuery("wp_") {
			return []string{"closed"}
		}
		if rebaseline {
			rebaseline = false
			view := st.BeginBaseline()
			if got, complete := n.scan(context.WithValue(n.ctx, wpAdminStoreKey{}, view)); len(got) != 0 || !complete {
				t.Fatalf("baseline: %q, complete %t", got, complete)
			}
			if err := view.CommitBaseline(nil); err != nil {
				t.Fatal(err)
			}
		}
		return []string{blogOldAdmin, blogFreshAdmin}
	})
	n.expect(t, "earlier query against replacement baseline", true)
	n.expect(t, "after the earlier query finished", true)
}

func TestBlogAdminWarningSharesNetworkIdentity(t *testing.T) {
	n := newBlogAdminNetwork(t, newCrontabTestStore(t))
	n.expect(t, "first run", true)
	n.signup = []string{"open"}
	preview := context.WithValue(n.ctx, scanDryRunKey{}, true)
	var key string
	for _, host := range []string{"localhost", "LOCALHOST"} {
		creds := wpDBCreds{dbName: "network", dbHost: host, multisite: true, queryCtx: preview}
		got := checkWPBlogAdmins("alice", creds, "wp_")
		if len(got) != 1 || got[0].DedupKey == "" || key != "" && got[0].DedupKey != key {
			t.Fatalf("warning for %s = %+v, previous key %q", host, got, key)
		}
		key = got[0].DedupKey
	}
}

func TestBlogAdminAliasesReportOnceBeforeDelivery(t *testing.T) {
	n := newBlogAdminNetwork(t, newCrontabTestStore(t))
	n.expect(t, "first run", true)
	n.admins = append(n.admins, blogBackdated)
	ctx, pending := withCheckClaims(n.ctx)
	if got, _ := n.scan(ctx); !slices.Equal(got, []string{"HIGH 57"}) {
		t.Fatalf("first login: %q", got)
	}
	n.host = "LOCALHOST"
	if got, _ := n.scan(ctx); len(got) != 0 {
		t.Errorf("alias repeated %q", got)
	}
	pending.settle(false)
	n.expect(t, "after interruption", true, "HIGH 57")
}

func TestBlogAdminInvalidRegistrationIsCritical(t *testing.T) {
	n := newBlogAdminNetwork(t, newCrontabTestStore(t))
	n.expect(t, "first run", true)
	n.admins = append(n.admins, "85\tstaff\tstaff@example.com\t2019-00-01 00:00:00"+wpFirstUser+"\t0\t0")
	n.expect(t, "invalid date", true, "CRITICAL 85")
}

func TestVerifyBlogSignupWarning(t *testing.T) {
	n := newBlogAdminNetwork(t, newCrontabTestStore(t))
	n.expect(t, "first run", true)
	n.signup = []string{"open"}
	creds := wpDBCreds{dbName: "network", dbHost: n.host, multisite: true, queryCtx: n.ctx}
	got := checkWPBlogAdmins("alice", creds, "wp_")
	if len(got) != 1 || got[0].Check != "db_rogue_admin" {
		t.Fatalf("opening findings = %+v", got)
	}
	withMultiWPVerifyDiscovery(t, []wpVerifySite{{account: "alice", path: "/home/alice/public_html/wp-config.php", dbName: "network", multisite: true}})
	for _, tc := range []struct {
		setting           string
		checked, resolved bool
	}{
		{"closed", true, true}, {"open", true, false}, {"unknown", true, false}, {"error", false, false},
	} {
		t.Run(tc.setting, func(t *testing.T) {
			withSiteQuery(t, func(_, query string, args ...any) ([]string, error) {
				if query != wpSignupQuery("wp_") {
					t.Fatalf("unexpected query %s", query)
				}
				if tc.setting == "error" {
					return nil, context.DeadlineExceeded
				}
				return []string{tc.setting}, nil
			})
			res := verifyDBRogueAdmin(got[0].Message, got[0].Details)
			if res.Checked != tc.checked || res.Resolved != tc.resolved {
				t.Errorf("result = %+v, want checked %t, resolved %t", res, tc.checked, tc.resolved)
			}
		})
	}
}
