package checks

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/state"
)

const (
	wpOldAdmin   = "1\tadmin\tadmin@example.com\t2019-03-02 08:11:05"
	wpBackdated  = "57\thelpdesk\thelpdesk@example.net\t2019-03-02 08:20:00"
	wpFirstUser  = "\t2019-03-02 08:11:05"
	wpFreshAdmin = "58\tnewdev\tnewdev@example.net\t2026-07-16 09:00:00"
)

// wpAdminSite serves the administrators of one WordPress site.
type wpAdminSite struct {
	creds    wpDBCreds
	admins   []string // the whole list
	recent   []string // what the last seven days hold, with the first user's date
	sessions string
	fail     func(query string) error
}

func newWPAdminSite(t *testing.T, st *state.Store) *wpAdminSite {
	t.Helper()
	s := &wpAdminSite{admins: []string{wpOldAdmin}}
	s.creds = wpDBCreds{dbHost: "localhost", dbName: "site", dbUser: "u", dbPass: "p", tablePrefix: "wp_",
		queryCtx: context.WithValue(context.Background(), wpAdminStoreKey{}, st)}
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, _ ...any) ([]string, error) {
		if s.fail != nil {
			if err := s.fail(query); err != nil {
				return s.admins, err
			}
		}
		switch {
		case strings.Contains(query, "DATE_SUB"):
			return s.recent, nil
		case wpAdminListQuery(query):
			return s.admins, nil
		case strings.Contains(query, "session_tokens") && s.sessions != "":
			return []string{s.sessions}, nil
		}
		return nil, nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	return s
}

func wpAdminListQuery(query string) bool {
	return strings.HasPrefix(query, "SELECT u.ID,") && !strings.Contains(query, "DATE_SUB")
}

// scan is one pass over the site with a query state of its own.
func (s *wpAdminSite) scan() []alert.Finding {
	creds := s.creds
	creds.queryState = new(dbQueryState)
	return checkWPUsers("alice", creds, "wp_")
}

// Whoever inserts an account in the database also chooses its date.
func TestWPAdminOutsideTheBaselineIsReportedWhateverItsDate(t *testing.T) {
	s := newWPAdminSite(t, newCrontabTestStore(t))
	if got := s.scan(); len(got) != 0 {
		t.Fatalf("the first run reported the administrators it found: %+v", got)
	}
	s.admins = append(s.admins, wpBackdated)
	got := s.scan()
	if len(got) != 1 || got[0].Check != "db_rogue_admin" || got[0].Severity != alert.High || got[0].DedupKey == "" {
		t.Fatalf("findings = %+v, want one High db_rogue_admin", got)
	}
	// Re-check reads these.
	for field, want := range map[string]string{
		"Account": "alice", "Database": "site", "Table prefix": "wp_", "User ID": "57",
		"Login": "helpdesk", "Email": "helpdesk@example.net", "Registered": "2019-03-02 08:20:00",
	} {
		if value := detailField(got[0].Details, field); value != want {
			t.Errorf("%s = %q, want %q in %q", field, value, want, got[0].Details)
		}
	}
	if !strings.HasPrefix(got[0].Message, "New WordPress administrator") || !strings.Contains(got[0].Message, "57") {
		t.Errorf("message = %q", got[0].Message)
	}
	if again := s.scan(); len(again) != 0 {
		t.Errorf("reported again: %+v", again)
	}
}

// A list that was not read to its end must not become the reference: every
// administrator missing from it would be new later, and one planted before
// the first whole list would pass for an old one.
func TestWPAdminBaselineNeedsAWholeList(t *testing.T) {
	overflow := make([]string, 0, cmsScanRowLimit+1)
	for i := range cmsScanRowLimit + 1 {
		overflow = append(overflow, fmt.Sprintf("%d\tuser\tuser@example.com\t2019-03-02 08:20:00", 1000+i))
	}
	for _, tc := range []struct {
		name  string
		first []string
		fail  func(string) error
	}{
		{"failed query", []string{wpOldAdmin}, func(query string) error {
			if wpAdminListQuery(query) {
				return errors.New("database unavailable")
			}
			return nil
		}},
		{"too many rows", overflow, nil},
		{"unusable row", []string{wpOldAdmin, "broken"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newWPAdminSite(t, newCrontabTestStore(t))
			ctx, collector := withIncompleteCheckCollector(s.creds.queryCtx)
			s.creds.queryCtx = ctx
			s.admins, s.fail = tc.first, tc.fail
			if got := s.scan(); len(got) != 0 {
				t.Fatalf("findings from a broken list: %+v", got)
			}
			if !collector.contains("db_content") {
				t.Error("the scan counts as complete")
			}
			s.admins, s.fail = []string{wpOldAdmin, wpBackdated}, nil
			if got := s.scan(); len(got) != 0 {
				t.Fatalf("the broken list became the reference: %+v", got)
			}
			s.admins = append(s.admins, wpFreshAdmin)
			if got := s.scan(); len(got) != 1 || detailField(got[0].Details, "User ID") != "58" {
				t.Fatalf("the first whole list did not become the reference: %+v", got)
			}
		})
	}
}

// One table that never answers must not keep the administrators of the site
// out of the baseline for good. Its failure still counts for the scan.
func TestWPAdminBaselineIgnoresFailuresOfOtherQueries(t *testing.T) {
	s := newWPAdminSite(t, newCrontabTestStore(t))
	scan := func(halted bool) []alert.Finding {
		creds := s.creds
		creds.queryState = &dbQueryState{failed: true, halted: halted}
		got := checkWPUsers("alice", creds, "wp_")
		if !creds.queryState.failed {
			t.Error("the earlier failure was forgotten")
		}
		return got
	}
	// A dead connection returns no rows, which is not an empty list.
	scan(true)
	if got := scan(false); len(got) != 0 {
		t.Fatalf("the unanswered query became the reference: %+v", got)
	}
	s.admins = append(s.admins, wpBackdated)
	if got := scan(false); len(got) != 1 {
		t.Fatalf("findings = %+v, want the new administrator", got)
	}
}

// The seven-day check says more about an administrator than the baseline, so
// one that both see is one finding. What it hides or plays down is not.
func TestWPAdminSeenByBothChecks(t *testing.T) {
	for _, tc := range []struct {
		name, admin, firstUser, sessions string
		want                             []alert.Severity
	}{
		{"recent", wpFreshAdmin, wpFirstUser, "", []alert.Severity{alert.Critical}},
		{"dated to the installation", wpFreshAdmin, "\t2026-07-16 08:59:00", "", []alert.Severity{alert.High}},
		{"with planted sessions", wpFreshAdmin, wpFirstUser, sessionTokensValue(repeat("203.0.113.7", 8)...), []alert.Severity{alert.Warning, alert.High}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newWPAdminSite(t, newCrontabTestStore(t))
			s.scan()
			s.admins, s.recent, s.sessions = append(s.admins, tc.admin), []string{tc.admin + tc.firstUser}, tc.sessions
			var got []alert.Severity
			for _, f := range s.scan() {
				got = append(got, f.Severity)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("severities %v, want %v", got, tc.want)
			}
			// It leaves the seven days as a known administrator.
			s.recent = nil
			if again := s.scan(); len(again) != 0 {
				t.Errorf("reported again: %+v", again)
			}
		})
	}
}

func TestDatabaseScanKeepsTheWPAdminBaseline(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	withCMSConfigOS(t, twoInstallWPOS(t))
	st := newTestStore(t)
	s := newWPAdminSite(t, st)
	scan := func(ctx context.Context) (rogue []alert.Finding) {
		for _, f := range CheckDatabaseContent(ctx, &config.Config{}, st) {
			if f.Check == "db_rogue_admin" {
				rogue = append(rogue, f)
			}
		}
		return rogue
	}
	if got := scan(context.Background()); len(got) != 0 {
		t.Fatalf("first run: %+v", got)
	}
	s.admins = append(s.admins, wpBackdated)
	// A scan that only shows its findings leaves them to the scheduled one.
	preview := context.WithValue(context.Background(), scanDryRunKey{}, true)
	for _, ctx := range []context.Context{preview, context.Background()} {
		got := scan(ctx)
		if len(got) != 2 || got[0].TenantID == got[1].TenantID || got[0].TenantID == "" {
			t.Fatalf("findings = %+v, want one for each account", got)
		}
	}
	if got := scan(context.Background()); len(got) != 0 {
		t.Errorf("reported again: %+v", got)
	}
}

// An interrupted scan drops its findings, so the next one must still see the
// administrators it found.
func TestInterruptedDatabaseScanKeepsNewWPAdmins(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	withCMSConfigOS(t, twoInstallWPOS(t))
	st := newTestStore(t)
	s := newWPAdminSite(t, st)
	scan := func(ctx context.Context, interrupt context.CancelFunc) (rogue int) {
		returned := make(chan struct{})
		check := namedCheck{"db_content", func(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
			defer close(returned)
			found := CheckDatabaseContent(ctx, cfg, st)
			if interrupt != nil && reports(found, "db_rogue_admin") {
				interrupt()
			}
			return found
		}}
		findings, _ := runParallelWithContext(ctx, &config.Config{}, st, []namedCheck{check}, "test", false)
		<-returned
		for _, f := range findings {
			if f.Check == "db_rogue_admin" {
				rogue++
			}
		}
		return rogue
	}
	if got := scan(context.Background(), nil); got != 0 {
		t.Fatalf("first run reported %d", got)
	}
	s.admins = append(s.admins, wpBackdated)
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	if got := scan(parent, cancel); got != 0 || parent.Err() == nil {
		t.Fatalf("the interrupted scan reported %d, interrupted: %v", got, parent.Err())
	}
	for _, want := range []int{2, 0} {
		if got := scan(context.Background(), nil); got != want {
			t.Fatalf("reported %d after the interruption, want %d", got, want)
		}
	}
}
