package checks

import (
	"context"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func TestEmailPasswordIncompleteScanPreservesFindingsAndRetries(t *testing.T) {
	db := withTestStore(t)
	withWeakPasswords(t, []string{"fixture-secret-123"})
	withTestHIBP(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	path := t.TempDir() + "/shadow"
	withMockOS(t, &mockOS{
		glob: func(string) ([]string, error) { return []string{"/home/alice/etc/example.test/shadow"}, nil },
		open: func(string) (*os.File, error) { return os.Open(path) },
	})
	s := newCrontabTestStore(t)
	s.SetLatestFindings([]alert.Finding{{Check: "email_weak_password", Severity: alert.Critical, Message: "prior weak password"}})
	cfg := &config.Config{}
	cfg.EmailProtection.PasswordCheckIntervalMin = 1440
	const key = "email:pwaudit:alice:mailbox@example.test"
	for _, stored := range []string{"{UNKNOWN}private-fixture", "$6$rounds=1000001$salt$" + strings.Repeat("a", 86), "{SHA}invalid"} {
		// Each hash type is exercised on its own run, so the interval the
		// previous iteration stamped must not skip this one.
		if err := db.SetEmailPWLastRefresh(time.Time{}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("mailbox:"+stored+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		oldFP := hashFingerprint(stored)
		if err := db.SetMetaString(key, oldFP); err != nil {
			t.Fatal(err)
		}
		findings, purge := runParallel(cfg, s, []namedCheck{{"email_weak_password", CheckEmailPasswords}}, "deep", false)
		StoreLatestScanFindings(s, purge, findings)
		got := s.LatestFindings()
		counts := make(map[string]int)
		for _, f := range got {
			counts[f.Check]++
		}
		if len(got) != 2 || counts["email_weak_password"] != 1 || counts["email_password_audit_incomplete"] != 1 {
			t.Fatalf("incomplete scan lost prior findings or accumulated status rows: %+v", got)
		}
		if db.GetMetaString(key) != oldFP {
			t.Fatal("incomplete scan recorded successful verification")
		}
		// These three hashes are unauditable by construction, not transient.
		// Rerunning cannot change the outcome, so the scan stamps its refresh
		// and honours the interval instead of redoing every mailbox next
		// cycle; the warning above is what keeps them visible.
		if db.GetEmailPWLastRefresh().IsZero() {
			t.Fatal("a scan whose only failures are unauditable hashes did not stamp its refresh, so the whole mailbox set is re-verified every cycle")
		}
		for cycle := 0; cycle < 2; cycle++ {
			ctx, gaps := WithCoverageGaps(context.Background())
			findings, purge := runParallelWithContext(ctx, cfg, s, []namedCheck{{"email_weak_password", CheckEmailPasswords}}, "deep", false)
			if len(findings) != 0 || len(purge) != 0 {
				t.Fatalf("skipped cycle returned findings=%+v purge=%v", findings, purge)
			}
			if !gaps.Snapshot().IncompleteChecks["email_password_audit_incomplete"] {
				t.Fatal("skipped warning is not protected by scan coverage")
			}
			StoreLatestScanFindingsWithCoverage(s, purge, findings, gaps.Snapshot())
			if latest := s.LatestFindings(); !reflect.DeepEqual(latest, got) {
				t.Fatalf("skipped cycle changed findings: got %+v, want %+v", latest, got)
			}
		}
	}
	if err := db.SetEmailPWLastRefresh(time.Time{}); err != nil {
		t.Fatal(err)
	}
	// A supported hash must be retried even if an earlier version cached it.
	const recovered = "{PLAIN}fixture-secret-123"
	if err := os.WriteFile(path, []byte("mailbox:"+recovered+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := db.SetMetaString(key, hashFingerprint(recovered)); err != nil {
		t.Fatal(err)
	}
	findings, purge := runParallel(cfg, s, []namedCheck{{"email_weak_password", CheckEmailPasswords}}, "deep", false)
	StoreLatestScanFindings(s, purge, findings)
	got := s.LatestFindings()
	if len(got) != 1 || got[0].Check != "email_weak_password" || got[0].Mailbox != "mailbox@example.test" {
		t.Fatalf("recovery did not replace old state with confirmed weakness: %+v", got)
	}
	if !strings.HasPrefix(db.GetMetaString(key), "weak:v3:"+hashFingerprint(recovered)+"\n") || db.GetEmailPWLastRefresh().IsZero() {
		t.Fatal("complete scan failed to record verification")
	}
}

func TestEmailPasswordUnsupportedHashDoesNotPreventOtherMailboxes(t *testing.T) {
	withTestStore(t)
	withWeakPasswords(t, []string{"fixture-secret-123"})
	withTestHIBP(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	path := t.TempDir() + "/shadow"
	if err := os.WriteFile(path, []byte("unknown:{UNKNOWN}private-fixture\nknown:{PLAIN}fixture-secret-123\n"), 0600); err != nil {
		t.Fatal(err)
	}
	withMockOS(t, &mockOS{
		glob: func(string) ([]string, error) { return []string{"/home/alice/etc/example.test/shadow"}, nil },
		open: func(string) (*os.File, error) { return os.Open(path) },
	})
	ctx, incomplete := withIncompleteCheckCollector(context.Background())
	findings := CheckEmailPasswords(ctx, &config.Config{}, nil)
	counts := make(map[string]int)
	for _, f := range findings {
		counts[f.Check]++
	}
	if len(findings) != 2 || counts["email_weak_password"] != 1 || counts["email_password_audit_incomplete"] != 1 || !incomplete.contains("email_weak_password") {
		t.Fatalf("partial audit returned %+v", findings)
	}
}

// A weak password stays reported until it changes. The audit used to accept a
// hash it had already found weak, so the next one retired the finding.
func TestWeakEmailPasswordStaysReportedUntilChanged(t *testing.T) {
	db := withTestStore(t)
	withWeakPasswords(t, []string{"fixture-secret-123"})
	lookups := 0
	withTestHIBP(t, func(w http.ResponseWriter, _ *http.Request) {
		if lookups++; lookups > 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("0:0"))
	})
	h := newTrackedHost(t)
	shadow := "/home/alice/etc/example.test/shadow"
	const key = "email:pwaudit:alice:mailbox@example.test"
	const weak = "{PLAIN}fixture-secret-123"
	h.write(shadow, "mailbox:"+weak+"\n")
	// An earlier version recorded the weak hash as audited.
	if err := db.SetMetaString(key, "v2:"+hashFingerprint(weak)); err != nil {
		t.Fatal(err)
	}
	s := newCrontabTestStore(t)
	audit := func() []alert.Finding {
		t.Helper()
		if err := db.SetEmailPWLastRefresh(time.Time{}); err != nil {
			t.Fatal(err)
		}
		findings, purge := runParallel(&config.Config{}, s, []namedCheck{{"email_weak_password", CheckEmailPasswords}}, "deep", true)
		StoreLatestScanFindings(s, purge, findings)
		return s.LatestFindings()
	}
	first := audit()
	if len(first) != 1 || first[0].Check != "email_weak_password" {
		t.Fatalf("first audit = %+v, want the weak password", first)
	}
	for range 2 {
		next := audit()
		if len(next) != 1 || next[0].Key() != first[0].Key() || next[0].Severity != first[0].Severity ||
			next[0].Mailbox != first[0].Mailbox || next[0].Domain != first[0].Domain {
			t.Fatalf("repeated audit = %+v, want the same finding %+v", next, first)
		}
	}
	if lookups != 1 {
		t.Errorf("breach lookups = %d, want one for an unchanged password", lookups)
	}
	h.write(shadow, "mailbox:{PLAIN}hT7#vq-unlisted-Zp2\n")
	if got := audit(); len(got) != 0 {
		t.Fatalf("after the change = %+v, want none", got)
	}
	h.write(shadow, "mailbox:"+weak+"\n")
	if got := audit(); len(got) != 1 {
		t.Fatalf("weak again = %+v, want one finding", got)
	}

	// A baseline accepts the passwords of the moment, not the next ones.
	h.baseline(CheckEmailPasswords)
	if got := CheckEmailPasswords(context.Background(), &config.Config{}, nil); len(got) != 0 {
		t.Fatalf("after a baseline = %+v, want none", got)
	}
}

func TestWeakEmailPasswordNamesMailboxOnEveryHomeRoot(t *testing.T) {
	for _, root := range []string{"/home", "/home2", "/srv/accounts/home", "/data"} {
		t.Run(root, func(t *testing.T) {
			withAccountHomeRoots(t, "/home", "/home2", "/srv/accounts/home", "/data")
			withTestStore(t)
			withWeakPasswords(t, []string{"fixture-secret-123"})
			withTestHIBP(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("0:0")) })
			h := newTrackedHost(t)
			h.write(root+"/alice/etc/example.test/shadow", "mailbox:{PLAIN}fixture-secret-123\n")
			got := h.scan(CheckEmailPasswords)
			if len(got) != 1 || got[0].Message != "Weak email password for mailbox@example.test (account: alice)" || got[0].Domain != "example.test" {
				t.Fatalf("findings = %+v, want mailbox@example.test of alice", got)
			}
		})
	}
}

// The passwords tried follow the calendar, so a password found strong one year
// can be a guess the next. One a baseline accepted stays accepted.
func TestEmailPasswordIsVerifiedAgainNextYear(t *testing.T) {
	year := 2026
	previous := currentYear
	currentYear = func() int { return year }
	t.Cleanup(func() { currentYear = previous })
	lookups := 0
	withTestHIBP(t, func(w http.ResponseWriter, _ *http.Request) { lookups++; _, _ = w.Write([]byte("0:0")) })
	setup := func(t *testing.T) (*trackedHost, func() []alert.Finding) {
		withTestStore(t)
		withWeakPasswords(t, nil)
		h := newTrackedHost(t)
		h.write("/home/alice/etc/example.test/shadow", "mailbox:{PLAIN}Mailbox2029\n")
		year = 2026
		return h, func() []alert.Finding { return h.scan(CheckEmailPasswords) }
	}
	t.Run("found once in range", func(t *testing.T) {
		_, scan := setup(t)
		for range 2 {
			if got := scan(); len(got) != 0 {
				t.Fatalf("out of range = %+v, want none", got)
			}
		}
		for _, year = range []int{2027, 2028, 2032} {
			if got := scan(); len(got) != 1 || got[0].Check != "email_weak_password" {
				t.Fatalf("in %d = %+v, want the weak password until it changes", year, got)
			}
		}
		if lookups != 1 {
			t.Errorf("breach lookups = %d, want one for an unchanged password", lookups)
		}
	})
	t.Run("strong password when a baseline ran", func(t *testing.T) {
		h, scan := setup(t)
		for range 2 {
			h.baseline(CheckEmailPasswords)
		}
		year = 2027
		if got := scan(); len(got) != 1 {
			t.Fatalf("findings = %+v, want the password that came into range", got)
		}
	})
	t.Run("weak password a baseline accepted", func(t *testing.T) {
		h, scan := setup(t)
		year = 2027
		for range 2 {
			h.baseline(CheckEmailPasswords)
		}
		for _, year = range []int{2027, 2028} {
			if got := scan(); len(got) != 0 {
				t.Fatalf("in %d = %+v, want the accepted password quiet", year, got)
			}
		}
	})
}
