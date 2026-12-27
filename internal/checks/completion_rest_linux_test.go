package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

// runWithState runs a check against state that lasts from one scan to the next.
func runWithState(t *testing.T, name string, st *state.Store) ([]alert.Finding, bool) {
	t.Helper()
	ctx, collector := withIncompleteCheckCollector(context.Background())
	found := scheduledCheck(t, name)(ctx, inputHostConfig(), st)
	return found, collector.contains(name)
}

func openTestState(t *testing.T) *state.Store {
	t.Helper()
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// The stored position in a log must not move past text that nobody read.
func TestUnreadAutoSSLLogIsReportedByTheNextScan(t *testing.T) {
	for _, input := range []string{"open /var/cpanel/logs/autossl/b.log", "read from /var/cpanel/logs/autossl/b.log"} {
		h, st := newFullInputHost(t), openTestState(t)
		runWithState(t, "ssl_certs", st)
		h.write(t, "/etc/userdomains", "example.com: alice\nb.example.com: alice\n")
		h.write(t, "/var/cpanel/logs/autossl/b.log", "certificate installed for b.example.com\n")
		if err := os.Remove(filepath.Join(h.root, "var/cpanel/logs/autossl/a.log")); err != nil {
			t.Fatal(err)
		}
		h.write(t, "/var/cpanel/logs/autossl/b2.txt", "")
		if err := os.Chtimes(filepath.Join(h.root, "var/cpanel/logs/autossl/b2.txt"), time.Unix(1, 0), time.Unix(1, 0)); err != nil {
			t.Fatal(err)
		}
		h.failing = input
		if found, incomplete := runWithState(t, "ssl_certs", st); !incomplete || len(found) != 0 {
			t.Fatalf("%s fails: incomplete = %v, findings %v", input, incomplete, found)
		}
		h.failing = ""
		if found, incomplete := runWithState(t, "ssl_certs", st); incomplete || len(found) != 1 {
			t.Fatalf("after %s: incomplete = %v, findings %v, want the certificate", input, incomplete, found)
		}
		if found, _ := runWithState(t, "ssl_certs", st); len(found) != 0 {
			t.Fatalf("the certificate is reported twice: %v", found)
		}
	}
}

// Without the definition of MariaDB's own socket account its row looks like a
// new superuser, and its return like another change.
func TestLostMariaDBAccountLookupIsNotAChangeOfSuperusers(t *testing.T) {
	st := openTestState(t)
	var lookup error
	users := []string{"mysql\tlocalhost", "ops\tlocalhost"}
	mysqlclient.SetRootQueryForTest(func(_ context.Context, _, query string, _ ...any) ([]string, error) {
		if query == stockMariaDBAccountQuery {
			return []string{"1"}, lookup
		}
		return slices.Clone(users), nil
	})
	t.Cleanup(func() { mysqlclient.SetRootQueryForTest(nil) })
	runWithState(t, "mysql_users", st)

	lookup = context.DeadlineExceeded
	if found, incomplete := runWithState(t, "mysql_users", st); !incomplete || len(found) != 0 {
		t.Errorf("lookup fails: incomplete = %v, findings %v", incomplete, found)
	}
	lookup = nil
	if found, incomplete := runWithState(t, "mysql_users", st); incomplete || len(found) != 0 {
		t.Errorf("lookup works again: incomplete = %v, findings %v", incomplete, found)
	}
	// A superuser added meanwhile is still reported, by this scan and with the
	// verified list by the next one.
	users, lookup = append(users, "rogue\tlocalhost"), context.DeadlineExceeded
	if found, incomplete := runWithState(t, "mysql_users", st); !incomplete || len(found) != 1 || !strings.Contains(found[0].Details, "rogue") {
		t.Errorf("new superuser during a lost lookup: incomplete = %v, findings %v", incomplete, found)
	}
	lookup = nil
	if found, _ := runWithState(t, "mysql_users", st); len(found) != 1 || !strings.Contains(found[0].Details, "rogue") {
		t.Errorf("new superuser after a lost lookup: findings %v", found)
	}
	// MySQL has no such table, and there the account is for the operator to judge.
	lookup = &mysql.MySQLError{Number: 1146}
	if found, incomplete := runWithState(t, "mysql_users", st); incomplete || len(found) != 1 {
		t.Errorf("no such table: incomplete = %v, findings %v, want the account reported", incomplete, found)
	}
}

// Without its mode CageFS would look absent and every account unprotected.
func TestUnreadableCageFSModeFlagsNobody(t *testing.T) {
	h := newFullInputHost(t)
	h.failing = "read /etc/cagefs/cagefs.mp"
	if found, incomplete := runWithState(t, "open_basedir", openTestState(t)); !incomplete || len(found) != 0 {
		t.Errorf("incomplete = %v, findings %v", incomplete, found)
	}
}

// A container or a kernel without audit refuses auditctl at every scan.
func TestRefusedAuditctlDoesNotKeepHealthIncomplete(t *testing.T) {
	h := newFullInputHost(t)
	answers := h.commands
	h.commands = func(call string) ([]byte, error) {
		if strings.HasPrefix(call, "auditctl") {
			return nil, exitStatus(1)
		}
		return answers(call)
	}
	if _, incomplete := runWithState(t, "health", openTestState(t)); incomplete {
		t.Error("a refusal keeps the check incomplete for ever")
	}
}

func TestTransientScanTellsADeadServerFromADeadSite(t *testing.T) {
	refused := &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}
	for name, tc := range map[string]struct {
		site, server error
		incomplete   bool
	}{
		"wrong password":         {site: &mysql.MySQLError{Number: 1045}, server: errors.New("must not be asked")},
		"remote server is gone":  {site: context.DeadlineExceeded},
		"no local server":        {site: refused, server: refused},
		"local server is hung":   {site: context.DeadlineExceeded, server: context.DeadlineExceeded, incomplete: true},
		"server refuses us both": {site: context.DeadlineExceeded, server: &mysql.MySQLError{Number: 1045}},
	} {
		newFullInputHost(t)
		mysqlclient.SetPerAccountQueryForTest(func(context.Context, mysqlclient.Creds, string, ...any) ([]string, error) { return nil, tc.site })
		mysqlclient.SetRootQueryForTest(func(context.Context, string, string, ...any) ([]string, error) { return nil, tc.server })
		if _, incomplete := runWithState(t, "perf_wp_transients", openTestState(t)); incomplete != tc.incomplete {
			t.Errorf("%s: incomplete = %v, want %v", name, incomplete, tc.incomplete)
		}
	}
}

// The rules an operator excluded decide which denials count.
func TestModSecAuditWithoutItsExclusionsIsIncomplete(t *testing.T) {
	newFullInputHost(t)
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	previous := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() { store.SetGlobal(previous) })
	if _, incomplete := runWithState(t, "modsec_audit", openTestState(t)); !incomplete {
		t.Error("complete although the exclusions cannot be read")
	}
}

func TestReadFileHeadReportsAFailedRead(t *testing.T) {
	h := newInputHost(t)
	h.write(t, "/x", "abc")
	h.write(t, "/empty", "")
	if got, err := readFileHead("/x", 2); err != nil || string(got) != "ab" {
		t.Errorf("head = %q, %v", got, err)
	}
	if got, err := readFileHead("/empty", 2); err != nil || got != nil {
		t.Errorf("empty file = %q, %v, want no data and no error", got, err)
	}
	h.failing = "read from /x"
	if _, err := readFileHead("/x", 2); err == nil {
		t.Error("a failed read is reported as an empty file")
	}
}

// MySQL can refuse the MariaDB lookup before it looks for the table. The
// answer is the same: this is not MariaDB's stock account.
func TestServerWithoutMariaDBAccountLookupIsAnAnswer(t *testing.T) {
	for code, incomplete := range map[uint16]bool{1046: false, 1054: false, 1064: false, 1146: false, 1305: false, 1040: true, 1205: true} {
		mysqlclient.SetRootQueryForTest(func(_ context.Context, _, query string, _ ...any) ([]string, error) {
			if query == stockMariaDBAccountQuery {
				return nil, &mysql.MySQLError{Number: code}
			}
			return []string{"mysql\tlocalhost"}, nil
		})
		t.Cleanup(func() { mysqlclient.SetRootQueryForTest(nil) })
		if found, got := runWithState(t, "mysql_users", openTestState(t)); got != incomplete || len(found) != 1 {
			t.Errorf("error %d: incomplete = %v, findings %v, want incomplete = %v and the account reported", code, got, found, incomplete)
		}
	}
}

// The account names the directory. A name that is no valid glob pattern must
// neither hide the plugin nor hold the check back.
func TestNulledPluginInADirectoryNamedLikeAPattern(t *testing.T) {
	for _, dir := range []string{"[x", "[ab]", `a\`, "a*b"} {
		h := newFullInputHost(t)
		h.write(t, "/home/alice/public_html/wp-content/plugins/"+dir+"/a.php", "<?php // nulled by x\n")
		if found, incomplete := runWithState(t, "nulled_plugins", openTestState(t)); incomplete || len(found) != 1 {
			t.Errorf("%q: incomplete = %v, findings %v", dir, incomplete, found)
		}
	}
}

// Reading some kernel files fails or never ends, and an account can link to
// one from its own site.
func TestLinkToAKernelFileIsNotAFailedRead(t *testing.T) {
	link := filepath.Join(t.TempDir(), "a.php")
	if err := os.Symlink("/proc/self/mem", link); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(link); err == nil || tenantReadFailed(err) {
		t.Errorf("a plain read of the link counts as a failure of the host: %v", err)
	}
	if _, err := readFileHead(link, 10); !errors.Is(err, errNonRegularFile) {
		t.Errorf("readFileHead opens the kernel file: %v", err)
	}
	withInventoryPanel(t, platform.PanelCPanel)
	if _, err := readWPPerformanceFile(link, nil); !errors.Is(err, errNonRegularFile) {
		t.Errorf("readWPPerformanceFile opens the kernel file: %v", err)
	}
	ctx, collector := withIncompleteCheckCollector(context.Background())
	markPanelReadError(ctx, "perf_wp_transients", &os.PathError{Op: "open", Path: "x", Err: syscall.EAGAIN})
	if collector.contains("perf_wp_transients") {
		t.Error("a lease on the account's own file keeps the check incomplete")
	}
	if !tenantReadFailed(&os.PathError{Op: "read", Path: t.TempDir(), Err: syscall.EIO}) {
		t.Error("a disk error counts as the account's own doing")
	}
}
