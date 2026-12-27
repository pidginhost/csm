package checks

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/platform"
)

func TestAutoSSLTracksUnreadLogsAcrossRotation(t *testing.T) {
	const dir = "/var/cpanel/logs/autossl/"
	h, st := newFullInputHost(t), openTestState(t)
	runWithState(t, "ssl_certs", st)
	h.write(t, "/etc/userdomains", "example.com: alice\nb.example.com: alice\nc.example.com: alice\nd.example.com: alice\n")
	h.write(t, dir+"b", "certificate installed for b.example.com\n")
	h.write(t, dir+"c", "certificate issued for c.example.com\n")
	h.failing = "open " + dir + "b"
	if got, incomplete := runWithState(t, "ssl_certs", st); !incomplete || len(got) != 1 || got[0].Details != "certificate issued for c.example.com" {
		t.Errorf("one unread log: incomplete=%v, got %+v", incomplete, got)
	}
	h.failing = ""
	if err := os.Remove(filepath.Join(h.root, dir, "a.log")); err != nil {
		t.Fatal(err)
	}
	h.write(t, dir+"d", "certificate issued for d.example.com\n")
	got, incomplete := runWithState(t, "ssl_certs", st)
	var lines []string
	for _, f := range got {
		lines = append(lines, f.Details)
	}
	if incomplete || !slices.Equal(lines, []string{"certificate installed for b.example.com", "certificate issued for d.example.com"}) {
		t.Errorf("after rotation: incomplete=%v, got %v", incomplete, lines)
	}
	if got, incomplete := runWithState(t, "ssl_certs", st); incomplete || len(got) != 0 {
		t.Errorf("unchanged logs: incomplete=%v, got %+v", incomplete, got)
	}
}

// The first scan after the upgrade records the domains this host has.
func TestAutoSSLUpgradesCountWithoutReplayingHistory(t *testing.T) {
	h, st := newFullInputHost(t), openTestState(t)
	st.SetRaw("_ssl_autossl_count", "1")
	const dir = "/var/cpanel/logs/autossl/"
	h.write(t, "/etc/userdomains", "example.com: alice\nb.example.com: alice\n")
	h.write(t, dir+"b", "certificate installed for b.example.com\n")
	if got, incomplete := runWithState(t, "ssl_certs", st); incomplete || len(got) != 0 {
		t.Fatalf("first scan: incomplete=%v, got %+v", incomplete, got)
	}
	if err := os.Remove(filepath.Join(h.root, dir, "b")); err != nil {
		t.Fatal(err)
	}
	h.write(t, "/etc/userdomains", "example.com: alice\nb.example.com: alice\nc.example.com: alice\n")
	h.write(t, dir+"c", "certificate installed for c.example.com\n")
	if got, incomplete := runWithState(t, "ssl_certs", st); incomplete || len(got) != 1 || got[0].Details != "certificate installed for c.example.com" {
		t.Errorf("same count: incomplete=%v, got %+v", incomplete, got)
	}
}

func TestUnverifiedNewLocalSuperuserRemainsVisible(t *testing.T) {
	st := openTestState(t)
	const local = "mysql\tlocalhost"
	var users []string
	var lookup error
	mysqlclient.SetRootQueryForTest(func(_ context.Context, _, query string, _ ...any) ([]string, error) {
		if query == stockMariaDBAccountQuery {
			return nil, lookup
		}
		return slices.Clone(users), nil
	})
	t.Cleanup(func() { mysqlclient.SetRootQueryForTest(nil) })
	runWithState(t, "mysql_users", st)
	users, lookup = []string{local}, context.DeadlineExceeded
	if got, incomplete := runWithState(t, "mysql_users", st); !incomplete || len(got) != 1 || !strings.Contains(got[0].Details, local) {
		t.Errorf("new account during failed lookup: incomplete=%v, got %+v", incomplete, got)
	}
	lookup = nil
	if got, incomplete := runWithState(t, "mysql_users", st); incomplete || len(got) != 1 || !strings.Contains(got[0].Details, local) {
		t.Errorf("confirmed change: incomplete=%v, got %+v", incomplete, got)
	}
	lookup = context.DeadlineExceeded
	if got, incomplete := runWithState(t, "mysql_users", st); !incomplete || len(got) != 0 {
		t.Errorf("unchanged account: incomplete=%v, got %+v", incomplete, got)
	}
}

func TestPanelTransientServerFailures(t *testing.T) {
	newFullInputHost(t)
	st := openTestState(t)
	busy := &mysql.MySQLError{Number: 1040}
	for _, tc := range []struct {
		site, probe error
		want        bool
	}{
		{busy, busy, true},
		{busy, nil, false},
		{context.DeadlineExceeded, busy, true},
		{context.DeadlineExceeded, &mysql.MySQLError{Number: 1053}, true},
	} {
		mysqlclient.SetPerAccountQueryForTest(func(context.Context, mysqlclient.Creds, string, ...any) ([]string, error) { return nil, tc.site })
		mysqlclient.SetRootQueryForTest(func(context.Context, string, string, ...any) ([]string, error) { return nil, tc.probe })
		if _, incomplete := runWithState(t, "perf_wp_transients", st); incomplete != tc.want {
			t.Errorf("site %v, probe %v: incomplete=%v, want %v", tc.site, tc.probe, incomplete, tc.want)
		}
	}
}

func TestAccountLeaseDoesNotBlockHostScan(t *testing.T) {
	withInventoryPanel(t, platform.PanelCPanel)
	root := t.TempDir()
	withAccountHomeRoots(t, root)
	path := writeScanFixture(t, filepath.Join(root, "alice", "public_html", ".user.ini"), "open_basedir=/tmp\n")
	signal.Ignore(unix.SIGIO)
	defer signal.Reset(unix.SIGIO)
	for _, name := range []string{"PHP script", "panel settings", "database settings", "isolation settings"} {
		t.Run(name, func(t *testing.T) {
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			fd := f.Fd()
			if _, err := unix.FcntlInt(fd, unix.F_SETLEASE, unix.F_WRLCK); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				var err error
				switch name {
				case "PHP script":
					_, err = readFileHead(path, 10)
				case "panel settings":
					_, err = readWPPerformanceFile(path, nil)
				case "database settings":
					_, err = readWPConfigCreds(path)
				case "isolation settings":
					hasOpenBasedir("alice")
				}
				done <- err
			}()
			select {
			case err := <-done:
				if name != "isolation settings" && (!errors.Is(err, syscall.EAGAIN) || tenantReadFailed(err)) {
					t.Errorf("lease should be local to this file: %v", err)
				}
			case <-time.After(time.Second):
				_, _ = unix.FcntlInt(fd, unix.F_SETLEASE, unix.F_UNLCK)
				<-done
				t.Error("waited for the account to release its lease")
			}
		})
	}
}

func TestPanelRetryableReadErrorIsNotALease(t *testing.T) {
	withInventoryPanel(t, platform.PanelCPanel)
	ctx, inc := withIncompleteCheckCollector(context.Background())
	markPanelReadError(ctx, "perf_wp_config", &os.PathError{Op: "read", Path: t.TempDir(), Err: syscall.EAGAIN})
	if !inc.contains("perf_wp_config") {
		t.Error("a read failed after the file opened but the scan completed")
	}
}

func TestPanelLinkedSettingsBoundEvenForTrustedTarget(t *testing.T) {
	withInventoryPanel(t, platform.PanelCPanel)
	root := t.TempDir()
	target := sparseFile(t, filepath.Join(root, "target"), "", accountFileMaxBytes+1)
	path := filepath.Join(root, ".user.ini")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := readWPPerformanceFile(path, nil); !errors.Is(err, errAccountFileTooLarge) {
		t.Errorf("linked oversized settings: %v", err)
	}
}

func TestMissingCageFSModeIgnoresPartialCommandOutput(t *testing.T) {
	h := newFullInputHost(t)
	if err := os.Remove(filepath.Join(h.root, "etc/cagefs/cagefs.mp")); err != nil {
		t.Fatal(err)
	}
	h.commands = func(string) ([]byte, error) { return []byte("bob\n"), syscall.EIO }
	if got, incomplete := runWithState(t, "open_basedir", openTestState(t)); incomplete || len(got) != 1 || !strings.Contains(got[0].Message, "alice") {
		t.Error("partial output removed the unprotected account from a complete scan")
	}
}

// A read can finish after the runner has stopped accepting findings. The
// next scheduled scan still has to report the change.
func TestCancelledReadDoesNotConsumeChange(t *testing.T) {
	for _, tc := range trackedCases() {
		switch tc.name {
		case "kernel module", "DNS zone", "AutoSSL certificate", "MySQL superuser":
		default:
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			h := newTrackedHost(t)
			tc.start(h)
			h.scan(tc.check)
			tc.before(h)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			m := osFS.(*mockOS)
			open, read := m.open, m.readFile
			m.open = func(path string) (*os.File, error) {
				cancel()
				return open(path)
			}
			m.readFile = func(path string) ([]byte, error) {
				cancel()
				return read(path)
			}
			mysqlclient.SetRootQueryForTest(func(context.Context, string, string, ...any) ([]string, error) {
				cancel()
				return h.supers, nil
			})
			tc.check(ctx, h.cfg, h.st)
			if ctx.Err() == nil {
				t.Fatal("scan never reached the delayed read")
			}
			if got := h.scan(tc.check); len(got) != 1 || got[0].Check != tc.finding {
				t.Fatalf("first completed scan missed the change: %+v", got)
			}
			if got := h.scan(tc.check); len(got) != 0 {
				t.Errorf("repeated change: %+v", got)
			}
		})
	}
}

// Packet boundaries force the provider to return a short successful read
// before the end of the requested prefix.
func TestReadFileHeadContinuesAfterShortRead(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fds[1]) })
	reader := os.NewFile(uintptr(fds[0]), "script.php")
	withMockOS(t, &mockOS{open: func(string) (*os.File, error) { return reader, nil }})
	for _, part := range []string{"abc", "def"} {
		if _, err := unix.Write(fds[1], []byte(part)); err != nil {
			t.Fatal(err)
		}
	}
	if data, err := readFileHead("script.php", 5); err != nil || string(data) != "abcde" {
		t.Errorf("short read: prefix %q, err %v", data, err)
	}
}

func TestTemporaryDirectoryFailureKeepsFindings(t *testing.T) {
	h := newFullInputHost(t)
	h.failing, h.failure = "list /home/alice/public_html", syscall.EAGAIN
	for _, name := range []string{"perf_wp_config", "perf_wp_transients", "vulnerable_timthumb", "group_writable_php"} {
		if _, incomplete := runWithState(t, name, openTestState(t)); !incomplete {
			t.Errorf("%s considered the unreadable directory empty", name)
		}
	}
}

func TestLeasedScriptKeepsOnlyItsOwnFinding(t *testing.T) {
	for _, tc := range []struct{ owner, path, body string }{
		{"nulled_plugins", "/home/alice/public_html/wp-content/plugins/p/a.php", "<?php // nulled by x\n"},
		{"vulnerable_timthumb", "/home/alice/public_html/timthumb.php", timThumbHead},
	} {
		t.Run(tc.owner, func(t *testing.T) {
			h, st := newFullInputHost(t), openTestState(t)
			h.write(t, tc.path, tc.body)
			found, incomplete := runWithState(t, tc.owner, st)
			if incomplete || len(found) != 1 || found[0].FilePath != tc.path {
				t.Fatalf("first scan did not identify %s: %+v", tc.path, found)
			}
			h.failing = "open " + tc.path
			h.failure = &os.PathError{Op: "open", Path: tc.path, Err: syscall.EAGAIN}
			ctx, inc := withIncompleteCheckCollector(context.Background())
			ctx, paths := withCoveragePathCollector(ctx)
			got := scheduledCheck(t, tc.owner)(ctx, inputHostConfig(), st)
			gaps := paths.gapPaths(tc.owner)
			if inc.contains(tc.owner) || len(got) != 0 || len(gaps) != 1 || !gaps[tc.path] {
				t.Errorf("leased script: incomplete=%v, got %+v, gaps=%v", inc.contains(tc.owner), got, gaps)
			}
		})
	}
}
