package checks

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

// trackedHost is a host whose files live below a temporary directory, for
// checks that compare the host with stored state.
type trackedHost struct {
	t       *testing.T
	root    string
	st      *state.Store
	cfg     *config.Config
	stamp   time.Time
	ruleset string
	tokens  map[string]bool
	supers  []string
}

func newTrackedHost(t *testing.T) *trackedHost {
	t.Helper()
	h := &trackedHost{
		t: t, root: t.TempDir(), st: newCrontabTestStore(t), cfg: firewallCfg(""),
		stamp: time.Now().Add(-time.Hour), ruleset: nftRulesetA, tokens: map[string]bool{},
	}
	h.cfg.Firewall.IPv6 = true
	below := func(name string) string { return filepath.Join(h.root, name) }
	withMockOS(t, &mockOS{
		readFile:        func(name string) ([]byte, error) { return os.ReadFile(below(name)) },
		readRegularFile: func(name string) ([]byte, error) { return os.ReadFile(below(name)) },
		readDir:         func(name string) ([]os.DirEntry, error) { return os.ReadDir(below(name)) },
		stat:            func(name string) (os.FileInfo, error) { return os.Stat(below(name)) },
		lstat:           func(name string) (os.FileInfo, error) { return os.Lstat(below(name)) },
		open:            func(name string) (*os.File, error) { return os.Open(below(name)) },
		glob: func(pattern string) ([]string, error) {
			matches, err := filepath.Glob(below(pattern))
			for i := range matches {
				matches[i] = strings.TrimPrefix(matches[i], h.root)
			}
			return matches, err
		},
	})
	withMockCmd(t, &mockCmd{run: func(name string, _ ...string) ([]byte, error) {
		switch name {
		case "nft":
			return []byte(h.ruleset), nil
		case "whmapi1":
			return []byte(whmTokensJSON(h.tokens)), nil
		}
		return nil, nil
	}})
	mysqlclient.SetRootQueryForTest(func(_ context.Context, _, query string, _ ...any) ([]string, error) {
		if strings.Contains(query, "mysql.user") {
			return h.supers, nil
		}
		return nil, nil
	})
	t.Cleanup(func() { mysqlclient.SetRootQueryForTest(nil) })
	return h
}

// write replaces a file and moves its modification time forward.
func (h *trackedHost) write(name, content string) {
	h.t.Helper()
	path := filepath.Join(h.root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		h.t.Fatal(err)
	}
	h.stamp = h.stamp.Add(time.Minute)
	if err := os.Chtimes(path, h.stamp, h.stamp); err != nil {
		h.t.Fatal(err)
	}
}

func (h *trackedHost) remove(name string) {
	h.t.Helper()
	if err := os.Remove(filepath.Join(h.root, name)); err != nil {
		h.t.Fatal(err)
	}
}

func (h *trackedHost) scan(check CheckFunc) []alert.Finding {
	return check(context.Background(), h.cfg, h.st)
}

// alerts scans and returns the findings an operator would be alerted about.
func (h *trackedHost) alerts(check CheckFunc) []alert.Finding {
	return h.st.FilterNew(h.st.ReconcileDismissedContent(h.scan(check)))
}

func (h *trackedHost) baseline(check CheckFunc) {
	h.st.BeginBaseline()
	h.st.SetBaseline(h.scan(check))
}

type trackedCase struct {
	name, finding string
	check         CheckFunc
	// start is the first state, before a change the baseline accepts, and
	// after one made once the baseline is taken.
	start, before, after func(h *trackedHost)
}

func trackedCases() []trackedCase {
	const (
		key1 = "ssh-ed25519 AAAA1 a\n"
		key2 = key1 + "ssh-ed25519 AAAA2 b\n"
		key3 = key2 + "ssh-ed25519 AAAA3 c\n"
	)
	file := func(name, content string) func(*trackedHost) {
		return func(h *trackedHost) { h.write(name, content) }
	}
	return []trackedCase{
		{"root password", "root_password_change", CheckShadowChanges,
			file("/etc/shadow", "root:a:1\nbob:b:1\n"), file("/etc/shadow", "root:c:1\nbob:b:1\n"), file("/etc/shadow", "root:d:1\nbob:b:1\n")},
		{"root SSH key", "ssh_keys", CheckSSHKeys,
			file(rootAuthorizedKeys, key1), file(rootAuthorizedKeys, key2), file(rootAuthorizedKeys, key3)},
		{"account SSH key", "ssh_keys", CheckSSHKeys,
			file("/home/alice/.ssh/authorized_keys", key1), file("/home/alice/.ssh/authorized_keys", key2), file("/home/alice/.ssh/authorized_keys", key3)},
		{"root API token", "api_tokens", CheckAPITokens,
			func(h *trackedHost) { h.tokens["one"] = true },
			func(h *trackedHost) { h.tokens["two"] = true },
			// The finding repeats the identity of the change before the baseline.
			func(h *trackedHost) { h.tokens["three"] = true }},
		{"root crontab", "crontab_change", CheckCrontabs,
			file(cronSpoolDir()+"/root", "1 * * * * true\n"), file(cronSpoolDir()+"/root", "2 * * * * true\n"), file(cronSpoolDir()+"/root", "3 * * * * true\n")},
		{"cron.d edit", "crond_change", CheckCrontabs,
			file("/etc/cron.d/job", "* * * * * root /usr/bin/a\n"), file("/etc/cron.d/job", "* * * * * root /usr/bin/b\n"), file("/etc/cron.d/job", "* * * * * root /usr/bin/c\n")},
		{"cron.d addition", "crond_change", CheckCrontabs,
			file("/etc/cron.d/job", "* * * * * root /usr/bin/a\n"), file("/etc/cron.d/two", "* * * * * root /usr/bin/b\n"), file("/etc/cron.d/three", "* * * * * root /usr/bin/c\n")},
		{"cron.d file back", "crond_change", CheckCrontabs,
			func(h *trackedHost) {
				h.write("/etc/cron.d/job", "* * * * * root /usr/bin/a\n")
				h.write("/etc/cron.d/two", "* * * * * root /usr/bin/b\n")
			},
			func(h *trackedHost) { h.remove("/etc/cron.d/two") }, file("/etc/cron.d/two", "* * * * * root /usr/bin/b\n")},
		{"sensitive file edit", "sensitive_file_modified", CheckSensitiveFiles,
			file("/etc/sudoers", "one\n"), file("/etc/sudoers", "two\n"), file("/etc/sudoers", "three\n")},
		{"sensitive file back", "sensitive_file_modified", CheckSensitiveFiles,
			file("/etc/sudoers", "one\n"), func(h *trackedHost) { h.remove("/etc/sudoers") }, file("/etc/sudoers", "one\n")},
		{"kernel module", "kernel_module", CheckKernelModules,
			file("/proc/modules", "ext4 1 1 - Live\n"), file("/proc/modules", "ext4 1 1 - Live\nmod_a 1 1 - Live\n"),
			file("/proc/modules", "ext4 1 1 - Live\nmod_a 1 1 - Live\nmod_b 1 1 - Live\n")},
		{"kernel module back", "kernel_module", CheckKernelModules,
			file("/proc/modules", "ext4 1 1 - Live\nmod_a 1 1 - Live\n"), file("/proc/modules", "ext4 1 1 - Live\n"),
			file("/proc/modules", "ext4 1 1 - Live\nmod_a 1 1 - Live\n")},
		{"MySQL superuser", "mysql_superuser", CheckMySQLUsers,
			func(h *trackedHost) { h.supers = []string{"a\tlocalhost"} },
			func(h *trackedHost) { h.supers = []string{"a\tlocalhost", "b\t%"} },
			func(h *trackedHost) { h.supers = []string{"a\tlocalhost", "b\t%", "c\t%"} }},
		{"sshd settings", "sshd_config_change", CheckSSHDConfig,
			file(sshdConfigPath, "Port 22\n"), file(sshdConfigPath, "Port 23\n"), file(sshdConfigPath, "Port 24\n")},
		{"DNS zone", "dns_zone_change", CheckDNSZoneChanges,
			file("/var/named/example.com.db", zoneFixture(1, 1, "192.0.2.1", "ns1.example.net.", "mx.example.net.", "")),
			file("/var/named/example.com.db", zoneFixture(1, 2, "192.0.2.2", "ns1.example.net.", "mx.example.net.", "")),
			file("/var/named/example.com.db", zoneFixture(1, 3, "192.0.2.3", "ns1.example.net.", "mx.example.net.", ""))},
		{"AutoSSL certificate", "ssl_cert_issued", CheckSSLCertIssuance,
			file("/var/cpanel/logs/autossl/1", "certificate installed\n"), file("/var/cpanel/logs/autossl/2", "certificate installed\n"),
			file("/var/cpanel/logs/autossl/3", "certificate installed\n")},
		{"PHP settings", "php_config_change", CheckPHPConfigChanges,
			file("/home/alice/public_html/.user.ini", "memory_limit = 64M\n"), file("/home/alice/public_html/.user.ini", "disable_functions =\n"),
			file("/home/alice/public_html/.user.ini", "disable_functions =\nallow_url_include = On\n")},
		{"firewall rules", "firewall", CheckFirewall,
			func(*trackedHost) {},
			func(h *trackedHost) { h.ruleset = nftRulesetB },
			func(h *trackedHost) { h.ruleset = strings.Replace(nftRulesetB, "2087", "2083", 1) }},
	}
}

func reports(findings []alert.Finding, check string) bool {
	return slices.ContainsFunc(findings, func(f alert.Finding) bool { return f.Check == check })
}

// A baseline accepts the host as it is. Every check still reports the first
// change after it, also when that change reads like one before it.
func TestBaselineKeepsTrackingChanges(t *testing.T) {
	for _, tc := range trackedCases() {
		t.Run(tc.name+"/accepts", func(t *testing.T) {
			h := newTrackedHost(t)
			tc.start(h)
			h.scan(tc.check)
			tc.before(h)
			h.baseline(tc.check)
			if got := h.alerts(tc.check); len(got) != 0 {
				t.Fatalf("the accepted state is reported after the baseline: %+v", got)
			}
			tc.after(h)
			if got := h.alerts(tc.check); !reports(got, tc.finding) {
				t.Fatalf("findings = %+v, want the later change", got)
			}
		})
		t.Run(tc.name+"/next scan", func(t *testing.T) {
			h := newTrackedHost(t)
			tc.start(h)
			h.scan(tc.check)
			tc.before(h)
			h.baseline(tc.check)
			tc.after(h)
			if got := h.alerts(tc.check); !reports(got, tc.finding) {
				t.Fatalf("findings = %+v, want the change right after the baseline", got)
			}
		})
	}
}

// A check that recorded nothing during the baseline scan compares its next run
// with the state from before the baseline.
func TestBaselineKeepsStateOfUnfinishedChecks(t *testing.T) {
	for _, tc := range trackedCases() {
		if strings.HasSuffix(tc.name, "back") {
			continue // the second change undoes the first
		}
		t.Run(tc.name, func(t *testing.T) {
			h := newTrackedHost(t)
			tc.start(h)
			h.scan(tc.check)
			h.baseline(func(context.Context, *config.Config, *state.Store) []alert.Finding { return nil })
			tc.before(h)
			if got := h.alerts(tc.check); !reports(got, tc.finding) {
				t.Fatalf("findings = %+v, want the change since the last scan", got)
			}
		})
	}
}

// With the engine running, the reference is the ruleset it applied. The
// baseline accepts the edit it saw, not every later one.
func TestBaselineAcceptsOneFirewallEdit(t *testing.T) {
	previous := getIPBlocker()
	t.Cleanup(func() { SetIPBlocker(previous) })
	monitor := &monitoredFirewall{current: nftRulesetA, applied: nftRulesetA}
	SetIPBlocker(monitor)
	h := newTrackedHost(t)
	h.scan(CheckFirewall)
	monitor.current = nftRulesetB
	h.baseline(CheckFirewall)
	if got := h.alerts(CheckFirewall); len(got) != 0 {
		t.Fatalf("accepted edit reported: %+v", got)
	}
	monitor.current = strings.Replace(nftRulesetB, "2087", "2083", 1)
	if got := h.alerts(CheckFirewall); len(got) != 1 {
		t.Fatalf("second edit = %+v, want one finding", got)
	}
}

func TestBaselineKeepsTrackingCMSAdministrators(t *testing.T) {
	h := newPSEmployeeHarness(t)
	h.scan("1\t1\ta@example.test", "2\t4\tb@example.test")
	h.store.BeginBaseline()
	h.store.SetBaseline(h.scan("1\t1\ta@example.test", "2\t4\tb@example.test", "3\t4\tc@example.test"))
	got := h.scan("1\t1\ta@example.test", "2\t1\tb@example.test", "3\t4\tc@example.test", "4\t4\td@example.test")
	if len(got) != 2 || !strings.Contains(got[0].Message, "id_employee=2") || !strings.Contains(got[1].Message, "id_employee=4") {
		t.Fatalf("findings = %+v, want one promotion and one new employee", got)
	}
}

// Mail forwarders are tracked in the database, which a baseline leaves alone.
func TestBaselineKeepsTrackingForwarders(t *testing.T) {
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	previousDB, previousForce := store.Global(), ForceAll
	store.SetGlobal(db)
	ForceAll = true
	t.Cleanup(func() {
		store.SetGlobal(previousDB)
		ForceAll = previousForce
		_ = db.Close()
	})
	h := newTrackedHost(t)
	h.write("/etc/valiases/example.com", "a@example.com: a@example.net\n")
	h.scan(CheckForwarders)
	h.write("/etc/valiases/example.com", "a@example.com: a@example.net\nb@example.com: b@example.net\n")
	h.baseline(CheckForwarders)
	if got := h.alerts(CheckForwarders); len(got) != 0 {
		t.Fatalf("accepted forwarders reported: %+v", got)
	}
	h.write("/etc/valiases/example.com", "a@example.com: a@example.net\nb@example.com: b@example.net\nc@example.com: c@example.net\n")
	got := h.alerts(CheckForwarders)
	if len(got) != 1 || !strings.Contains(got[0].Message, "c@example.net") {
		t.Fatalf("findings = %+v, want the new forwarder only", got)
	}
}
