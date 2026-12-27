package checks

import (
	"context"
	"net/http"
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
	scan := h.st.BeginBaseline()
	if err := scan.CommitBaseline(check(context.Background(), h.cfg, scan)); err != nil {
		h.t.Fatal(err)
	}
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
	certificate := func(log, domain string) func(*trackedHost) {
		return func(h *trackedHost) {
			h.write("/etc/userdomains", "a.example.com: alice\n"+domain+": alice\n")
			h.write("/var/cpanel/logs/autossl/"+log, "certificate installed for "+domain+"\n")
		}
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
			certificate("1", "a.example.com"), certificate("2", "b.example.com"), certificate("3", "c.example.com")},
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
	live := h.store
	h.store = live.BeginBaseline()
	h.store.SetBaseline(h.scan("1\t1\ta@example.test", "2\t4\tb@example.test", "3\t4\tc@example.test"))
	h.store = live
	got := h.scan("1\t1\ta@example.test", "2\t1\tb@example.test", "3\t4\tc@example.test", "4\t4\td@example.test")
	if len(got) != 2 || !strings.Contains(got[0].Message, "id_employee=2") || !strings.Contains(got[1].Message, "id_employee=4") {
		t.Fatalf("findings = %+v, want one promotion and one new employee", got)
	}
}

func TestBaselineKeepsTrackingForwarders(t *testing.T) {
	withTestStore(t)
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

func TestBaselineRejectsUnfinishedWrites(t *testing.T) {
	for _, outcome := range []string{"panic", "skipped", "incomplete", "timeout"} {
		t.Run(outcome, func(t *testing.T) {
			h := newTrackedHost(t)
			h.st.SetRaw("_shadow_hash", "old")
			h.st.SetRaw("_ssh_login_follow", "old")
			prior := alert.Finding{Check: "root_password_change", Message: "prior", DedupKey: "account"}
			h.st.SetBaseline([]alert.Finding{prior})
			scan := h.st.BeginBaseline()
			const name = "shadow_changes"
			late := make(chan struct{})
			release := make(chan struct{})
			if outcome == "timeout" {
				prev, grace := timeoutForFunc, checkTimeoutDrainGrace
				timeoutForFunc = func(string) time.Duration { return 100 * time.Millisecond }
				checkTimeoutDrainGrace = time.Millisecond
				t.Cleanup(func() { timeoutForFunc, checkTimeoutDrainGrace = prev, grace })
			}
			f := alert.Finding{Check: "shadow_change", Message: "partial"}
			fn := func(ctx context.Context, _ *config.Config, st *state.Store) []alert.Finding {
				defer close(late)
				st.SetRaw("_shadow_hash", "partial")
				st.SetRaw("_ssh_login_follow", "partial")
				switch outcome {
				case "panic":
					panic("interrupted")
				case "skipped":
					markCheckSkipped(ctx, name)
				case "incomplete":
					markCheckIncomplete(ctx, name)
				case "timeout":
					<-release
					st.SetRaw("_shadow_hash", "late")
				}
				return []alert.Finding{f}
			}
			got, _ := runParallel(h.cfg, scan, []namedCheck{{name, fn}}, "test", true)
			scan.SetBaseline(got)
			close(release)
			<-late
			if raw, _ := h.st.GetRaw("_shadow_hash"); raw != "old" {
				t.Errorf("reference = %q, want old", raw)
			}
			if raw, _ := h.st.GetRaw("_ssh_login_follow"); raw != "old" {
				t.Errorf("cursor = %q, want old", raw)
			}
			if len(got) != 0 {
				t.Errorf("accepted findings from failed check: %d", len(got))
			}
			if !h.st.Acknowledged(prior) {
				t.Error("forgot earlier acknowledgement from the same check")
			}
			if h.st.Acknowledged(f) {
				t.Error("accepted a partial result")
			}
		})
	}
}

func TestBaselineUnreadableFilesKeepReferences(t *testing.T) {
	h := newTrackedHost(t)
	h.write("/etc/shadow", "root:a:1\n")
	h.write("/etc/sudoers", "one")
	h.scan(CheckShadowChanges)
	h.scan(CheckSensitiveFiles)
	mock := osFS.(*mockOS)
	read := mock.readFile
	mock.readFile = func(string) ([]byte, error) { return nil, os.ErrPermission }
	scan := h.st.BeginBaseline()
	CheckShadowChanges(context.Background(), h.cfg, scan)
	CheckSensitiveFiles(context.Background(), h.cfg, scan)
	scan.SetBaseline(nil)
	mock.readFile = read
	if got := h.alerts(CheckSensitiveFiles); len(got) != 0 {
		t.Errorf("unreadable file reported new: %+v", got)
	}
	h.write("/etc/shadow", "root:b:1\n")
	// The stat succeeded even though the read did not. The old timestamp
	// and hash must still describe the same observation.
	mock.readFile = func(string) ([]byte, error) { return nil, os.ErrPermission }
	h.baseline(CheckShadowChanges)
	mock.readFile = read
	if got := h.alerts(CheckShadowChanges); !reports(got, "root_password_change") {
		t.Errorf("lost password change: %+v", got)
	}
}

func TestBaselineRepeatedPHPChange(t *testing.T) {
	h := newTrackedHost(t)
	const path = "/home/alice/public_html/.user.ini"
	h.write(path, "allow_url_include = On\n")
	h.baseline(CheckPHPConfigChanges)
	h.write(path, "allow_url_include = On\nmemory_limit = 64M\n")
	if got := h.alerts(CheckPHPConfigChanges); !reports(got, "php_config_change") {
		t.Fatalf("changed file hidden: %+v", got)
	}
}

func TestBaselineForgetsRemovedAdministrator(t *testing.T) {
	h := newPSEmployeeHarness(t)
	const row = "2\t4\tb@example.test"
	h.scan(row)
	for range 2 {
		live := h.store
		h.store = live.BeginBaseline()
		h.store.SetBaseline(h.scan())
		h.store = live
		if got := h.scan(row); len(got) != 1 || !strings.Contains(got[0].Message, "id_employee=2") {
			t.Fatalf("returning employee = %+v", got)
		}
	}
}

func TestBaselineEmptyModuleList(t *testing.T) {
	h := newTrackedHost(t)
	h.write("/proc/modules", "ext4 1 1 - Live\n")
	h.scan(CheckKernelModules)
	h.write("/proc/modules", "")
	h.baseline(CheckKernelModules)
	h.write("/proc/modules", "ext4 1 1 - Live\n")
	if got := h.alerts(CheckKernelModules); !reports(got, "kernel_module") {
		t.Fatalf("reload = %+v", got)
	}
}

func TestBaselineMailAuditsRunNextScan(t *testing.T) {
	for _, tc := range []struct {
		name, path, content, checkName string
		fn                             CheckFunc
	}{
		{"forwarder", "/etc/valiases/example.com", "a: %s@example.net\n", "email_suspicious_forwarder", CheckForwarders},
		{"filter", "/home/alice/etc/example.com/sales/filter", "# Exim filter\nif $header_subject: contains \"invoice\" then\n deliver %s@example.net\nendif\n", "email_filter_forwarder", CheckMailFilters},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withTestStore(t)
			h := newTrackedHost(t)
			h.cfg.EmailProtection.PasswordCheckIntervalMin = 1440
			h.write(tc.path, strings.Replace(tc.content, "%s", "first", 1))
			h.scan(tc.fn)
			h.write(tc.path, strings.Replace(tc.content, "%s", "accepted", 1))
			h.baseline(tc.fn)
			h.write(tc.path, strings.Replace(tc.content, "%s", "next", 1))
			if got := h.alerts(tc.fn); len(got) != 1 || got[0].Check != tc.checkName || !strings.Contains(got[0].Details, "next@example.net") {
				t.Fatalf("next scan = %+v", got)
			}
		})
	}
}

func TestBaselineStableForwarderConditions(t *testing.T) {
	withTestStore(t)
	h := newTrackedHost(t)
	const path = "/etc/valiases/example.com"
	h.write(path, "a: a@example.net\n")
	h.scan(CheckForwarders)
	h.write(path, "a: a@example.net\nb: /dev/null\n")
	h.baseline(CheckForwarders)
	if got := h.alerts(CheckForwarders); len(got) != 0 {
		t.Fatalf("unchanged forwarder = %+v", got)
	}
}

func TestBaselineAbandonedMailAudit(t *testing.T) {
	db := withTestStore(t)
	h := newTrackedHost(t)
	const path = "/etc/valiases/example.com"
	h.write(path, "a: a@example.net\n")
	h.scan(CheckForwarders)
	before, _ := db.GetForwarderHash("valiases:example.com")
	h.write(path, "b: b@example.net\n")
	scan := h.st.BeginBaseline()
	CheckForwarders(context.Background(), h.cfg, scan)
	if after, _ := db.GetForwarderHash("valiases:example.com"); before != after {
		t.Error("abandoned scan persisted its hash")
	}
	if got := h.alerts(CheckForwarders); len(got) != 1 || !strings.Contains(got[0].Message, "b@example.net") {
		t.Errorf("unaccepted change = %+v", got)
	}
}

func TestBaselineFirstAppearance(t *testing.T) {
	for _, tc := range []struct {
		name, path, check string
		fn                CheckFunc
	}{
		{"account SSH", "/home/alice/.ssh/authorized_keys", "ssh_keys", CheckSSHKeys},
		{"root SSH", rootAuthorizedKeys, "ssh_keys", CheckSSHKeys},
		{"root cron", cronSpoolDir() + "/root", "crontab_change", CheckCrontabs},
		{"cron marker", "/etc/cron.d/_baseline_complete", "crond_change", CheckCrontabs},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTrackedHost(t)
			h.baseline(tc.fn)
			h.write(tc.path, "entry\n")
			if got := h.alerts(tc.fn); len(got) != 1 || got[0].Check != tc.check {
				t.Fatalf("new file = %+v", got)
			}
			if got := h.alerts(tc.fn); len(got) != 0 {
				t.Errorf("unchanged file = %+v", got)
			}
			h.remove(tc.path)
			h.baseline(tc.fn)
			h.write(tc.path, "entry\n")
			if got := h.alerts(tc.fn); len(got) != 1 || got[0].Check != tc.check {
				t.Fatalf("returning file = %+v", got)
			}
		})
	}
}

func TestBaselineRunsSensitiveFilePoller(t *testing.T) {
	h := newTrackedHost(t)
	for _, c := range checksForTier(TierAll) {
		h.cfg.DisabledChecks = append(h.cfg.DisabledChecks, c.name)
	}
	h.write("/etc/sudoers", "one")
	h.scan(CheckSensitiveFiles)
	h.write("/etc/sudoers", "two")
	scan := h.st.BeginBaseline()
	findings, _ := RunAllDryRun(h.cfg, scan)
	scan.SetBaseline(findings)
	if got := h.alerts(CheckSensitiveFiles); len(got) != 0 {
		t.Fatalf("accepted edit = %+v", got)
	}
	h.write("/etc/sudoers", "three")
	if got := h.alerts(CheckSensitiveFiles); len(got) != 1 || got[0].Check != "sensitive_file_modified" {
		t.Fatalf("new edit = %+v", got)
	}
}

func TestBaselineSameTimestamp(t *testing.T) {
	h := newTrackedHost(t)
	h.write("/etc/shadow", "root:a:1\n")
	h.baseline(CheckShadowChanges)
	h.stamp = h.stamp.Add(-time.Minute)
	h.write("/etc/shadow", "root:b:1\n")
	if got := h.alerts(CheckShadowChanges); !reports(got, "root_password_change") {
		t.Errorf("changed content = %+v", got)
	}
}

func TestBaselineMailReferences(t *testing.T) {
	t.Run("unchanged entries in changed file", func(t *testing.T) {
		withTestStore(t)
		h := newTrackedHost(t)
		const path = "/etc/valiases/example.com"
		const before = "a: a@example.net\nb: /dev/null\n"
		h.write(path, before)
		h.scan(CheckForwarders)
		h.baseline(CheckForwarders)
		h.write(path, before+"c: c@example.net\n")
		if got := h.alerts(CheckForwarders); len(got) != 1 || !strings.Contains(got[0].Message, "c@example.net") {
			t.Fatalf("new forwarder = %+v", got)
		}
	})
	t.Run("returning forwarder", func(t *testing.T) {
		withTestStore(t)
		h := newTrackedHost(t)
		const path = "/etc/valiases/example.com"
		h.write(path, "a: a@example.net\n")
		h.scan(CheckForwarders)
		h.remove(path)
		h.baseline(CheckForwarders)
		h.write(path, "a: a@example.net\n")
		if got := h.alerts(CheckForwarders); len(got) != 1 || !strings.Contains(got[0].Message, "a@example.net") {
			t.Fatalf("returning forwarder = %+v", got)
		}
	})
	t.Run("incomplete file", func(t *testing.T) {
		db := withTestStore(t)
		h := newTrackedHost(t)
		const path = "/etc/valiases/example.com"
		h.write(path, "a: a@example.net\n")
		h.scan(CheckForwarders)
		before, _ := db.GetForwarderHash("valiases:example.com")
		mock := osFS.(*mockOS)
		open := mock.open
		mock.open = func(string) (*os.File, error) { return nil, os.ErrPermission }
		h.baseline(CheckForwarders)
		mock.open = open
		if got, _ := db.GetForwarderHash("valiases:example.com"); got != before {
			t.Fatal("lost prior hash")
		}
		h.write(path, "b: b@example.net\n")
		if got := h.alerts(CheckForwarders); len(got) != 1 || !strings.Contains(got[0].Message, "b@example.net") {
			t.Fatalf("unverified entry = %+v", got)
		}
	})
}

func TestBaselineMailPasswordRefresh(t *testing.T) {
	db := withTestStore(t)
	h := newTrackedHost(t)
	h.cfg.EmailProtection.PasswordCheckIntervalMin = 1440
	if err := db.SetEmailPWLastRefresh(time.Now()); err != nil {
		t.Fatal(err)
	}
	h.baseline(CheckEmailPasswords)
	if time.Since(db.GetEmailPWLastRefresh()) < 24*time.Hour {
		t.Fatal("next audit after an empty inventory is throttled")
	}
}

func TestBaselineExternalScriptInventory(t *testing.T) {
	db := withTestStore(t)
	h := newTrackedHost(t)
	var rows []string
	prev := runMySQLQuery
	runMySQLQuery = func(_ wpDBCreds, q string) []string {
		if strings.Contains(q, "option_value LIKE '%<script%src%'") {
			return rows
		}
		return nil
	}
	t.Cleanup(func() { runMySQLQuery = prev })
	check := func(ctx context.Context, _ *config.Config, st *state.Store) []alert.Finding {
		return checkWPOptions("alice", wpDBCreds{dbName: "alice_wp", queryCtx: withBaselineBatch(ctx, st)}, "wp_")
	}
	const row = "widget_text\t<script src=\"https://cdn.example.net/script.js\"></script>"
	rows = []string{row}
	if err := db.FinishExternalScriptBaseline(externalScriptSiteKey("alice_wp", "wp_"), true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := h.alerts(check); !reports(got, "db_options_new_external_script") {
		t.Fatal("lost the existing inventory before a new baseline")
	}
	rows = nil
	h.baseline(check)
	rows = []string{row}
	if got := h.alerts(check); !reports(got, "db_options_new_external_script") {
		t.Fatalf("returning host = %+v", got)
	}
	if got := h.alerts(check); reports(got, "db_options_new_external_script") {
		t.Fatal("unchanged host reported twice")
	}
}

func TestBaselineUnreadableDirectories(t *testing.T) {
	for _, tc := range []struct {
		dir, path, key string
		fn             CheckFunc
	}{
		{"/etc/cron.d", "/etc/cron.d/job", "_crond:job", CheckCrontabs},
		{"/etc/sudoers.d", "/etc/sudoers.d/job", "_sensitive_file_hash:/etc/sudoers.d/job", CheckSensitiveFiles},
		{"/home", "/home/alice/.ssh/authorized_keys", "_ssh_user_keys:/home/alice/.ssh/authorized_keys", CheckSSHKeys},
		{"/etc/valiases", "/etc/valiases/example.com", "valiases:example.com", CheckForwarders},
		{"/home", "/home/alice/etc/example.com/sales/filter", "mailfilter:/home/alice/etc/example.com/sales/filter", CheckMailFilters},
	} {
		t.Run(tc.key, func(t *testing.T) {
			db := withTestStore(t)
			h := newTrackedHost(t)
			h.write(tc.path, "first")
			h.scan(tc.fn)
			get := h.st.GetRaw
			if !strings.HasPrefix(tc.key, "_") {
				get = db.GetForwarderHash
			}
			before, ok := get(tc.key)
			if !ok {
				t.Fatal("missing initial reference")
			}
			mock := osFS.(*mockOS)
			readDir := mock.readDir
			mock.readDir = func(dir string) ([]os.DirEntry, error) {
				if dir == tc.dir {
					return nil, os.ErrPermission
				}
				return readDir(dir)
			}
			// filepath.Glob silently omits inaccessible directories.
			mock.glob = func(string) ([]string, error) { return nil, nil }
			h.baseline(tc.fn)
			if got, ok := get(tc.key); !ok || got != before {
				t.Error("forgot reference in unreadable directory")
			}
		})
	}
}

func TestBaselineMailboxInventory(t *testing.T) {
	db := withTestStore(t)
	h := newTrackedHost(t)
	const key = "email:pwaudit:alice:sales@example.com"
	if err := db.SetMetaString(key, "prior"); err != nil {
		t.Fatal(err)
	}
	h.write("/home/alice/etc/example.com/shadow", "")
	mock := osFS.(*mockOS)
	open := mock.open
	mock.open = func(string) (*os.File, error) { return nil, os.ErrPermission }
	h.baseline(CheckEmailPasswords)
	if got := db.GetMetaString(key); got != "prior" {
		t.Error("forgot mailbox after failed read")
	}
	mock.open = open
	h.baseline(CheckEmailPasswords)
	if got := db.GetMetaString(key); got != "" {
		t.Error("removed mailbox still treated as audited")
	}
}

func TestBaselineSeparatesScriptHostsByAccount(t *testing.T) {
	withTestStore(t)
	h := newTrackedHost(t)
	prev := runMySQLQuery
	var rows []string
	runMySQLQuery = func(_ wpDBCreds, q string) []string {
		if strings.Contains(q, "option_value LIKE '%<script%src%'") {
			return rows
		}
		return nil
	}
	t.Cleanup(func() { runMySQLQuery = prev })
	check := func(ctx context.Context, _ *config.Config, st *state.Store) []alert.Finding {
		creds := wpDBCreds{dbName: "wordpress", queryCtx: withBaselineBatch(ctx, st)}
		rows = nil
		first := checkWPOptions("alice", creds, "wp_")
		rows = []string{"widget_text\t<script src=\"https://cdn.example.net/script.js\"></script>"}
		return append(first, checkWPOptions("bob", creds, "wp_")...)
	}
	h.baseline(check)
	creds := wpDBCreds{dbName: "wordpress"}
	if got := checkWPOptions("bob", creds, "wp_"); reports(got, "db_options_new_external_script") {
		t.Error("unchanged script reported")
	}
	if got := checkWPOptions("alice", creds, "wp_"); !reports(got, "db_options_new_external_script") {
		t.Error("another account's baseline hid a new script host")
	}
}

func TestBaselineDisabledCheckRetainsHistory(t *testing.T) {
	h := newTrackedHost(t)
	f := alert.Finding{Check: "root_password_change", Message: "prior"}
	h.st.SetBaseline([]alert.Finding{f})
	h.cfg.DisabledChecks = []string{f.Check}
	scan := h.st.BeginBaseline()
	findings, _ := runParallel(h.cfg, scan, []namedCheck{{"shadow_changes", CheckShadowChanges}}, "test", true)
	scan.SetBaseline(findings)
	if !h.st.Acknowledged(f) {
		t.Fatal("forgot disabled check acknowledgement")
	}
}

func TestBaselineDisabledReminder(t *testing.T) {
	for _, disabled := range []string{"ip_reputation", "reputation_quota_exhausted"} {
		t.Run(disabled, func(t *testing.T) {
			h := newTrackedHost(t)
			f := alert.Finding{Check: "reputation_quota_exhausted", Message: "prior"}
			h.st.SetRaw(reputationQuotaStateKey, "prior")
			h.st.SetBaseline([]alert.Finding{f})
			h.cfg.DisabledChecks = []string{disabled}
			scan := h.st.BeginBaseline()
			fn := func(_ context.Context, _ *config.Config, st *state.Store) []alert.Finding {
				clearReputationHealthState(st, reputationQuotaStateKey)
				return nil
			}
			findings, _ := runParallel(h.cfg, scan, []namedCheck{{"ip_reputation", fn}}, "test", true)
			scan.SetBaseline(findings)
			if got, _ := h.st.GetRaw(reputationQuotaStateKey); got != "prior" {
				t.Error("disabled reminder lost its timestamp")
			}
			if !h.st.Acknowledged(f) {
				t.Error("disabled reminder lost its acknowledgement")
			}
		})
	}
}

func dryRunContext() context.Context {
	return context.WithValue(context.Background(), scanDryRunKey{}, true)
}

// An operator's manual check only shows what it finds. The next scheduled
// scan is the one that alerts, so it must still find the same change.
func TestManualCheckLeavesChangesForTheLiveScan(t *testing.T) {
	for _, tc := range trackedCases() {
		if tc.finding == "sensitive_file_modified" || strings.HasSuffix(tc.name, "back") {
			continue // outside the scan tiers; the second change undoes the first
		}
		t.Run(tc.name, func(t *testing.T) {
			h := newTrackedHost(t)
			tc.start(h)
			h.scan(tc.check)
			tc.before(h)
			for range 2 {
				if got := tc.check(dryRunContext(), h.cfg, h.st); !reports(got, tc.finding) {
					t.Fatalf("manual check = %+v, want %s", got, tc.finding)
				}
			}
			if got := h.scan(tc.check); !reports(got, tc.finding) {
				t.Fatalf("scheduled scan after a manual check = %+v, want %s", got, tc.finding)
			}
		})
		// On a new host the manual check can be the first scan to run.
		t.Run(tc.name+"/first run", func(t *testing.T) {
			h := newTrackedHost(t)
			tc.start(h)
			reported := reports(tc.check(dryRunContext(), h.cfg, h.st), tc.finding)
			if reported {
				if got := h.scan(tc.check); !reports(got, tc.finding) {
					t.Fatalf("scheduled scan = %+v, want what the first manual check showed", got)
				}
			}
			tc.before(h)
			if got := h.scan(tc.check); !reports(got, tc.finding) {
				t.Fatalf("scheduled scan = %+v, want the change since the first manual check", got)
			}
		})
	}
}

// Package activity before a manual check must still explain the module that
// arrived with it.
func TestManualCheckKeepsModuleScanTime(t *testing.T) {
	h := newTrackedHost(t)
	h.write("/proc/modules", "ext4 1 1 - Live\n")
	h.scan(CheckKernelModules)
	before, _ := h.st.GetRaw(kmodLastScanKey)
	time.Sleep(time.Millisecond)
	CheckKernelModules(dryRunContext(), h.cfg, h.st)
	if after, _ := h.st.GetRaw(kmodLastScanKey); after != before {
		t.Errorf("module scan time moved from %s to %s", before, after)
	}
}

func TestManualCheckLeavesLogEventsForTheLiveScan(t *testing.T) {
	t.Run("AF_ALG", func(t *testing.T) {
		withMockCmd(t, grepStubReturning([]byte(
			`type=SYSCALL msg=audit(1.0:1): a0=38 auid=1001 uid=1001 comm="x" exe="/x" key="csm_af_alg_socket"`)))
		st := newTestStore(t)
		for _, ctx := range []context.Context{dryRunContext(), context.Background()} {
			if got := CheckAFAlgSocketUsage(ctx, &config.Config{}, st); len(got) != 1 {
				t.Fatalf("findings = %+v, want the event in both scans", got)
			}
		}
		if got := CheckAFAlgSocketUsage(context.Background(), &config.Config{}, st); len(got) != 0 {
			t.Fatalf("reported event repeated: %+v", got)
		}
	})
	t.Run("SSH login", func(t *testing.T) {
		path := useAuthLog(t)
		appendLines(t, path, sshAcceptedLine(time.Now().Add(-time.Minute), "198.51.100.20"))
		st := newTestStore(t)
		for _, ctx := range []context.Context{dryRunContext(), context.Background()} {
			if got := sshLoginFindings(CheckSSHLogins(ctx, &config.Config{}, st)); len(got) != 1 {
				t.Fatalf("findings = %+v, want the login in both scans", got)
			}
		}
		if got := sshLoginFindings(CheckSSHLogins(context.Background(), &config.Config{}, st)); len(got) != 0 {
			t.Fatalf("reported login repeated: %+v", got)
		}
	})
}

func TestManualCheckLeavesCMSAdministratorsForTheLiveScan(t *testing.T) {
	for _, adapter := range cmsAdminScanners() {
		t.Run(adapter.name, func(t *testing.T) {
			st := newCrontabTestStore(t)
			rows := []string{"1\tadmin\tadmin@example.test"}
			withCapturedQueries(t, func(string) []string { return rows })
			live := wpDBCreds{dbHost: "localhost", dbName: "site", tablePrefix: "cms_", queryCtx: context.Background()}
			manual := live
			manual.queryCtx = dryRunContext()
			adapter.scan(st, "alice", manual)
			rows = append(rows, "2\tstaff\tstaff@example.test")
			for _, creds := range []wpDBCreds{manual, live} {
				if got := adapter.scan(st, "alice", creds); len(got) != 1 {
					t.Fatalf("findings = %+v, want the new administrator in both scans", got)
				}
			}
			if got := adapter.scan(st, "alice", live); len(got) != 0 {
				t.Fatalf("reported administrator repeated: %+v", got)
			}
		})
	}
	t.Run("prestashop promotion", func(t *testing.T) {
		h := newPSEmployeeHarness(t)
		h.scan(psBaselineRows...)
		promoted := []string{"1\t1\towner@example.test", "2\t1\tstaff@example.test"}
		h.rows = promoted
		creds := psScanCreds("ps_")
		creds.ctx = dryRunContext()
		if got := scanPrestaShopEmployees(h.store, "alice", creds); len(got) != 1 {
			t.Fatalf("manual check = %+v, want the promotion", got)
		}
		if got := h.scan(promoted...); len(got) != 1 {
			t.Fatalf("scheduled scan = %+v, want the promotion", got)
		}
	})
}

// The mail audits run once per interval. A manual check must leave both the
// new rule and the interval to the scheduled scan.
func TestManualCheckLeavesMailRulesForTheLiveScan(t *testing.T) {
	filter := func(dest string) string {
		return "# Exim filter\nif\n $header_subject: contains \"invoice\"\nthen\n deliver " + dest + "\nendif\n"
	}
	sieve := func(dest string) string {
		return `if header :contains "subject" "invoice" { redirect "` + dest + `"; }`
	}
	forwarderKeys := []string{"email:fwd_last_refresh"}
	filterKeys := []string{"email:mailfilter_last_refresh", "email:mailsieve_last_refresh"}
	for _, tc := range []struct {
		name, finding, path string
		check               CheckFunc
		content             func(dest string) string
		intervals           []string
	}{
		{"alias", "email_suspicious_forwarder", "/etc/valiases/example.com", CheckForwarders,
			func(dest string) string { return "sales: " + dest + "\n" }, forwarderKeys},
		{"domain filter", "email_suspicious_forwarder", "/etc/vfilters/example.com", CheckForwarders,
			func(dest string) string { return "to \"" + dest + "\"\n" }, forwarderKeys},
		{"mailbox filter", "email_filter_forwarder", "/home/alice/etc/example.com/sales/filter", CheckMailFilters, filter, filterKeys},
		{"webmail rule", "email_filter_forwarder", "/home/alice/mail/example.com/sales/sieve/roundcube.sieve", CheckMailFilters, sieve, filterKeys},
	} {
		run := func(t *testing.T, first, second bool) {
			db := withTestStore(t)
			h := newTrackedHost(t)
			h.cfg.EmailProtection.PasswordCheckIntervalMin = 1440
			h.write("/etc/localdomains", "example.com\n")
			h.write(tc.path, tc.content("partner@example.net"))
			manual := func() []alert.Finding { return tc.check(dryRunContext(), h.cfg, h.st) }
			start := h.scan
			if first {
				start = func(CheckFunc) []alert.Finding { return manual() }
			}
			if got := start(tc.check); reports(got, tc.finding) {
				t.Fatalf("first scan = %+v, want existing rules accepted", got)
			}
			if !first {
				for _, key := range tc.intervals {
					if err := db.SetMetaString(key, time.Now().Add(-25*time.Hour).Format(time.RFC3339)); err != nil {
						t.Fatal(err)
					}
				}
			}
			h.write(tc.path, tc.content("drop@example.org"))
			for range 2 {
				if second {
					if got := manual(); !reports(got, tc.finding) {
						t.Fatalf("manual check = %+v, want %s", got, tc.finding)
					}
				}
			}
			if got := h.scan(tc.check); !reports(got, tc.finding) {
				t.Fatalf("scheduled scan = %+v, want %s", got, tc.finding)
			}
			if got := h.scan(tc.check); len(got) != 0 {
				t.Fatalf("scan inside the interval = %+v, want none", got)
			}
		}
		t.Run(tc.name, func(t *testing.T) { run(t, false, true) })
		// On a new host the manual check can be the first scan to run.
		t.Run(tc.name+"/first run", func(t *testing.T) { run(t, true, false) })
		t.Run(tc.name+"/only manual", func(t *testing.T) { run(t, true, true) })
	}
}

// A release that could not read webmail rules leaves an inventory without
// them. The manual check that adds them must not start the interval.
func TestManualCheckInventoriesWebmailRulesOnUpgrade(t *testing.T) {
	db := withTestStore(t)
	h := newTrackedHost(t)
	h.cfg.EmailProtection.PasswordCheckIntervalMin = 1440
	h.write("/etc/localdomains", "example.com\n")
	h.write("/home/alice/mail/example.com/sales/sieve/roundcube.sieve", `redirect "partner@example.net";`)
	last := time.Now().Format(time.RFC3339)
	if err := db.SetMetaString("email:mailfilter_last_refresh", last); err != nil {
		t.Fatal(err)
	}
	manual := CheckMailFilters(dryRunContext(), h.cfg, h.st)
	live := h.scan(CheckMailFilters)
	if len(manual) != len(live) {
		t.Fatalf("scheduled scan = %+v, want what the manual check showed: %+v", live, manual)
	}
	if got := db.GetMetaString("email:mailsieve_last_refresh"); got == "" {
		t.Error("webmail rules have no inventory")
	}
}

func TestManualCheckLeavesScriptHostsForTheLiveScan(t *testing.T) {
	const check = "db_options_new_external_script"
	option := func(name, host string) string {
		return name + "\t<script src=\"https://" + host + "/a.js\"></script>"
	}
	setup := func(t *testing.T) (rows *[]string, scan func(ctx context.Context) []alert.Finding) {
		withTestStore(t)
		rows = new([]string)
		withCapturedQueries(t, func(q string) []string {
			if strings.Contains(q, "option_value LIKE '%<script%src%'") {
				return *rows
			}
			return nil
		})
		return rows, func(ctx context.Context) []alert.Finding {
			return checkWPOptions("alice", wpDBCreds{dbName: "alice_wp", queryCtx: ctx}, "wp_")
		}
	}
	for _, first := range []string{"scheduled", "manual"} {
		t.Run("first scan "+first, func(t *testing.T) {
			rows, scan := setup(t)
			ctx := context.Background()
			if first == "manual" {
				ctx = dryRunContext()
			}
			*rows = []string{option("widget_text", "cdn.example.net")}
			if got := scan(ctx); reports(got, check) {
				t.Fatalf("first scan = %+v, want existing hosts accepted", got)
			}
			*rows = append(*rows, option("footer", "new.example.org"))
			for _, ctx := range []context.Context{dryRunContext(), dryRunContext(), context.Background()} {
				if got := scan(ctx); len(got) != 1 || got[0].Check != check {
					t.Fatalf("findings = %+v, want the new host in every scan until the scheduled one", got)
				}
			}
			if got := scan(context.Background()); len(got) != 0 {
				t.Fatalf("reported host repeated: %+v", got)
			}
		})
	}
	// An inventory of an earlier release lacks hosts in stored markup. They
	// are not new, whichever scan reads them first.
	t.Run("earlier inventory", func(t *testing.T) {
		rows, scan := setup(t)
		useEarlierScriptInventory(t, externalScriptSiteKey("alice_wp", "wp_"))
		*rows = []string{"widget_text\t" + `{"html":"<script src=\"https:\/\/old.example.net\/a.js\"><\/script>"}`}
		for _, ctx := range []context.Context{dryRunContext(), context.Background(), context.Background()} {
			if got := scan(ctx); len(got) != 0 {
				t.Fatalf("host missing from an earlier inventory reported as new: %+v", got)
			}
		}
	})
}

// Switching the active webmail script is a change without a new file.
func TestManualCheckLeavesActiveSieveSwitchForTheLiveScan(t *testing.T) {
	withTestStore(t)
	h := newTrackedHost(t)
	mock := osFS.(*mockOS)
	mock.readlink = func(name string) (string, error) { return os.Readlink(filepath.Join(h.root, name)) }
	const box = "/home/alice/mail/example.com/sales/"
	h.write("/etc/localdomains", "example.com\n")
	h.write(box+"sieve/quiet.sieve", "keep;\n")
	h.write(box+"sieve/forward.sieve", `if header :contains "subject" "invoice" { redirect "drop@example.org"; }`)
	activate := func(script string) {
		link := filepath.Join(h.root, box, ".dovecot.sieve")
		_ = os.Remove(link)
		if err := os.Symlink("sieve/"+script, link); err != nil {
			t.Fatal(err)
		}
	}
	activate("quiet.sieve")
	h.scan(CheckMailFilters)
	activate("forward.sieve")
	for _, ctx := range []context.Context{dryRunContext(), dryRunContext(), context.Background()} {
		if got := CheckMailFilters(ctx, h.cfg, h.st); len(got) != 1 || got[0].Check != "email_filter_forwarder" {
			t.Fatalf("findings = %+v, want the activated rule until the scheduled scan", got)
		}
	}
	if got := h.scan(CheckMailFilters); len(got) != 0 {
		t.Fatalf("reported rule repeated: %+v", got)
	}
}

// Verifying mailbox passwords runs once per interval. A manual check must
// leave that run to the scheduled scan, which sends the alert.
func TestManualCheckLeavesPasswordAuditDue(t *testing.T) {
	withTestStore(t)
	withWeakPasswords(t, []string{"fixture-secret-123"})
	withTestHIBP(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("0:0")) })
	h := newTrackedHost(t)
	h.cfg.EmailProtection.PasswordCheckIntervalMin = 1440
	h.write("/home/alice/etc/example.test/shadow", "mailbox:{PLAIN}fixture-secret-123\n")
	for _, ctx := range []context.Context{dryRunContext(), dryRunContext(), context.Background()} {
		if got := CheckEmailPasswords(ctx, h.cfg, h.st); !reports(got, "email_weak_password") {
			t.Fatalf("findings = %+v, want the weak password until the scheduled scan", got)
		}
	}
	if got := h.scan(CheckEmailPasswords); len(got) != 0 {
		t.Fatalf("audit ran again inside the interval: %+v", got)
	}
}

func TestManualCheckLeavesMissingStoreWarningForTheLiveScan(t *testing.T) {
	previous := store.Global()
	store.SetGlobal(nil)
	t.Cleanup(func() { store.SetGlobal(previous) })
	h := newTrackedHost(t)
	for _, ctx := range []context.Context{dryRunContext(), dryRunContext(), context.Background()} {
		if got := CheckMailFilters(ctx, h.cfg, h.st); len(got) != 1 {
			t.Fatalf("findings = %+v, want the warning until the scheduled scan", got)
		}
	}
	if got := h.scan(CheckMailFilters); len(got) != 0 {
		t.Fatalf("warning repeated: %+v", got)
	}
}

// No account scan sends its findings to the alert channels on its own.
func TestAccountScanLeavesChangesForTheLiveScan(t *testing.T) {
	const check = "db_options_new_external_script"
	withTestStore(t)
	h := newTrackedHost(t)
	h.write("/home/alice/public_html/wp-config.php",
		"<?php\ndefine('DB_NAME', 'alice_wp');\ndefine('DB_USER', 'alice');\ndefine('DB_PASSWORD', 'dummy');\n$table_prefix = 'wp_';\n")
	option := func(name, host string) string {
		return name + "\t<script src=\"https://" + host + "/a.js\"></script>"
	}
	rows := []string{option("widget_text", "cdn.example.net")}
	withCapturedQueries(t, func(q string) []string {
		if strings.Contains(q, "option_value LIKE '%<script%src%'") {
			return rows
		}
		return nil
	})
	h.scan(CheckDatabaseContent)
	rows = append(rows, option("footer", "new.example.org"))
	for name, opts := range map[string]AccountScanOptions{
		"quick": DefaultAccountScanOptions(h.cfg), "full": FullScanOptions(h.cfg, false),
	} {
		if got := RunAccountScanWithOptions(context.Background(), h.cfg, h.st, "alice", opts); !reports(got, check) {
			t.Fatalf("%s account scan = %+v, want %s", name, got, check)
		}
	}
	if got := h.scan(CheckDatabaseContent); !reports(got, check) {
		t.Fatalf("scheduled scan = %+v, want %s", got, check)
	}
}
