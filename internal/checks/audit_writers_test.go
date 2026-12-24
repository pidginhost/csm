package checks

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/auditd"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// auditFixtureEnd is just after the last event of testdata/audit/file_changes.log,
// records a real kernel and auditd wrote for CSM's rules.
var auditFixtureEnd = time.Unix(1797972476, 0)

type timedFileInfo struct {
	fakeFileInfo
	modified time.Time
}

func (i timedFileInfo) ModTime() time.Time { return i.modified }

// mockAuditLog serves content as the audit log. Every watched file reports
// changed as its last change.
func mockAuditLog(t *testing.T, content string, changed time.Time) *mockOS {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &mockOS{
		open: func(name string) (*os.File, error) {
			if name == afAlgLogPath {
				return os.Open(path)
			}
			return nil, os.ErrNotExist
		},
		stat: func(name string) (os.FileInfo, error) {
			return timedFileInfo{fakeFileInfo{name: filepath.Base(name)}, changed}, nil
		},
	}
	// Without a link both calls describe the same file.
	m.lstat = func(name string) (os.FileInfo, error) { return m.stat(name) }
	withMockOS(t, m)
	return m
}

func auditFixture(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("testdata/audit/file_changes.log")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func auditContext(t *testing.T, f alert.Finding) string {
	t.Helper()
	findings := []alert.Finding{f}
	AttributeFileChanges(findings)
	return findings[0].Context
}

// auditRuleReaders names, for each deployed rule key, a finding that has to
// gain the writer from it.
var auditRuleReaders = map[string]struct {
	finding alert.Finding
	program string
}{
	"csm_shadow_change":         {alert.Finding{Check: "shadow_change"}, "/usr/sbin/chpasswd"},
	"csm_passwd_change":         {alert.Finding{Check: "sensitive_file_modified", FilePath: "/etc/passwd"}, "/usr/sbin/usermod"},
	"csm_group_change":          {alert.Finding{Check: "sensitive_file_modified", FilePath: "/etc/group"}, "/usr/sbin/useradd"},
	"csm_sshd_change":           {alert.Finding{Check: "sensitive_file_modified", FilePath: "/etc/ssh/sshd_config"}, "/opt/my bash"},
	"csm_root_ssh_keys":         {alert.Finding{Check: "ssh_keys", FilePath: "/root/.ssh/authorized_keys"}, "/usr/bin/bash"},
	"csm_whm_api_tokens":        {alert.Finding{Check: "api_tokens", Message: "WHM root API tokens changed"}, "/usr/bin/bash"},
	"csm_crontab_change":        {alert.Finding{Check: "crontab_change", FilePath: "/var/spool/cron/root"}, "/usr/bin/crontab"},
	"csm_crond_change":          {alert.Finding{Check: "crond_change", FilePath: "/etc/cron.d/new"}, "/usr/bin/sed"},
	"csm_system_crontab_change": {alert.Finding{Check: "sensitive_file_modified", FilePath: "/etc/crontab"}, "/usr/bin/bash"},
	"csm_anacrontab_change":     {alert.Finding{Check: "sensitive_file_modified", FilePath: "/etc/anacrontab"}, "/usr/bin/bash"},
	"csm_ld_preload_change":     {alert.Finding{Check: "sensitive_file_modified", FilePath: "/etc/ld.so.preload"}, "/usr/bin/bash"},
	"csm_systemd_change":        {alert.Finding{Check: "sensitive_file_modified", FilePath: "/etc/systemd/system/new.service"}, "/usr/bin/bash"},
	"csm_pam_change":            {alert.Finding{Check: "sensitive_file_modified", FilePath: "/etc/pam.d/new"}, "/usr/bin/bash"},
	"csm_rc_local_change":       {alert.Finding{Check: "sensitive_file_modified", FilePath: "/etc/rc.local"}, "/usr/bin/bash"},
	"csm_profile_change":        {alert.Finding{Check: "sensitive_file_modified", FilePath: "/etc/profile.d/new.sh"}, "/usr/bin/bash"},
	"csm_root_shell_change":     {alert.Finding{Check: "sensitive_file_modified", FilePath: "/root/.bashrc"}, "/usr/bin/bash"},
	"csm_binary_tamper":         {alert.Finding{Check: "integrity", FilePath: "/opt/csm/csm"}, "/usr/bin/mv"},
	"csm_config_tamper":         {alert.Finding{Check: "integrity", FilePath: "/opt/csm/csm.yaml"}, "/usr/bin/bash"},
}

func TestEveryDeployedAuditRuleHasAReader(t *testing.T) {
	mockAuditLog(t, auditFixture(t), auditFixtureEnd)
	keys := auditd.RuleKeys()
	if len(keys) == 0 {
		t.Fatal("no deployed rules")
	}
	for _, key := range keys {
		if key == "csm_af_alg_socket" {
			line := `type=SYSCALL msg=audit(1.0:1): a0=38 uid=1001 exe="/x" key="` + key + `"`
			if _, ok := ParseAFAlgEventLine(line); !ok {
				t.Errorf("%s: the AF_ALG reader ignores it", key)
			}
			continue
		}
		reader, ok := auditRuleReaders[key]
		if !ok {
			t.Errorf("%s: deployed without a reader", key)
			continue
		}
		if got := auditContext(t, reader.finding); !strings.Contains(got, `"`+reader.program+`"`) {
			t.Errorf("%s: context = %q, want program %s", key, got, reader.program)
		}
	}
}

// The package ships its own copy, which stays in place in observe mode.
func TestPackagedAuditRulesHaveReaders(t *testing.T) {
	deployed := make(map[string]bool)
	for _, key := range auditd.RuleKeys() {
		deployed[key] = true
	}
	body, err := os.ReadFile("../../build/packaging/csm.audit.rules")
	if err != nil {
		t.Fatal(err)
	}
	keys := 0
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		keys++
		if key := fields[len(fields)-1]; !deployed[key] {
			t.Errorf("packaged rule %q has no reader", line)
		}
	}
	if keys == 0 {
		t.Fatal("no packaged rules")
	}
}

func TestAuditWriterNamesLoginUserAndProgram(t *testing.T) {
	withUIDCache(t, "root:x:0:0::/root:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\n")
	mockAuditLog(t, `type=SYSCALL msg=audit(1797972470.100:9): arch=c000003e syscall=82 success=yes exit=0 pid=10 auid=1001 uid=0 comm="vim" exe="/usr/bin/vim" key="csm_sshd_change"`+"\n",
		time.UnixMilli(1797972470100))
	got := auditContext(t, alert.Finding{Check: "sensitive_file_modified", FilePath: "/etc/ssh/sshd_config"})
	want := auditWritersPrefix + "/etc/ssh/sshd_config\n" +
		time.Unix(1797972470, 0).Format("2006-01-02 15:04:05") + `: root (login user: alice), program "/usr/bin/vim"`
	if got != want {
		t.Fatalf("context:\n%s\nwant:\n%s", got, want)
	}
}

func TestAuditWriterReportsMissingLoginUser(t *testing.T) {
	mockAuditLog(t, auditFixture(t), auditFixtureEnd)
	got := auditContext(t, alert.Finding{Check: "root_password_change"})
	if !strings.Contains(got, "(no login user)") {
		t.Fatalf("context = %q", got)
	}
}

func TestAuditWriterMatchesOnlyTheNamedDirectoryEntry(t *testing.T) {
	withUIDCache(t, "root:x:0:0::/root:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\n")
	mockAuditLog(t, auditFixture(t), auditFixtureEnd)
	alice := auditContext(t, alert.Finding{Check: "suspicious_crontab", FilePath: "/var/spool/cron/alice"})
	if !strings.Contains(alice, ": alice (") || strings.Contains(alice, ": root (") {
		t.Errorf("alice's crontab: %q", alice)
	}
	root := auditContext(t, alert.Finding{Check: "crontab_change", FilePath: "/var/spool/cron/root"})
	if !strings.Contains(root, ": root (") || strings.Contains(root, ": alice (") {
		t.Errorf("root's crontab: %q", root)
	}
	if got := auditContext(t, alert.Finding{Check: "crond_change", FilePath: "/etc/cron.d/other"}); got != "" {
		t.Errorf("untouched cron.d file: %q", got)
	}
}

func TestAuditWriterIgnoresRefusedWritesAndRuleLoads(t *testing.T) {
	// alice's writes to /etc/passwd in the fixture were refused.
	withUIDCache(t, "root:x:0:0::/root:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\n")
	mockAuditLog(t, auditFixture(t), auditFixtureEnd)
	got := auditContext(t, alert.Finding{Check: "sensitive_file_modified", FilePath: "/etc/passwd"})
	if got == "" || strings.Contains(got, "alice") {
		t.Errorf("refused write named as a writer: %q", got)
	}
	mockAuditLog(t, `type=CONFIG_CHANGE msg=audit(1797972470.100:9): auid=0 ses=1 op=add_rule key="csm_shadow_change" list=4 res=1`+"\n", time.UnixMilli(1797972470100))
	if got := auditContext(t, alert.Finding{Check: "shadow_change"}); got != "" {
		t.Errorf("rule load named as a writer: %q", got)
	}
}

func TestAuditWriterOmitsEventsOlderThanTheChange(t *testing.T) {
	// auditd was stopped when the file changed: the last event it has is
	// about an earlier write by someone else.
	mockAuditLog(t, auditFixture(t), auditFixtureEnd.Add(time.Hour))
	if got := auditContext(t, alert.Finding{Check: "shadow_change"}); got != "" {
		t.Fatalf("stale event named as the writer: %q", got)
	}
}

func TestAuditWriterListsDistinctWritersNewestFirst(t *testing.T) {
	line := func(at, serial, exe string) string {
		return `type=SYSCALL msg=audit(` + at + `:` + serial + `): success=yes auid=0 uid=0 comm="x" exe="` + exe + `" key="csm_shadow_change"` + "\n"
	}
	mockAuditLog(t, line("1797960000.0", "1", "/bin/hours-ago")+
		line("1797972460.0", "2", "/bin/a")+line("1797972461.0", "3", "/bin/a")+
		line("1797972462.0", "4", "/bin/b")+line("1797972463.0", "5", "/bin/c")+line("1797972464.0", "6", "/bin/d"),
		time.Unix(1797972464, 0))
	lines := strings.Split(auditContext(t, alert.Finding{Check: "shadow_change"}), "\n")
	if len(lines) != 4 {
		t.Fatalf("lines = %q, want a heading and three writers", lines)
	}
	for i, want := range []string{"/bin/d", "/bin/c", "/bin/b"} {
		if !strings.Contains(lines[i+1], want) {
			t.Errorf("writer %d = %q, want %s", i, lines[i+1], want)
		}
	}
	mockAuditLog(t, line("1797960000.0", "1", "/bin/hours-ago")+line("1797972464.0", "6", "/bin/d"), time.Unix(1797972464, 0))
	if got := auditContext(t, alert.Finding{Check: "shadow_change"}); strings.Contains(got, "hours-ago") {
		t.Errorf("unrelated earlier writer listed: %q", got)
	}
}

func TestAuditWriterReadsRotatedLogAndNodePrefix(t *testing.T) {
	m := mockAuditLog(t, "", time.UnixMilli(1797972470100))
	rotated := filepath.Join(t.TempDir(), "audit.log.1")
	if err := os.WriteFile(rotated, []byte(`node=web type=SYSCALL msg=audit(1797972470.1:9): success=yes auid=0 uid=0 comm="vi" exe="/usr/bin/vi" key="csm_shadow_change"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	current := m.open
	m.open = func(name string) (*os.File, error) {
		if name == afAlgLogPath+".1" {
			return os.Open(rotated)
		}
		return current(name)
	}
	if got := auditContext(t, alert.Finding{Check: "shadow_change"}); !strings.Contains(got, "/usr/bin/vi") {
		t.Fatalf("context = %q", got)
	}
	m.open = func(name string) (*os.File, error) {
		if name == afAlgLogPath+".1" {
			return os.Open(rotated)
		}
		return nil, os.ErrPermission
	}
	if got := auditContext(t, alert.Finding{Check: "shadow_change"}); got != "" {
		t.Fatalf("unreadable current log, displayed rotated event: %q", got)
	}
}

func TestAuditWriterKeepsFindingIdentityAndExistingContext(t *testing.T) {
	mockAuditLog(t, auditFixture(t), auditFixtureEnd)
	before := alert.Finding{Check: "shadow_change", Message: "/etc/shadow modified", Details: "d", Context: "earlier note"}
	findings := []alert.Finding{before}
	AttributeFileChanges(findings)
	AttributeFileChanges(findings)
	got := findings[0]
	if got.Key() != before.Key() || got.Fingerprint() != before.Fingerprint() {
		t.Error("the writer changed the finding's identity")
	}
	if !strings.HasPrefix(got.Context, "earlier note\n"+auditWritersPrefix) || strings.Count(got.Context, auditWritersPrefix) != 1 {
		t.Errorf("context = %q", got.Context)
	}
}

func TestAuditWriterEscapesHostileNames(t *testing.T) {
	// "/tmp/a\nCRITICAL" as auditd encodes it.
	mockAuditLog(t, `type=SYSCALL msg=audit(1797972470.1:9): success=yes auid=0 uid=0 comm="x" exe=2F746D702F610A435249544943414C key="csm_shadow_change"`+"\n", time.UnixMilli(1797972470100))
	got := auditContext(t, alert.Finding{Check: "shadow_change"})
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, `"/tmp/a\nCRITICAL"`) {
		t.Fatalf("context = %q", got)
	}
}

// The watched directory holds every account's token file, so the note names it.
func TestAuditWriterNamesTheTokenFile(t *testing.T) {
	mockAuditLog(t, auditFixture(t), auditFixtureEnd)
	got := auditContext(t, alert.Finding{Check: "api_tokens", Message: "WHM root cluster trust tokens changed"})
	if !strings.Contains(got, "/var/cpanel/authn/api_tokens_v2/whostmgr/root.json") {
		t.Fatalf("context = %q", got)
	}
}

func TestAuditWriterReadsNoLogForUnrelatedFindings(t *testing.T) {
	m := mockAuditLog(t, "", time.Now())
	m.open = func(string) (*os.File, error) { t.Error("audit log opened"); return nil, os.ErrNotExist }
	for _, f := range []alert.Finding{
		{Check: "webshell", FilePath: "/home/alice/public_html/x.php"},
		{Check: "ssh_keys", Message: "User authorized_keys modified: /home/alice/.ssh/authorized_keys"},
		{Check: "api_tokens", Message: "User alice has full-access API token 'x' with no IP whitelist"},
		{Check: "sensitive_file_modified", FilePath: "/etc/sudoers"},
		{Check: "shadow_change", ScanCarryForward: true},
	} {
		if got := auditContext(t, f); got != "" {
			t.Errorf("%s: context = %q", f.Check, got)
		}
	}
}

func TestHostsWithoutAuditdKeepTheirFindings(t *testing.T) {
	withMockOS(t, &mockOS{})
	for key, reader := range auditRuleReaders {
		if got := auditContext(t, reader.finding); got != "" {
			t.Errorf("%s: context = %q", key, got)
		}
	}
}

// The root key finding has to name its file, or no rule matches it.
func TestRootSSHKeyChangeNamesItsWriter(t *testing.T) {
	m := mockAuditLog(t, auditFixture(t), auditFixtureEnd)
	m.readFile = func(name string) ([]byte, error) {
		if name == rootAuthorizedKeys {
			return []byte("ssh-ed25519 AAAA new\n"), nil
		}
		return nil, os.ErrNotExist
	}
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.SetRaw("_ssh_root_keys_hash", "earlier")
	findings, _ := runParallel(&config.Config{}, st, []namedCheck{{"ssh_keys", CheckSSHKeys}}, "test", true)
	if len(findings) != 1 || !strings.Contains(findings[0].Context, "/usr/bin/bash") {
		t.Fatalf("findings = %+v", findings)
	}
}

func withUIDCache(t *testing.T, passwd string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(path, []byte(passwd), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(swapDefaultUIDCacheForTest(path))
}

func TestAuditWriterRequiresTheChangedFile(t *testing.T) {
	log := auditFixture(t)
	for _, tc := range []struct {
		name          string
		before, after string
		finding       alert.Finding
	}{
		{"nested cron", "/var/spool/cron/alice", "/var/spool/cron/archive/alice", alert.Finding{Check: "suspicious_crontab", FilePath: "/var/spool/cron/alice"}},
		{"relative cron", "", "", alert.Finding{Check: "crond_change", FilePath: "/etc/cron.d/sub/new"}},
		{"other account", "whostmgr/root.json", "whostmgr/alice.json", alert.Finding{Check: "api_tokens", Message: "WHM root API tokens changed"}},
		{"inactive config", "", "", alert.Finding{Check: "integrity", FilePath: "/etc/csm/csm.yaml"}},
		{"unknown target", "", "", alert.Finding{Check: "integrity"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockAuditLog(t, strings.ReplaceAll(log, tc.before, tc.after), auditFixtureEnd)
			if got := auditContext(t, tc.finding); got != "" {
				t.Fatalf("unrelated write: %q", got)
			}
		})
	}
	mockAuditLog(t, log, auditFixtureEnd)
	for _, tc := range []struct{ path, program string }{
		{"/opt/csm/csm", "/usr/bin/mv"},
		{"/opt/csm/csm.yaml", "/usr/bin/bash"},
	} {
		got := auditContext(t, alert.Finding{Check: "integrity", FilePath: tc.path})
		if strings.Count(got, auditWritersPrefix) != 1 || !strings.HasPrefix(got, auditWritersPrefix+tc.path+"\n") || !strings.Contains(got, tc.program) {
			t.Errorf("%s: wrong integrity context %q", tc.path, got)
		}
	}
}

func TestAuditWriterRequiresChangeTime(t *testing.T) {
	f := alert.Finding{Check: "shadow_change", Severity: alert.Critical, Context: "prior"}
	for _, kind := range []string{"missing", "later change", "stale log"} {
		t.Run(kind, func(t *testing.T) {
			m := mockAuditLog(t, auditFixture(t), auditFixtureEnd)
			before := f
			switch kind {
			case "missing":
				m.stat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
			case "later change":
				before.Timestamp = auditFixtureEnd.Add(-time.Minute)
			case "stale log":
				before.Timestamp = auditFixtureEnd.Add(time.Hour)
				mockAuditLog(t, auditFixture(t), before.Timestamp)
			}
			findings := []alert.Finding{before}
			AttributeFileChanges(findings)
			if got := findings[0]; got.Context != before.Context || got.Severity != before.Severity || got.Key() != before.Key() || got.Fingerprint() != before.Fingerprint() {
				t.Fatalf("changed finding without evidence: %+v", got)
			}
		})
	}
}

func TestAuditWriterIgnoresLaterOpens(t *testing.T) {
	log := auditFixture(t) + `type=SYSCALL msg=audit(1797972490.001:180): success=yes auid=1001 uid=0 comm="bash" exe="/bin/bash" key="csm_shadow_change"
type=PATH msg=audit(1797972490.001:180): name="/etc/shadow" nametype=NORMAL
`
	mockAuditLog(t, log, time.UnixMilli(1797972473939))
	got := auditContext(t, alert.Finding{Check: "shadow_change"})
	if !strings.Contains(got, "/usr/sbin/chpasswd") || strings.Contains(got, "bash") || strings.Contains(got, "usermod") {
		t.Errorf("opens after the last change: %q", got)
	}
}

func TestAuditWriterOrdersByEventTime(t *testing.T) {
	mockAuditLog(t, `type=SYSCALL msg=audit(1797972470.000:3): success=yes auid=0 uid=0 exe="/new" key="csm_shadow_change"
type=SYSCALL msg=audit(1797960000.000:2): success=yes auid=0 uid=0 exe="/old" key="csm_shadow_change"
`, time.Unix(1797972470, 0))
	if got := auditContext(t, alert.Finding{Check: "shadow_change"}); !strings.Contains(got, "/new") || strings.Contains(got, "/old") {
		t.Fatalf("out-of-order records: %q", got)
	}
}

func TestAuditWriterDoesNotMixNodesOrUnresolvedNames(t *testing.T) {
	mockAuditLog(t, `node=first type=SYSCALL msg=audit(1797972470.000:3): success=yes auid=0 uid=0 exe="/other" key="csm_crond_change"
node=second type=PATH msg=audit(1797972470.000:3): name="/etc/cron.d/job" nametype=NORMAL
type=SYSCALL msg=audit(1797972470.000:4): success=yes auid=0 uid=0 exe="/unknown" key="csm_crond_change"
type=PATH msg=audit(1797972470.000:4): name="job" nametype=NORMAL
`, time.Unix(1797972470, 0))
	if got := auditContext(t, alert.Finding{Check: "crond_change", FilePath: "/etc/cron.d/job"}); got != "" {
		t.Fatalf("ambiguous path: %q", got)
	}
}

func TestAuditWriterEscapesPathInHeading(t *testing.T) {
	mockAuditLog(t, `type=SYSCALL msg=audit(1797972470.000:3): success=yes auid=0 uid=0 exe="/bin/sh" key="csm_crond_change"
type=PATH msg=audit(1797972470.000:3): name=2F6574632F63726F6E2E642F610A62 nametype=NORMAL
`, time.Unix(1797972470, 0))
	if got := auditContext(t, alert.Finding{Check: "crond_change", FilePath: "/etc/cron.d/a\nb"}); strings.Count(got, "\n") != 1 || !strings.Contains(got, `a\nb`) {
		t.Fatalf("unsafe heading: %q", got)
	}
}

func TestAuditWriterSkipsAmbiguousRelativeOpen(t *testing.T) {
	// openat used descriptor 5, so the CWD cannot identify the directory.
	log := `type=SYSCALL msg=audit(1797972470.000:3): arch=c000003e syscall=257 success=yes a0=5 auid=0 uid=0 exe="/bin/sh" key="csm_crond_change"
type=CWD msg=audit(1797972470.000:3): cwd="/etc/cron.d"
type=PATH msg=audit(1797972470.000:3): name="job" nametype=NORMAL
`
	f := alert.Finding{Check: "crond_change", FilePath: "/etc/cron.d/job"}
	mockAuditLog(t, log, time.Unix(1797972470, 0))
	if got := auditContext(t, f); got != "" {
		t.Fatalf("directory descriptor treated as cwd: %q", got)
	}
	mockAuditLog(t, strings.Replace(log, "a0=5", "a0=ffffff9c", 1), time.Unix(1797972470, 0))
	if got := auditContext(t, f); !strings.Contains(got, "/bin/sh") {
		t.Fatalf("missed AT_FDCWD: %q", got)
	}
}

func TestAuditWriterScansPastLongRecords(t *testing.T) {
	mockAuditLog(t, `type=SYSCALL msg=audit(1797972460.000:1): success=yes auid=0 uid=0 exe="/earlier" key="csm_shadow_change"
`+strings.Repeat("x", 70000)+`
type=SYSCALL msg=audit(1797972470.000:2): success=yes auid=0 uid=0 exe="/latest" key="csm_shadow_change"
`, time.Unix(1797972470, 0))
	if got := auditContext(t, alert.Finding{Check: "shadow_change"}); !strings.Contains(got, "/latest") {
		t.Fatalf("lost last event: %q", got)
	}
}

// auditd's plain log format has no decoded syscall name, and mv replaces a
// file through renameat2.
func TestAuditWriterReadsRelativeReplaceInPlainLogs(t *testing.T) {
	log := func(key, dir, name string) string {
		return `type=SYSCALL msg=audit(1797972470.000:9): arch=c000003e syscall=316 success=yes a0=ffffff9c a1=1 a2=ffffff9c a3=2 auid=0 uid=0 comm="mv" exe="/usr/bin/mv" key="` + key + `"
type=CWD msg=audit(1797972470.000:9): cwd="` + dir + `"
type=PATH msg=audit(1797972470.000:9): item=0 name="new" nametype=DELETE
type=PATH msg=audit(1797972470.000:9): item=1 name="` + name + `" nametype=CREATE
`
	}
	mockAuditLog(t, log("csm_crond_change", "/etc/cron.d", "job"), time.Unix(1797972470, 0))
	if got := auditContext(t, alert.Finding{Check: "crond_change", FilePath: "/etc/cron.d/job"}); !strings.Contains(got, "/usr/bin/mv") {
		t.Errorf("cron.d: %q", got)
	}
	// One file per key: the name adds nothing, even relative to a descriptor.
	mockAuditLog(t, strings.ReplaceAll(log("csm_shadow_change", "/", "shadow"), "ffffff9c", "5"), time.Unix(1797972470, 0))
	if got := auditContext(t, alert.Finding{Check: "shadow_change"}); !strings.Contains(got, "/usr/bin/mv") {
		t.Errorf("shadow: %q", got)
	}
}

// Installs link the legacy config path to the current one.
func TestAuditWriterFollowsTheConfigLink(t *testing.T) {
	config := filepath.Join(t.TempDir(), "csm.yaml")
	if err := os.WriteFile(config, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(config)
	if err != nil {
		t.Fatal(err)
	}
	at := fmt.Sprintf("%d.%03d:7", info.ModTime().Unix(), info.ModTime().Nanosecond()/int(time.Millisecond))
	m := mockAuditLog(t, `type=SYSCALL msg=audit(`+at+`): success=yes auid=0 uid=0 exe="/bin/sh" key="csm_config_tamper"
type=PATH msg=audit(`+at+`): name="/opt/csm/csm.yaml" nametype=NORMAL
`, time.Time{})
	m.stat = func(string) (os.FileInfo, error) { return info, nil }
	got := auditContext(t, alert.Finding{Check: "integrity", FilePath: "/etc/csm/csm.yaml"})
	if !strings.Contains(got, "/bin/sh") {
		t.Fatalf("context = %q", got)
	}
}

// cPanel does not document where it keeps root's tokens.
func TestAuditWriterFindsRootTokenFileInAnyLayout(t *testing.T) {
	finding := alert.Finding{Check: "api_tokens", Message: "WHM root API tokens changed"}
	for logged, want := range map[string]bool{
		"whostmgr/root.json": true, "root": true, "v3/root.yaml": true,
		"whostmgr/alice.json": false, "cpanel/rooted.json": false,
	} {
		mockAuditLog(t, strings.ReplaceAll(auditFixture(t), "whostmgr/root.json", logged), auditFixtureEnd)
		got := auditContext(t, finding)
		if (got != "") != want || want && !strings.Contains(got, "/var/cpanel/authn/api_tokens_v2/"+logged) {
			t.Errorf("%s: context = %q", logged, got)
		}
	}
}

func TestAuditWriterRejectsContradictorySingleFilePath(t *testing.T) {
	log := `type=SYSCALL msg=audit(1797972470.000:3): success=yes auid=0 uid=0 exe="/other" key="csm_shadow_change"
type=PATH msg=audit(1797972470.000:3): name="/etc/shadow.old" nametype=NORMAL
`
	mockAuditLog(t, log, time.Unix(1797972470, 0))
	if got := auditContext(t, alert.Finding{Check: "shadow_change"}); got != "" {
		t.Fatalf("different file: %q", got)
	}
}

func TestAuditWriterMatchesRenameDestination(t *testing.T) {
	for _, syscall := range []string{
		"arch=c000003e syscall=316", "arch=c00000b7 syscall=38",
		"arch=40000003 syscall=302", "arch=40000003 syscall=353", "SYSCALL=renameat2",
	} {
		t.Run(syscall, func(t *testing.T) {
			log := `type=SYSCALL msg=audit(1797972470.000:9): ` + syscall + ` success=yes a0=5 a2=ffffff9c auid=0 uid=0 exe="/bin/mv" key="csm_crond_change"
type=CWD msg=audit(1797972470.000:9): cwd="/etc/cron.d"
type=PATH msg=audit(1797972470.000:9): name="/etc/cron.d/source" nametype=DELETE
type=PATH msg=audit(1797972470.000:9): name="target" nametype=CREATE
`
			mockAuditLog(t, log, time.Unix(1797972470, 0))
			f := alert.Finding{Check: "crond_change", FilePath: "/etc/cron.d/target"}
			if got := auditContext(t, f); !strings.Contains(got, "/bin/mv") {
				t.Errorf("missing destination: %q", got)
			}
			if got := auditContext(t, alert.Finding{Check: "crond_change", FilePath: "/etc/cron.d/source"}); got != "" {
				t.Errorf("removed source: %q", got)
			}
			mockAuditLog(t, strings.Replace(log, "nametype=CREATE", "nametype=NORMAL", 1), time.Unix(1797972470, 0))
			if got := auditContext(t, f); got != "" {
				t.Errorf("assumed relative name was the destination: %q", got)
			}
			mockAuditLog(t, strings.Replace(log, "a2=ffffff9c", "a2=6", 1), time.Unix(1797972470, 0))
			if got := auditContext(t, f); got != "" {
				t.Errorf("unknown destination directory: %q", got)
			}
		})
	}
}

func TestAuditWriterValidatesRootTokenCandidates(t *testing.T) {
	f := alert.Finding{Check: "api_tokens", Message: "WHM root API tokens changed", Timestamp: auditFixtureEnd}
	for _, tc := range []struct {
		name, at, kind string
		wantNote       bool
	}{
		{"after finding", "1797972477", "NORMAL", true},
		{"missing", "1797972475", "CREATE", true},
		{"opened after change", "1797972475", "NORMAL", true},
		{"removed", "1797972475", "DELETE", true},
		{"ambiguous", "1797972475", "NORMAL", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := whmAPITokensDir + "other/root.json"
			log := auditFixture(t) + fmt.Sprintf(`type=SYSCALL msg=audit(%[1]s.000:201): success=yes auid=0 uid=0 exe="/other" key="csm_whm_api_tokens"
type=PATH msg=audit(%[1]s.000:201): name="%[2]s" nametype=%[3]s
`, tc.at, other, tc.kind)
			m := mockAuditLog(t, log, auditFixtureEnd)
			stat := m.stat
			m.stat = func(path string) (os.FileInfo, error) {
				if path == other {
					switch tc.name {
					case "missing":
						return nil, os.ErrNotExist
					case "opened after change":
						return timedFileInfo{modified: auditFixtureEnd.Add(-time.Hour)}, nil
					}
				}
				return stat(path)
			}
			got := auditContext(t, f)
			if tc.wantNote {
				if !strings.Contains(got, "whostmgr/root.json") || !strings.Contains(got, "/usr/bin/bash") || strings.Contains(got, "/other") {
					t.Fatalf("wrong token context: %q", got)
				}
			} else if got != "" {
				t.Fatalf("guessed between files: %q", got)
			}
		})
	}
}

func TestAuditWriterUsesOneConfigSnapshot(t *testing.T) {
	config := filepath.Join(t.TempDir(), "replacement")
	if err := os.WriteFile(config, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	replacement, err := os.Stat(config)
	if err != nil {
		t.Fatal(err)
	}
	m := mockAuditLog(t, auditFixture(t), auditFixtureEnd)
	stat := m.stat
	m.stat = func(path string) (os.FileInfo, error) {
		// The config and its link both point at a new file after the initial stat.
		m.stat = func(string) (os.FileInfo, error) { return replacement, nil }
		return stat(path)
	}
	if got := auditContext(t, alert.Finding{Check: "integrity", FilePath: csmConfigPath}); got != "" {
		t.Fatalf("used the replacement's link for the earlier change: %q", got)
	}
}

func TestAuditWriterDoesNotInferTokenFileFromOldActivity(t *testing.T) {
	mockAuditLog(t, auditFixture(t), auditFixtureEnd)
	f := alert.Finding{Check: "api_tokens", Message: "WHM root API tokens changed", Timestamp: auditFixtureEnd.Add(24 * time.Hour)}
	if got := auditContext(t, f); got != "" {
		t.Fatalf("stale root file: %q", got)
	}
}

func TestAuditWriterIgnoresRemovedSingleFile(t *testing.T) {
	mockAuditLog(t, `type=SYSCALL msg=audit(1797972470.000:3): success=yes auid=0 uid=0 exe="/bin/rm" key="csm_shadow_change"
type=PATH msg=audit(1797972470.000:3): name="/etc/shadow" nametype=DELETE
`, time.Unix(1797972471, 0))
	if got := auditContext(t, alert.Finding{Check: "shadow_change"}); got != "" {
		t.Fatalf("attributed a replacement to the removal: %q", got)
	}
}
