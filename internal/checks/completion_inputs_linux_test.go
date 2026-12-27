package checks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/advisory"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/yara"
)

// inputHost is a host below a temporary directory that records every file,
// listing and command a check asks for and can make one of them fail.
type inputHost struct {
	mockOS
	root string
	// inputs are the keys in the order of their first use.
	inputs []string
	// failing is the input that fails, or "*" for all of them.
	failing string
	// timeout makes a failing command run out of time instead.
	timeout bool
	// failure is the error of a failing file or listing. Nil means EIO.
	failure  error
	commands func(call string) ([]byte, error)
	// unread are the sites the last scan could not read.
	unread map[string]bool
}

func newInputHost(t *testing.T) *inputHost {
	t.Helper()
	h := &inputHost{root: t.TempDir()}
	below := func(name string) string {
		if strings.HasPrefix(name, h.root) {
			return name
		}
		return filepath.Join(h.root, name)
	}
	h.mockOS = mockOS{
		readFile: func(name string) ([]byte, error) {
			if err := h.use("read", name); err != nil {
				return nil, err
			}
			return os.ReadFile(below(name))
		},
		readRegularFile: func(name string) ([]byte, error) {
			if err := h.use("read", name); err != nil {
				return nil, err
			}
			if info, err := os.Stat(below(name)); err == nil && !info.Mode().IsRegular() {
				return nil, errNonRegularFile
			}
			return os.ReadFile(below(name))
		},
		readDir: func(name string) ([]os.DirEntry, error) {
			if err := h.use("list", name); err != nil {
				return nil, err
			}
			return os.ReadDir(below(name))
		},
		stat: func(name string) (os.FileInfo, error) {
			if err := h.use("stat", name); err != nil {
				return nil, err
			}
			return os.Stat(below(name))
		},
		lstat: func(name string) (os.FileInfo, error) {
			if err := h.use("lstat", name); err != nil {
				return nil, err
			}
			info, err := os.Lstat(below(name))
			// WP-CLI requires a trusted parent and the account UID from passwd.
			if err == nil {
				switch name {
				case "/home":
					return mockOwnerInfo{info, 0}, nil
				case "/home/alice":
					return mockOwnerInfo{info, 1000}, nil
				}
			}
			return info, err
		},
		readlink: func(name string) (string, error) {
			if err := h.use("readlink", name); err != nil {
				return "", err
			}
			return os.Readlink(below(name))
		},
		open: func(name string) (*os.File, error) {
			if err := h.use("open", name); err != nil {
				return nil, err
			}
			f, err := os.Open(below(name))
			if err != nil {
				return nil, err
			}
			if info, err := f.Stat(); err != nil {
				return nil, err
			} else if info.Mode().IsRegular() && h.use("read from", name) != nil {
				_ = f.Close()
				// Opens, and then fails every read.
				return os.OpenFile(below(name), os.O_WRONLY, 0)
			}
			return f, nil
		},
		glob: func(pattern string) ([]string, error) {
			matches, err := filepath.Glob(below(pattern))
			for i := range matches {
				if !strings.HasPrefix(pattern, h.root) {
					matches[i] = strings.TrimPrefix(matches[i], h.root)
				}
			}
			if h.use("glob", pattern) != nil {
				return nil, errPartialListing
			}
			return matches, err
		},
	}
	previous := activeYARABackend
	activeYARABackend = func() yara.Backend { return &deepYARATestBackend{} }
	t.Cleanup(func() { activeYARABackend = previous })
	withMockOS(t, h)
	withMockCmd(t, &mockCmd{
		lookPath: func(name string) (string, error) {
			if h.commands == nil {
				return "", exec.ErrNotFound
			}
			return "/usr/bin/" + name, nil
		},
		run: func(name string, args ...string) ([]byte, error) {
			return h.command(nil, name, args...)
		},
		runContext: func(_ context.Context, name string, args ...string) ([]byte, error) {
			return h.command(context.DeadlineExceeded, name, args...)
		},
		// Only queries with the credentials of a site come this way.
		runWithEnv: func(name string, args []string, _ ...string) ([]byte, error) {
			return h.command(nil, name, args...)
		},
	})
	return h
}

func (h *inputHost) use(op, name string) error {
	key := op + " " + name
	if !slices.Contains(h.inputs, key) {
		h.inputs = append(h.inputs, key)
	}
	if h.failing == key || h.failing == "*" {
		if h.failure != nil {
			return h.failure
		}
		return &os.PathError{Op: op, Path: name, Err: syscall.EIO}
	}
	return nil
}

// command answers like the real runners: Run reports a timeout as no output
// and no error, the runners with a context report it.
func (h *inputHost) command(timeout error, name string, args ...string) ([]byte, error) {
	call := strings.Join(append([]string{name}, args...), " ")
	if h.use("run", call) != nil {
		if h.timeout {
			// The mock command bridge stands in for context-aware database clients.
			if name == "mysql" || name == "/usr/bin/redis-cli" {
				return nil, context.DeadlineExceeded
			}
			return nil, timeout
		}
		return nil, fmt.Errorf("%s: %w", name, syscall.EIO)
	}
	if h.commands == nil {
		if name == "mysql" || name == "/usr/bin/redis-cli" {
			return nil, fmt.Errorf("dial unix: %w", syscall.ENOENT)
		}
		return nil, &exec.Error{Name: name, Err: exec.ErrNotFound}
	}
	return h.commands(call)
}

func (h *inputHost) write(t *testing.T, name, content string) {
	t.Helper()
	path := filepath.Join(h.root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *inputHost) link(t *testing.T, name, target string) {
	t.Helper()
	path := filepath.Join(h.root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

// scan runs a check once against fresh state and reports whether it said that
// it did not complete.
func (h *inputHost) scan(t *testing.T, name string, check CheckFunc) (incomplete bool, findings int) {
	t.Helper()
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	previous := store.Global()
	store.SetGlobal(db)
	defer func() { store.SetGlobal(previous); _ = db.Close() }()
	resetHostCaches()
	defer resetHostCaches()
	if name == "email_weak_password" {
		resetWeakPasswords(t)
	}
	ctx, collector := withIncompleteCheckCollector(context.Background())
	ctx, paths := withCoveragePathCollector(ctx)
	found := check(ctx, inputHostConfig(), st)
	h.unread = paths.unreadSites(name)
	return collector.contains(name), len(found)
}

// resetHostCaches forgets what an earlier scan read, so that a failing input
// is read again.
func resetHostCaches() {
	registeredVolumes.reset()
	resetDomainOwnerCache()
	cpuCoresMu.Lock()
	cpuCoresCache = 0
	cpuCoresMu.Unlock()
}

func inputHostConfig() *config.Config {
	cfg := firewallCfg("")
	cfg.Firewall.IPv6 = true
	cfg.StatePath = "/var/lib/csm"
	cfg.Thresholds.MailQueueCrit, cfg.Thresholds.MailQueueWarn = 2, 1
	cfg.Performance.LoadCriticalMultiplier, cfg.Performance.LoadHighMultiplier = 3, 2
	cfg.Performance.PHPProcessCriticalTotalMult, cfg.Performance.PHPProcessWarnPerUser = 5, 20
	cfg.Performance.MySQLWaitTimeoutMax, cfg.Performance.MySQLJoinBufferMaxMB, cfg.Performance.MySQLMaxConnectionsPerUser = 60, 64, 10
	return cfg
}

const (
	pluginCommand = "runuser -l -s /bin/bash -- alice --noprofile -c " + wpCLIFlags
	pluginSiteURL = pluginCommand + "option get siteurl --path='/home/alice/public_html'"
	pluginList    = pluginCommand + "plugin list --fields=name,status,version,update_version --format=json --path='/home/alice/public_html'"
)

// newFullInputHost is a cPanel host on which every converted check gets to its
// last input.
func newFullInputHost(t *testing.T) *inputHost {
	t.Helper()
	h := newInputHost(t)
	withDefaultHTTPTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("a check on the fake host asked %s", r.URL.Host)
		w.WriteHeader(http.StatusTeapot)
	}))
	withHandlerHTTPClient(t, &wpOrgHTTPClient, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"version":"1.0"}`))
	})
	useRemovedFilesState(t)
	rememberRemovedFile("/home/alice/public_html/wp-content/uploads/gone.php", strings.Repeat("a", 64), 1, "quarantine")
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	platform.SetOverrides(platform.Overrides{
		Panel: ptrPanel(platform.PanelCPanel), WebServer: ptrWebServer(platform.WSLiteSpeed),
		ApacheConfigDir: "/etc/apache2",
		AccessLogPaths:  []string{"/usr/local/apache/logs/access_log"},
		// Discovery resolves links on the real filesystem.
		DomlogGlobs: []string{h.root + "/domlogs/*"},
	})
	now := time.Now()

	process := func(pid, parent, status, cmdline, exe string) {
		dir := "/proc/" + pid
		h.write(t, dir+"/status", status)
		h.write(t, dir+"/cmdline", strings.ReplaceAll(cmdline, " ", "\x00"))
		h.write(t, dir+"/stat", pid+" (p) S "+parent+" 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 100 0 0\n")
		h.link(t, dir+"/exe", exe)
	}
	// The uid cache reads the real passwd file, whose users differ by host.
	passwd := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwd, []byte("alice:x:1000:1000::/home/alice:/bin/bash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(swapDefaultUIDCacheForTest(passwd))
	user := func(name string) string { return "Name:\t" + name + "\nUid:\t1000\t1000\t1000\t1000\n" }
	process("1", "0", "Name:\tinit\nUid:\t0\t0\t0\t0\n", "/sbin/init", "/usr/lib/systemd/systemd")
	process("20", "1", user("[kworker]"), "[kworker]", "/tmp/x")
	process("21", "1", user("lsphp"), "lsphp:/tmp/x.php", "/usr/local/lsws/lsphp81/bin/lsphp")
	h.link(t, "/proc/21/fd/0", "socket:[900]")
	process("22", "1", user("sh"), "sh -c run", "/usr/bin/bash")
	h.link(t, "/proc/22/fd/0", "socket:[900]")
	process("23", "1", user("mysqldump"), "mysqldump --all", "/usr/bin/mysqldump")
	process("24", "1", user("curl"), "curl https://pastebin.com/x", "/usr/bin/curl")
	h.write(t, "/proc/uptime", "999999.00 1.00\n")
	h.write(t, "/proc/loadavg", "50.00 40.00 30.00 1/100 200\n")
	h.write(t, "/proc/cpuinfo", "processor\t: 0\nprocessor\t: 1\n")
	h.write(t, "/proc/meminfo", "MemTotal: 1000 kB\nMemAvailable: 500 kB\nSwapTotal: 1000 kB\nSwapFree: 10 kB\n")
	h.write(t, "/proc/net/unix", "Num RefCount Protocol Flags Type St Inode Path\n0000000000000000: 00000002 00000000 00010000 0001 01 900 /tmp/lshttpd/app.sock\n")
	h.write(t, "/proc/net/tcp", "  sl  local_address rem_address   st\n")
	h.write(t, "/proc/net/tcp6", "  sl  local_address rem_address   st\n")

	h.write(t, "/proc/modules", "xfs 1 0 - Live 0x0\n")

	h.write(t, "/etc/resolv.conf", "nameserver 192.0.2.53\n")
	h.write(t, "/etc/group", "nobody:x:99:\n")
	h.write(t, "/var/named/example.com.db", "@ IN NS ns1.example.com.\n")
	h.write(t, "/etc/cagefs/cagefs.mp", "/usr\n")
	h.write(t, "/var/cpanel/users/alice", "USER=alice\n")
	h.write(t, "/etc/userdomains", "example.com: alice\n")
	h.write(t, "/var/cpanel/logs/autossl/a.log", "certificate installed for example.com\n")
	h.write(t, platform.Detect().ModSecAuditLogPaths[0], "x\n")
	h.write(t, "/etc/shadow", "root:a:1\nbob:b:1\n")
	h.write(t, "/etc/passwd", "root:x:0:0::/root:/bin/bash\nx:x:0:0::/:/bin/bash\n")
	h.write(t, "/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n")
	h.write(t, "/etc/ssh/sshd_config.d/a.conf", "PasswordAuthentication yes\n")
	h.write(t, rootAuthorizedKeys, "ssh-ed25519 AAAA1 a\n")
	h.write(t, cronSpoolDir()+"/root", "1 * * * * true\n")
	h.write(t, cronSpoolDir()+"/alice", "1 * * * * true\n")
	h.write(t, "/etc/cron.d/job", "* * * * * root /usr/bin/a\n")
	h.write(t, authLogPath(), now.Format("Jan _2 15:04:05")+" host sshd[1]: Accepted password for root from 192.0.2.1 port 1 ssh2\n")
	h.write(t, ftpSyslogPath, now.Format("Jan _2 15:04:05")+" host pure-ftpd: (?@192.0.2.1) [WARNING] Authentication failed for user [a]\n")
	h.write(t, "/usr/local/cpanel/logs/access_log", `192.0.2.1 - root [01/01/2026:00:00:00 -0000] "GET /x HTTP/1.1" 200 0 "" "" "s" "-" 2087`+"\n")
	h.write(t, sessionLogPath, "x\n")
	h.write(t, platform.EximMainLog, "2026-12-01 00:00:00 1abcde-000001-AB <= a@example.com H=(x) [192.0.2.1] P=esmtpsa A=dovecot_login:a@example.com S=1\n")
	h.write(t, "/var/spool/exim/input/1abcde-000001-AB-H", "1abcde-000001-AB-H\nroot 0 0\n<a@example.com>\n\n010F From: a@b.com\n")
	h.write(t, "/var/spool/exim/input/1abcde-000001-AB-D", "1abcde-000001-AB-D\nbody\n")
	h.write(t, "/usr/local/apache/logs/access_log", "x\n")
	h.write(t, "/domlogs/example.com", "x\n")
	h.write(t, "/var/log/audit/audit.log", "")

	h.write(t, "/home/alice/.ssh/authorized_keys", "ssh-ed25519 AAAA2 b\n")
	h.write(t, "/home/alice/.bashrc", "alias a=b\n")
	h.write(t, "/home/alice/.cpanel/api_tokens/t", `{"has_full_access":1}`)
	h.link(t, "/home/alice/public_html/link", "/etc/shadow")
	h.write(t, "/home/alice/public_html/composer.lock", `{"packages":[{"name":"a/b","version":"1.0.0"}]}`)
	h.write(t, "/home/alice/package-lock.json", `{"lockfileVersion":3,"packages":{}}`)
	h.write(t, "/home/alice/etc/example.com/bob/filter", "deliver \"x@example.net\"\n")
	h.write(t, "/home/alice/mail/example.com/bob/sieve/a.sieve", "redirect \"x@example.net\";\n")
	h.link(t, "/home/alice/mail/example.com/bob/.dovecot.sieve", "sieve/a.sieve")
	h.write(t, "/etc/vfilters/example.com", "deliver \"x@example.net\"\n")
	h.write(t, "/etc/localdomains", "example.com\n")
	h.write(t, "/etc/userdatadomains", "example.com: alice==root==main==example.com==/home/alice/public_html==192.0.2.10:80\n")
	h.write(t, "/home/alice/etc/example.com/shadow", "bob:{PLAIN}x:1::::::\n")
	h.write(t, "/etc/valiases/example.com", "a@example.com: x@example.net\n")
	h.write(t, "/home/alice/public_html/index.php", "<?php echo 1;\n")
	h.write(t, "/home/alice/public_html/.htaccess", "Options -Indexes\n")
	h.write(t, "/home/alice/public_html/wp-config.php", "<?php define('DB_NAME','a'); define('DB_USER','a'); define('DB_PASSWORD','b'); define('DB_HOST','localhost'); $table_prefix = 'wp_';\n")
	h.write(t, "/home/alice/public_html/wp-content/uploads/a.php", "<?php echo 1;\n")
	h.write(t, "/home/alice/public_html/wp-content/plugins/p/a.php", "<?php echo 1;\n")
	h.write(t, "/home/alice/public_html/timthumb.php", "<?php echo 1;\n")
	h.write(t, "/home/alice/shop/wp-content/uploads/a.php", "<?php echo 1;\n")
	h.write(t, "/home/alice/joomla/configuration.php", canonicalJConfigBody("jos_"))
	h.write(t, "/home/alice/drupal/sites/default/settings.php", canonicalDrupalSettings())
	h.write(t, "/home/alice/drupal/core/lib/Drupal.php", "<?php\n")
	h.write(t, "/home/alice/magento/app/etc/env.php", canonicalM2EnvPHP())
	h.write(t, "/home/alice/cart/config.php", canonicalOpenCartConfig())
	h.write(t, "/home/alice/cart/admin/config.php", canonicalOpenCartConfig())
	for name, content := range prestashopInstallFiles("/home/alice/presta", "ps_") {
		h.write(t, name, content)
	}
	h.write(t, "/tmp/a.php", "<?php echo 1;\n")
	h.write(t, "/var/lib/csm/"+supplyChainAdvisoryRelPath, `{"advisories":[{"id":"X","ecosystem":"composer","package":"a/b","ranges":[{"introduced":"0","fixed":"2.0.0"}]}]}`)
	var feed bytes.Buffer
	if err := advisory.WriteInstalled(&feed, advisory.Feed{Generated: time.Now(), Sources: []advisory.Source{{Name: "a", License: "b"}}, Records: []advisory.Record{composerRecord("a/b", "CVE-2026-0001", "low", "2.0.0")}}); err != nil {
		t.Fatal(err)
	}
	h.write(t, "/var/lib/csm/advisories/feed.bin", feed.String())

	h.write(t, "/usr/local/lsws/bin/litespeed", "")
	h.write(t, "/etc/cpanel/ea4/ea4.conf", "ea-php74.handler = cgi\n")
	h.write(t, "/etc/apache2/conf.d/modsec2.conf", "SecRuleEngine On\n")
	h.write(t, "/etc/apache2/conf.d/modsec_vendor_configs/OWASP/a.conf", "x\n")
	h.write(t, "/var/cpanel/userdata/alice/example.com", "documentroot: /home/alice/public_html\nsecruleengineoff: 1\n")
	h.write(t, "/etc/apache2/conf.d/userdata/std/2_4/alice/modsec.conf", "SecRuleEngine Off\n")
	h.write(t, "/etc/apache2/conf.d/userdata/std/2_4/alice/example.com/modsec.conf", "SecRuleEngine Off\n")

	h.commands = func(call string) ([]byte, error) {
		answers := []struct{ prefix, out string }{
			{"nft ", nftRulesetA},
			{"whmapi1 api_token_list --output=json", whmTokensJSON(map[string]bool{"one": true})},
			{"whmapi1 modsec_is_installed", "installed: 1\n"},
			{"whmapi1 modsec_get_configs", `{"data":{"configs":[{"active":1,"config":"modsec_vendor_configs/OWASP/a.conf","vendor_id":"OWASP"}]},"metadata":{"result":1}}`},
			{"whmapi1 modsec_get_vendors", `{"data":{"vendors":[{"enabled":1,"vendor_id":"OWASP","path":"/etc/apache2/conf.d/modsec_vendor_configs/OWASP"}]},"metadata":{"result":1}}`},
			{"whmapi1 php_get_handlers", `{"metadata":{"result":1},"data":{"version_handlers":[{"version":"ea-php81","current_handler":"cgi","available_handlers":["cgi","lsapi"]}]}}`},
			{"mysql -N -B -e SELECT user, host FROM mysql.user", "mysql\tlocalhost\n"},
			{"mysql -N -B -e SELECT TABLE_SCHEMA", ""},
			{"mysql -N -B -u a -h localhost a -e (SELECT 'site' AS kind", "site\tsiteurl\thttps://example.com\t\t19\tsite\n"},
			{"mysql -N -B -u ", ""},
			{"mysql ", "wait_timeout 100\n"},
			{"auditctl -l", "-w /etc/shadow -p wa -k csm_shadow_change\n"},
			{"cagefsctl --list-disabled", "alice\n"},
			{"/usr/bin/redis-cli info memory", "used_memory:10\nmaxmemory:100\n"},
			{"/usr/bin/redis-cli info keyspace", "db0:keys=1,expires=0\n"},
			{"/usr/bin/redis-cli config get", "x 0\n"},
			{"dmesg", "x\n"},
			{pluginSiteURL, "https://example.com"},
			{pluginList, `[{"name":"p","status":"active","version":"1.0","update_version":""}]`},
			{"wp core verify-checksums", "Success: WordPress installation verifies against checksums.\n"},
		}
		for _, a := range answers {
			if strings.HasPrefix(call, a.prefix) {
				return []byte(a.out), nil
			}
		}
		if strings.HasPrefix(call, "grep ") {
			return nil, exitStatus(1)
		}
		if strings.Contains(call, "-bpc") {
			return []byte("5\n"), nil
		}
		return nil, errors.New("fixture has no answer for " + call)
	}
	return h
}

func scheduledCheck(t *testing.T, name string) CheckFunc {
	t.Helper()
	for _, c := range checksForTier(TierAll) {
		if c.name == name {
			return c.fn
		}
	}
	t.Fatalf("%s is not a scheduled check", name)
	return nil
}

// harmlessInput is an input whose failure leaves a check complete. The reason
// says why its findings are still right.
type harmlessInput struct{ input, reason string }

const (
	onlyOrder    = "decides only the order in which the files are read"
	onlyNaming   = "names the account or adds detail to a finding"
	onlyMatching = "leaves a finding no path rule can hide"
	onlySeenLogs = "only avoids counting a central log twice"
	moreFindings = "an empty answer can only add findings"
	ownCache     = "CSM's own cache; without it everything is read again"
	hostedOwner  = "marks the hosted check whose findings need the document roots"
	fileGap      = "leaves a gap on this file, which keeps its own findings"
	siteGap      = "keeps the last known plugin list and records an unverified site"
	suspended    = "the account is then scanned like any other"
)

// inputCase says how deep the full host takes a check and which of its inputs
// may fail. A * matches any text.
type inputCase struct {
	check    string
	reaches  []string
	harmless []harmlessInput
}

// inputCases names paths that depend on the platform of the full host.
func inputCases() []inputCase {
	const wpConfig = "/home/alice/public_html/wp-config.php"
	const wpQuery = "run mysql -N -B -u a -h localhost a -e "
	pluginInputs := []string{"lstat " + wpConfig, "lstat /home", "lstat /home/alice", "run " + pluginSiteURL, "run " + pluginList}
	pluginNaming := []harmlessInput{{"run " + pluginSiteURL, onlyNaming}}
	return []inputCase{
		{"fake_kernel_threads", []string{"read /proc/20/cmdline", "stat /proc/20/exe"}, []harmlessInput{{"readlink /proc/20/exe", onlyNaming}, {"stat /proc/*/exe", onlyMatching}}},
		{"suspicious_processes", []string{"readlink /proc/22/exe", "read /proc/22/cmdline", "stat /proc/20/exe"}, []harmlessInput{
			{"list /var/cpanel/users", hostedOwner}, {"lstat /home*", hostedOwner}, {"stat /home*", hostedOwner}, {"list /home*", hostedOwner},
			{"readlink /proc/1/ns/mnt", onlyNaming}, {"stat /proc/*/exe", onlyMatching},
		}},
		{"detached_processes", []string{"readlink /proc/22/fd/0", "read /proc/22/cmdline", "stat /proc/22/exe"}, []harmlessInput{{"list /var/cpanel/users", onlyNaming}, {"stat /proc/*/exe", onlyMatching}, {"stat /usr/bin/bash", onlyMatching}}},
		{"php_processes", []string{"read /proc/21/cmdline", "stat /proc/21/exe"}, []harmlessInput{{"read /proc/21/status", onlyNaming}, {"stat /proc/*/exe", onlyMatching}}},
		{"shadow_changes", []string{"stat /etc/shadow", "read /etc/shadow"}, nil},
		{"uid0_accounts", []string{"read /etc/passwd"}, nil},
		{"ssh_keys", []string{"read /root/.ssh/authorized_keys", "read /home/alice/.ssh/authorized_keys"}, []harmlessInput{{"stat *", onlyOrder}}},
		{"sshd_config", []string{"read from /etc/ssh/sshd_config", "read from /etc/ssh/sshd_config.d/a.conf"}, nil},
		{"ssh_logins", []string{"read from " + authLogPath()}, nil},
		{"api_tokens", []string{"run whmapi1 api_token_list --output=json", "read /home/alice/.cpanel/api_tokens/t"}, []harmlessInput{{"stat *", onlyOrder}}},
		{"crontabs", []string{"read " + cronSpoolDir() + "/root", "read " + cronSpoolDir() + "/alice", "read /etc/cron.d/job"}, []harmlessInput{
			{"list /var/cpanel/users", onlyNaming},
			{"stat *", onlyOrder}, {"lstat /etc/cron.d/job", onlyNaming},
		}},
		{"shell_startup", []string{"read from /home/alice/.bashrc"}, nil},
		{"outbound_connections", []string{"read /proc/net/tcp", "read /proc/net/tcp6"}, []harmlessInput{{"read /proc/sys/kernel/random/boot_id", onlyNaming}}},
		{"whm_access", []string{"read from /usr/local/cpanel/logs/access_log"}, nil},
		{"cpanel_logins", []string{"read from " + sessionLogPath}, nil},
		{"cpanel_filemanager", []string{"read from /usr/local/cpanel/logs/access_log"}, nil},
		{"firewall", []string{"run nft -s -t list table inet csm"}, nil},
		{"mail_queue", []string{"run /usr/bin/exim -bpc"}, []harmlessInput{{"run /usr/bin/systemd-run *", "only a probe; exim then runs without the unit"}}},
		{"af_alg_socket_use", []string{"run grep -a csm_af_alg_socket " + afAlgLogPath}, nil},
		{"database_dumps", []string{"read /proc/23/cmdline", "stat /proc/23/exe"}, []harmlessInput{{"readlink /proc/23/exe", onlyMatching}, {"stat /proc/*/exe", onlyMatching}}},
		{"exfiltration_paste", []string{"read /proc/24/cmdline", "stat /proc/24/exe"}, []harmlessInput{{"read /proc/*/status", "a process without a known owner is still judged"}, {"list /var/cpanel/users", onlyNaming}, {"readlink /proc/24/exe", onlyMatching}, {"stat /proc/*/exe", onlyMatching}, {"stat /usr/bin/curl", onlyMatching}}},
		{"wp_bruteforce", []string{"read from /usr/local/apache/logs/access_log", "read from ROOT/domlogs/example.com", "read /etc/userdatadomains", "lstat /home/alice/public_html/wp-content/uploads/gone.php"}, []harmlessInput{{"stat /var/log/*", onlySeenLogs}, {"stat /usr/local/*", onlySeenLogs}, {"read /etc/userdomains", onlyNaming}}},
		{"ftp_logins", []string{"read from " + ftpSyslogPath}, nil},
		{"ip_reputation", []string{"read from " + authLogPath(), "read from /usr/local/apache/logs/access_log", "read from /usr/local/cpanel/logs/access_log", "read from " + platform.EximMainLog}, []harmlessInput{
			{"read /var/lib/csm/*", moreFindings},
		}},
		{"perf_load", []string{"read /proc/loadavg", "read from /proc/cpuinfo"}, nil},
		{"perf_php_processes", []string{"read from /proc/cpuinfo", "read /proc/21/cmdline"}, nil},
		{"perf_memory", []string{"read from /proc/meminfo"}, []harmlessInput{{"run dmesg --time-format iso --level=err", "an older dmesg refuses this form; the next one is tried"}}},
		{"file_index", []string{"list /home/alice/public_html/wp-content/uploads", "list /tmp", "stat /home/alice/shop/wp-content/uploads", "stat /home/alice/shop/wp-content/languages"}, []harmlessInput{
			{"stat /home/alice/public_html/*", "a directory of unknown age is read again"}, {"stat /home/alice/.config", "a directory of unknown age is read again"},
			{"stat /tmp", "a directory of unknown age is read again"}, {"stat /dev/shm", "a directory of unknown age is read again"}, {"stat /var/tmp", "a directory of unknown age is read again"},
			{"read /var/lib/csm/*", ownCache}, {"open /var/lib/csm/*", ownCache}, {"stat /var/lib/csm/*", ownCache},
		}},
		{"php_content", []string{"list /home/alice/public_html/wp-content/plugins", "read from /home/alice/public_html/wp-content/plugins/p/a.php"}, []harmlessInput{
			{"open /home/alice/public_html/*.htaccess", "every file is then judged as PHP"},
			{"stat /home/alice/public_html/wp-content/plugins/p/a.php", ownCache}, {"read /var/lib/csm/phpcontentcache.json", ownCache},
		}},
		{"filesystem", nil, nil},
		{"webshells", nil, nil},
		{"htaccess", nil, nil},
		{"phishing", nil, nil},
		{"exposed_files", nil, nil},
		{"wp_core", []string{"run wp core verify-checksums --path=/home/alice/public_html --allow-root"}, []harmlessInput{
			{"open /home/alice/public_html/*.php", ownCache}, {"read from /home/alice/public_html/index.php", ownCache}, {"stat /home/alice/public_html/index.php", ownCache},
		}},
		{"php_config_changes", nil, []harmlessInput{{"stat /home/alice", "the default home is used"}, {"list /var/cpanel/users", "the document-root map names these accounts"}}},
		{"symlink_attacks", []string{"readlink /home/alice/public_html/link"}, nil},
		{"waf_status", []string{
			"read from /etc/apache2/conf.d/modsec2.conf", "run whmapi1 modsec_get_vendors --output=json", "list /etc/apache2/conf.d/modsec_vendor_configs/OWASP",
			"read /var/cpanel/userdata/alice/example.com", "read /etc/apache2/conf.d/userdata/std/2_4/alice/example.com/modsec.conf",
		}, []harmlessInput{{"read /opt/csm/configs/csm_modsec_custom.conf", "rules CSM installs, not a look at the host"}}},
		{"java_runtime_exposure", nil, []harmlessInput{{"read /proc/cpuinfo", moreFindings}, {"stat /", onlyNaming}}},
		{"email_content", []string{"read /var/spool/exim/input/1abcde-000001-AB-H", "read /var/spool/exim/input/1abcde-000001-AB-D"}, nil},
		{"supply_chain", []string{"open /var/lib/csm/advisories/feed.bin", "read from /var/lib/csm/advisories/feed.bin", "read /var/lib/csm/" + supplyChainAdvisoryRelPath, "read /home/alice/public_html/composer.lock"}, nil},
		{"email_weak_password", []string{"read from /home/alice/etc/example.com/shadow"}, []harmlessInput{
			{"stat *", onlyOrder}, {"open /opt/csm/configs/weak_passwords.txt", "extra words shipped with CSM; not a look at the host"},
		}},
		{"email_forwarder_audit", []string{"read from /etc/valiases/example.com", "read /etc/vfilters/example.com"}, []harmlessInput{
			{"stat *", onlyOrder}, {"read /etc/localdomains", moreFindings}, {"read /etc/virtualdomains", moreFindings},
		}},
		{"email_mail_filters", []string{"read /home/alice/etc/example.com/bob/filter", "read /etc/vfilters/example.com", "read /home/alice/mail/example.com/bob/sieve/a.sieve"}, []harmlessInput{
			{"stat *", onlyOrder}, {"read /etc/localdomains", moreFindings}, {"read /etc/virtualdomains", moreFindings},
			{"lstat /home/alice/mail/example.com/bob/.dovecot.sieve", "the script is then read through the link"},
			{"readlink /home/alice/mail/example.com/bob/.dovecot.sieve", "the script is then read through the link"},
		}},
		{"perf_php_handler", []string{"stat /usr/local/lsws/bin/litespeed"}, []harmlessInput{{"run whmapi1 php_get_handlers *", "the settings file answers instead"}}},
		{"perf_mysql_config", []string{"run mysql -N -B -e SHOW PROCESSLIST"}, nil},
		{"perf_redis_config", []string{"run /usr/bin/redis-cli info memory", "run /usr/bin/redis-cli info keyspace", "run /usr/bin/redis-cli config get save"}, nil},
		{"api_auth_failures", []string{"read from /usr/local/cpanel/logs/access_log", "read from " + sessionLogPath}, []harmlessInput{{"open " + sessionLogPath, moreFindings}, {"read from " + sessionLogPath, moreFindings}}},
		{"webmail_logins", []string{"read from /usr/local/cpanel/logs/access_log"}, nil},
		{"dns_connections", []string{"read from /etc/resolv.conf", "read /proc/net/tcp", "read /proc/net/tcp6"}, []harmlessInput{{"read /etc/passwd", moreFindings}}},
		{"dns_zones", []string{"list /var/named", "read /var/named/example.com.db"}, nil},
		{"group_writable_php", []string{"read /etc/group", "list /home/alice/public_html/wp-content/uploads"}, nil},
		{"health", []string{"run auditctl -l"}, nil},
		{"kernel_modules", []string{"read from /proc/modules"}, nil},
		{"mail_per_account", []string{"read from " + platform.EximMainLog}, []harmlessInput{{"read /etc/userdomains", onlyNaming}}},
		{"modsec_audit", modsecAuditInputs(), nil},
		{"mysql_users", []string{"run mysql -N -B -e " + stockMariaDBAccountQuery}, nil},
		{"nulled_plugins", []string{"read from /home/alice/public_html/wp-content/plugins/p/a.php"}, nil},
		{"open_basedir", []string{"run cagefsctl --list-disabled", "read /home/alice/public_html/.htaccess"}, []harmlessInput{
			{"read /home/alice/public_html/*", moreFindings}, {"glob /opt/cpanel/*", moreFindings}, {"stat /home/alice", "the default home is used"},
		}},
		{"perf_wp_config", []string{"read /home/alice/public_html/wp-config.php", "read /home/alice/public_html/.htaccess"}, nil},
		{"perf_wp_transients", []string{"read from /home/alice/public_html/wp-config.php"}, []harmlessInput{{"run mysql -N -B -u *", "one site cannot use its database although the server answers"}}},
		{"ssl_certs", []string{"list /var/cpanel/logs/autossl", "stat /var/cpanel/logs/autossl/a.log", "read /etc/userdomains"}, nil},
		{"user_outbound", []string{"read /proc/net/tcp", "read /proc/net/tcp6"}, nil},
		{"admin_overlap", []string{"read from " + wpConfig, "run mysql -N -B -u a -h  a -e SELECT DISTINCT LOWER(u.user_email) *"}, nil},
		{"credential_reuse", []string{"read from " + wpConfig, "run mysql -N -B -u a -h  a -e SELECT DISTINCT u.user_pass *"}, nil},
		{"db_objects", []string{"read from " + wpConfig, "run mysql -N -B a -e SELECT TRIGGER_NAME*", "run mysql -N -B a -e SELECT EVENT_NAME*", "run mysql -N -B a -e SELECT ROUTINE_NAME*"}, []harmlessInput{{"stat " + wpConfig, onlyOrder}}},
		{"db_content", []string{"read from " + wpConfig, wpQuery + "(SELECT 'site' AS kind*", wpQuery + "(SELECT 'opt' AS kind*", wpQuery + "SELECT u.ID, u.user_login, u.user_email, u.user_registered FROM *", wpQuery + "SELECT u.user_login, u.user_email *"}, []harmlessInput{
			{"stat /var/cpanel/suspended/alice", suspended},
		}},
		{"db_content_joomla", []string{"run mysql -N -B -u joomla_user *"}, []harmlessInput{{"stat /var/cpanel/suspended/alice", suspended}, {"stat /home/alice/joomla/configuration.php", onlyOrder}}},
		{"db_content_drupal", []string{"run mysql -N -B -u drupal_user *"}, []harmlessInput{{"stat /var/cpanel/suspended/alice", suspended}, {"stat /home/alice/drupal/sites/default/settings.php", onlyOrder}}},
		{"db_content_magento", []string{"run mysql -N -B -u m2user *"}, []harmlessInput{{"stat /var/cpanel/suspended/alice", suspended}, {"stat /home/alice/magento/app/etc/env.php", onlyOrder}}},
		{"db_content_opencart", []string{"run mysql -N -B -u oc_user *"}, []harmlessInput{{"stat /var/cpanel/suspended/alice", suspended}, {"stat /home/alice/cart/config.php", onlyOrder}}},
		{"db_content_prestashop", []string{"run mysql -N -B -u shop_user *"}, []harmlessInput{{"stat /var/cpanel/suspended/alice", suspended}, {"stat /home/alice/presta/config/defines.inc.php", onlyOrder}}},
		{"outdated_plugins", pluginInputs, pluginNaming},
		{"vulnerable_plugins", append([]string{"open /var/lib/csm/advisories/feed.bin", "read from /var/lib/csm/advisories/feed.bin", "read /var/lib/csm/" + supplyChainAdvisoryRelPath}, pluginInputs...), pluginNaming},
		{"perf_error_logs", []string{"lstat /home/alice/public_html/wp-content/error_log"}, nil},
		{"perf_wp_cron", []string{"read " + wpConfig}, nil},
		{"perf_wp_loopback", []string{"read from ROOT/domlogs/example.com"}, []harmlessInput{{"stat /var/log/*", onlySeenLogs}, {"stat /usr/local/*", onlySeenLogs}}},
		{"perf_wp_myisam", []string{"read from " + wpConfig, "run mysql -N -B -e SELECT TABLE_SCHEMA*"}, nil},
		{"yara_deep", []string{"list /home/alice/public_html/wp-content/uploads", "read from /home/alice/public_html/wp-content/uploads/a.php"}, []harmlessInput{
			{"open /home/alice/public_html/*", fileGap}, {"read from /home/alice/public_html/*", fileGap},
		}},
		{"vulnerable_timthumb", []string{"read from /home/alice/public_html/timthumb.php", "list /home/alice"}, nil},
	}
}

// modsecAuditInputs is empty on a host without ModSecurity.
func modsecAuditInputs() []string {
	if paths := modsecAuditLogPaths(); len(paths) > 0 {
		return []string{"read from " + paths[0]}
	}
	return nil
}

// A failed inventory is visible in verification history, but can retire plugin
// findings. Keep these cases separate from harmless inputs.
func (c inputCase) completionReason(input string) string {
	if c.check == "outdated_plugins" || c.check == "vulnerable_plugins" {
		switch input {
		case "lstat /home", "lstat /home/alice", "run " + pluginList:
			return siteGap
		}
	}
	for _, h := range c.harmless {
		if matchesInput(h.input, input) {
			return h.reason
		}
	}
	return ""
}

// matchesInput compares an input with a pattern in which * stands for any text.
func matchesInput(pattern, input string) bool {
	parts := strings.Split(pattern, "*")
	rest, found := strings.CutPrefix(input, parts[0])
	if len(parts) == 1 || !found {
		return input == pattern
	}
	last := len(parts) - 1
	for _, part := range parts[1:last] {
		if _, rest, found = strings.Cut(rest, part); !found {
			return false
		}
	}
	return strings.HasSuffix(rest, parts[last])
}

func TestMatchesInput(t *testing.T) {
	for _, tc := range []struct {
		pattern, input string
		want           bool
	}{
		{"lstat /home", "lstat /home/alice", false},
		{"open /home/alice/public_html/*", "open /home/alice/public_html2/a.php", false},
		{"read /proc/*/status", "read /proc/22/status", true},
		{"read /proc/*/status", "read /proc/22/status.old", false},
		{"run mysql * -e SELECT *", "run mysql -N -B -e SELECT 1", true},
		{"run mysql * -e SELECT *", "run mysql -N -B -e SHOW TABLES", false},
		{"a*b*c", "abc", true},
		{"a*b*c", "acb", false},
		{"ab*bc", "abc", false},
	} {
		if got := matchesInput(tc.pattern, tc.input); got != tc.want {
			t.Errorf("matchesInput(%q, %q) = %v, want %v", tc.pattern, tc.input, got, tc.want)
		}
	}
}

func TestInputHostRestoresYARABackend(t *testing.T) {
	previous := activeYARABackend
	t.Cleanup(func() { activeYARABackend = previous })
	outer := &deepYARATestBackend{}
	activeYARABackend = func() yara.Backend { return outer }
	t.Run("host", func(t *testing.T) {
		newInputHost(t)
		if activeYARABackend() == outer {
			t.Error("the input host used the outer YARA backend")
		}
	})
	if activeYARABackend() != outer {
		t.Error("the input host discarded the previous YARA backend")
	}
}

func TestInputHostDatabaseTimeout(t *testing.T) {
	h := newInputHost(t)
	h.failing = "*"
	h.timeout = true
	for _, name := range []string{"mysql", "/usr/bin/redis-cli"} {
		if _, err := cmdExec.Run(name); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s timeout = %v, want deadline exceeded", name, err)
		}
	}
}

// ownInputTests holds the checks whose inputs fail in a test of their own,
// because they need another host than the full one.
var ownInputTests = map[string][]func(*testing.T){
	"kernel_reboot_pending": {TestKernelRebootUnknownIsReported, TestKernelRebootIncompleteKernelInventory, TestKernelRebootUnreadableDebianBuild},
	"os_security_updates":   {TestOSUpdatesFailedQueryIsUnknown, TestOSUpdatesAPTUnknown},
	"rpm_integrity":         {TestPackageIntegrityFailureIsIncomplete},
	"site_dropped":          {TestDroppedSiteCheckWithoutTheSiteListIsIncomplete},
	"wp_plugin_inventory":   {TestPluginInventoryWithoutItsHistoryIsIncomplete},
}

// A check that says it reports a failed look has to prove it for its inputs.
func TestEveryReportingCheckProvesItsInputs(t *testing.T) {
	proven := map[string]int{}
	for _, tc := range inputCases() {
		proven[tc.check]++
	}
	for name, own := range ownInputTests {
		if len(own) == 0 || slices.ContainsFunc(own, func(test func(*testing.T)) bool { return test == nil }) {
			t.Errorf("%s has no valid input test", name)
		}
		proven[name]++
	}
	for name := range proven {
		if _, ok := checkCompletionClass[name]; !ok {
			t.Errorf("%s has input tests but no completion class", name)
		}
	}
	for name, class := range checkCompletionClass {
		if reports := class == reportsItself; reports && proven[name] == 0 {
			t.Errorf("%s has neither an input case nor a test of its own", name)
		} else if !reports && proven[name] > 0 {
			t.Errorf("%s has input cases, but its class says that it cannot fail", name)
		}
		if proven[name] > 1 {
			t.Errorf("%s is listed %d times", name, proven[name])
		}
	}
}

// A complete check must be able to account for the unread file or site.
func (c inputCase) scanInput(t *testing.T, h *inputHost, run CheckFunc) bool {
	t.Helper()
	input := h.failing
	reason := c.completionReason(input)
	check := run
	switch c.check {
	case "yara_deep":
		if reason == fileGap {
			check = func(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
				path := strings.TrimPrefix(strings.TrimPrefix(input, "open "), "read from ")
				prior := alert.Finding{Check: "yara_match_scheduled", Message: "prior match", FilePath: path}
				st.SetLatestFindings([]alert.Finding{prior})
				ctx, paths := withCoveragePathCollector(ctx)
				found := run(ctx, cfg, st)
				if !paths.gapPaths(c.check)[path] || !slices.ContainsFunc(found, func(f alert.Finding) bool {
					return f.ScanCarryForward && f.Key() == prior.Key() && f.FilePath == path
				}) {
					t.Errorf("%q failed without preserving its finding", input)
				}
				return found
			}
		}
	case "outdated_plugins", "vulnerable_plugins":
		check = func(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
			const path = "/home/alice/public_html"
			db := store.Global()
			if err := db.SetSitePlugins(path, store.SitePlugins{Domain: "old.example.com"}); err != nil {
				t.Fatal(err)
			}
			found := run(ctx, cfg, st)
			site, ok := db.GetSitePlugins(path)
			switch {
			case reason == siteGap:
				rows, err := db.WPVerification("plugins")
				if err != nil {
					t.Fatal(err)
				}
				if !ok || site.Domain != "old.example.com" || rows[path].State != "unverified" || rows[path].Failures != 1 {
					t.Errorf("%q failed: cached = %v, verification = %+v", input, ok, rows[path])
				}
			case input == "" || reason == onlyNaming:
				domain := "example.com"
				if input != "" {
					domain = "alice"
				}
				if !ok || site.Account != "alice" || site.Domain != domain {
					t.Errorf("missing plugin inventory for alice with domain %s", domain)
				}
			}
			return found
		}
	}
	incomplete, _ := h.scan(t, c.check, check)
	return incomplete || len(h.unread) > 0
}

// Each input of a check fails in turn. The check has to say that it did not
// complete, or an earlier finding is cleared by a scan that did not look.
func TestCheckIsIncompleteWhenAnInputFails(t *testing.T) {
	h := newFullInputHost(t)
	for _, tc := range inputCases() {
		t.Run(tc.check, func(t *testing.T) {
			h.failing, h.timeout, h.inputs = "", false, nil
			check := scheduledCheck(t, tc.check)
			if tc.scanInput(t, h, check) {
				t.Fatal("incomplete although every input can be read")
			}
			inputs := h.inputs
			for _, want := range tc.reaches {
				want = strings.Replace(want, "ROOT", h.root, 1)
				if !slices.ContainsFunc(inputs, func(input string) bool { return matchesInput(want, input) }) {
					t.Errorf("the host never takes the check to %q", want)
				}
			}
			if len(inputs) == 0 {
				t.Fatal("the check read nothing")
			}
			for _, input := range inputs {
				modes := []bool{false}
				if strings.HasPrefix(input, "run ") {
					modes = append(modes, true)
				}
				for _, timeout := range modes {
					h.failing, h.timeout, h.inputs = input, timeout, nil
					incomplete := tc.scanInput(t, h, check)
					if !slices.Contains(h.inputs, input) {
						t.Errorf("did not retry %q", input)
					}
					reason := tc.completionReason(input)
					want := reason == "" || reason == siteGap
					if incomplete != want {
						t.Errorf("%q fails (timeout %v): incomplete = %v, want %v", input, timeout, incomplete, want)
					}
					if reason == onlyOrder || reason == suspended {
						for _, query := range inputs {
							if strings.HasPrefix(query, "run mysql ") && !slices.Contains(h.inputs, query) {
								t.Errorf("%q failed and the check skipped %q", input, query)
							}
						}
					}
				}
			}
			for _, harmless := range tc.harmless {
				if !slices.ContainsFunc(inputs, func(input string) bool {
					return matchesInput(harmless.input, input)
				}) {
					t.Errorf("the check has no input %q", harmless.input)
				}
			}
		})
	}
}

// A host without a panel, a mail server, a database or accounts has nothing for
// most checks to read. That is an answer: a check that called it a failure
// would keep old findings for ever.
func TestAbsentSourcesDoNotMakeAChecksIncomplete(t *testing.T) {
	// Every Linux host has these, so their absence is a failure.
	always := map[string]string{
		"fake_kernel_threads": "/proc", "suspicious_processes": "/proc", "detached_processes": "/proc", "php_processes": "/proc",
		"database_dumps": "/proc", "exfiltration_paste": "/proc", "java_runtime_exposure": "/proc", "outbound_connections": "/proc", "user_outbound": "/proc",
		"perf_load": "/proc", "perf_php_processes": "/proc", "perf_memory": "/proc", "uid0_accounts": "/etc/passwd",
		"group_writable_php": "/etc/group",
		"firewall":           "nft, which an enabled firewall needs",
	}
	h := newInputHost(t)
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	platform.SetOverrides(platform.Overrides{Panel: ptrPanel(platform.PanelNone), WebServer: ptrWebServer(platform.WSNone)})
	for _, tc := range inputCases() {
		incomplete, _ := h.scan(t, tc.check, scheduledCheck(t, tc.check))
		if _, needed := always[tc.check]; incomplete != needed {
			t.Errorf("%s: incomplete = %v, want %v", tc.check, incomplete, needed)
		}
	}
}

// unreadSitePaths are the paths without which a check cannot read a site. Its
// findings name a site, a database or an account, but no file.
var unreadSitePaths = map[string][]string{
	"admin_overlap": wpSitePaths, "credential_reuse": wpSitePaths, "db_content": wpSitePaths, "db_objects": wpSitePaths,
	"outdated_plugins": wpSitePaths, "vulnerable_plugins": wpSitePaths, "perf_wp_myisam": wpSitePaths,
	"perf_error_logs": {"public_html"}, "perf_wp_cron": {"public_html"},
	"db_content_drupal":     {"drupal/sites/default/settings.php", "drupal/core/lib/Drupal.php"},
	"db_content_joomla":     {"joomla/configuration.php"},
	"db_content_magento":    {"magento/app/etc/env.php"},
	"db_content_opencart":   {"cart/config.php", "cart/admin/config.php"},
	"db_content_prestashop": {"presta/config/defines.inc.php", "presta/app/config/parameters.php"},
}

var wpSitePaths = []string{"public_html", "public_html/wp-config.php"}

func firstPart(path string) string {
	first, _, _ := strings.Cut(path, "/")
	return first
}

// Through the runner and the store: the findings of the unread site stay, and
// what was fixed elsewhere clears.
func TestUnreadSiteHoldsOnlyItsOwnFindings(t *testing.T) {
	h := newFullInputHost(t)
	link := func(path string) error { return os.Symlink(path, path) }
	noLogin := func(path string) error { return os.WriteFile(path, []byte("<?php\n"), 0o600) }
	type unreadable struct {
		check, rest string
		put         func(string) error
	}
	var cases []unreadable
	for check, paths := range unreadSitePaths {
		for _, rest := range paths {
			cases = append(cases, unreadable{check, rest, link})
		}
	}
	for _, check := range []string{"admin_overlap", "credential_reuse", "db_content", "db_objects", "perf_wp_myisam"} {
		cases = append(cases, unreadable{check, "public_html/wp-config.php", noLogin})
	}
	for _, tc := range cases {
		check, rest := tc.check, tc.rest
		t.Run(check+" "+rest, func(t *testing.T) {
			path, aside := filepath.Join(h.root, "home/alice", rest), filepath.Join(h.root, "aside")
			if err := os.Rename(path, aside); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := errors.Join(os.Remove(path), os.Rename(aside, path)); err != nil {
					t.Fatal(err)
				}
			}()
			if err := tc.put(path); err != nil {
				t.Fatal(err)
			}
			name := runnerFindingNames[check][0]
			var stored []alert.Finding
			for key, scope := range map[string]string{
				"unread":  state.SiteScopes("/home/alice/" + firstPart(rest)),
				"account": state.AccountScopes("/home/alice", "/home/carol"),
				"fixed":   state.SiteScopes("/home/carol/public_html"),
				"sibling": state.SiteScopes("/home/alice/other"),
			} {
				stored = append(stored, alert.Finding{Check: name, DedupKey: key, CoverageScope: scope, Severity: alert.High})
			}
			run := func(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
				st.PurgeAndMergeFindings(nil, stored)
				ctx, gaps := WithCoverageGaps(ctx)
				findings, purge := runParallelWithContext(ctx, cfg, st, []namedCheck{{name: check, fn: scheduledCheck(t, check)}}, "deep", true)
				StoreLatestScanFindingsWithCoverage(st, purge, findings, gaps.Snapshot())
				var got []string
				for _, f := range st.LatestFindings() {
					if slices.ContainsFunc(stored, func(s alert.Finding) bool { return s.Key() == f.Key() }) {
						got = append(got, f.DedupKey)
					}
				}
				slices.Sort(got)
				want := []string{"account", "unread"}
				if rest == "public_html" && check != "perf_error_logs" && check != "perf_wp_cron" {
					// The link may have led to any site of the account.
					want = []string{"account", "sibling", "unread"}
				}
				if !slices.Equal(got, want) {
					t.Errorf("kept %q, want %q", got, want)
				}
				return nil
			}
			h.scan(t, check, run)
		})
	}
}

// An account decides what stands at its own paths. Nothing it can put there may
// keep a check of the whole host incomplete, and so the findings of every other
// account from ever being cleared.
func TestAccountCannotKeepACheckIncomplete(t *testing.T) {
	shapes := map[string]func(path string) error{
		"looping link": func(path string) error { return os.Symlink(path, path) },
		"dead link":    func(path string) error { return os.Symlink("/nonexistent/x", path) },
		"file":         func(path string) error { return os.WriteFile(path, []byte("x"), 0o600) },
		"directory":    func(path string) error { return os.Mkdir(path, 0o700) },
		"socket":       func(path string) error { return syscall.Mknod(path, syscall.S_IFSOCK|0o600, 0) },
	}
	// These checks take their sites from the panel's own map and record a site
	// that they cannot follow as a gap.
	recorded := map[string]bool{
		"wp_core public_html": true, "wp_core public_html/wp-config.php": true,
		"php_config_changes public_html": true,
	}
	h := newFullInputHost(t)
	for _, tc := range inputCases() {
		t.Run(tc.check, func(t *testing.T) {
			reported := map[string]bool{}
			h.inputs = nil
			check := scheduledCheck(t, tc.check)
			if incomplete, _ := h.scan(t, tc.check, check); incomplete {
				t.Fatal("incomplete before changing any site")
			}
			tried := map[string]bool{}
			for _, input := range h.inputs {
				op, rest, _ := strings.Cut(input, " /home/alice/")
				path := filepath.Join(h.root, "home/alice", rest)
				if _, err := os.Lstat(path); err != nil || rest == "" || op == "glob" || tried[path] {
					continue
				}
				tried[path] = true
				aside := filepath.Join(h.root, "aside")
				for shape, put := range shapes {
					if err := os.Rename(path, aside); err != nil {
						t.Fatal(err)
					}
					if err := put(path); err != nil {
						t.Fatal(err)
					}
					incomplete, _ := h.scan(t, tc.check, check)
					if incomplete && !recorded[tc.check+" "+rest] {
						t.Errorf("a %s at %s keeps the check incomplete", shape, rest)
					}
					for site := range h.unread {
						reported[rest] = true
						if site != "/home/alice" && !strings.HasPrefix(site, "/home/alice/"+firstPart(rest)) {
							t.Errorf("a %s at %s leaves %s unread", shape, rest, site)
						}
					}
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(aside, path); err != nil {
						t.Fatal(err)
					}
				}
			}
			for _, path := range unreadSitePaths[tc.check] {
				if !reported[path] {
					t.Errorf("nothing reports the site when %s cannot be read", path)
				}
			}
		})
	}
}

// Every read, listing and command fails. A check in the first class says that
// it did not complete, and one that says so belongs in that class.
func TestDeadHostMakesChecksIncomplete(t *testing.T) {
	// These two need more than a dead host. Their own tests are below.
	apart := []string{"site_dropped", "wp_plugin_inventory"}
	h := newFullInputHost(t)
	h.failing = "*"
	for _, c := range checksForTier(TierAll) {
		if slices.Contains(apart, c.name) {
			continue
		}
		incomplete, _ := h.scan(t, c.name, c.fn)
		if reports := checkCompletionClass[c.name] == reportsItself; incomplete != reports {
			t.Errorf("%s: incomplete = %v on a host that answers nothing, want %v", c.name, incomplete, reports)
		}
	}
}

func TestPluginInventoryWithoutItsHistoryIsIncomplete(t *testing.T) {
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, collector := withIncompleteCheckCollector(context.Background())
	wpVerificationFindings(ctx, db, "plugins", "wp_plugin_inventory", nil)
	if !collector.contains("wp_plugin_inventory") {
		t.Error("complete although the history cannot be read")
	}
}

// An unread configuration file keeps the rows of its own sites, so only a site
// list that was not finished leaves this check incomplete.
func TestDroppedSiteCheckWithoutTheSiteListIsIncomplete(t *testing.T) {
	h := newDroppedHost(t)
	h.serve(t, "var/www/a")
	run := func(ctx context.Context) bool {
		ctx, collector := withIncompleteCheckCollector(ctx)
		CheckSiteDropped(ctx, h.cfg, h.st)
		return collector.contains(siteDroppedCheck)
	}
	if run(context.Background()) {
		t.Fatal("incomplete although every site can be read")
	}
	stopped, stop := context.WithCancel(context.Background())
	stop()
	if !run(stopped) {
		t.Error("complete although the site list was not finished")
	}
}

// Without a panel the firewall state comes from the web server's own files.
func TestWAFStatusWithoutPanelIsIncompleteWhenAFileFails(t *testing.T) {
	h := newInputHost(t)
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	platform.SetOverrides(platform.Overrides{
		Panel: ptrPanel(platform.PanelNone), WebServer: ptrWebServer(platform.WSApache), ApacheConfigDir: "/etc/apache2",
	})
	h.write(t, "/etc/apache2/apache2.conf", "ServerName example.com\n")
	h.write(t, "/etc/apache2/mods-enabled/other.conf", "LoadModule security2_module modules/mod_security2.so\n")
	if incomplete, _ := h.scan(t, "waf_status", CheckWAFStatus); incomplete {
		t.Fatal("incomplete although every file can be read")
	}
	inputs := h.inputs
	for _, want := range []string{"read /etc/apache2/apache2.conf", "glob /etc/apache2/mods-enabled/*.conf", "read from /etc/apache2/apache2.conf"} {
		if !slices.Contains(inputs, want) {
			t.Errorf("the host never takes the check to %q", want)
		}
	}
	for _, input := range inputs {
		h.failing = input
		if incomplete, _ := h.scan(t, "waf_status", CheckWAFStatus); !incomplete {
			t.Errorf("%q fails and the check is complete", input)
		}
	}
}

func TestUnusableAnswerIsNoAnswer(t *testing.T) {
	h := newFullInputHost(t)
	answers := h.commands
	for _, reply := range []string{
		"<html>busy</html>",
		`{"metadata":{"result":1},"data":{}}`,
		`{"metadata":{"result":1},"data":{"version_handlers":[{"version":"ea-php81","available_handlers":["cgi","lsapi"]}]}}`,
	} {
		h.commands = func(call string) ([]byte, error) {
			if strings.HasPrefix(call, "whmapi1 php_get_handlers") {
				return []byte(reply), nil
			}
			return answers(call)
		}
		if incomplete, _ := h.scan(t, "perf_php_handler", CheckPHPHandler); !incomplete {
			t.Errorf("complete although WHM did not say which handlers are in use: %s", reply)
		}
	}
	h.commands = func(call string) ([]byte, error) {
		if strings.HasPrefix(call, "whmapi1 php_get_handlers") {
			return nil, syscall.EIO
		}
		return answers(call)
	}
	h.write(t, "/etc/cpanel/ea4/ea4.conf", "{\"timeout\": 300}\n")
	if incomplete, _ := h.scan(t, "perf_php_handler", CheckPHPHandler); !incomplete {
		t.Error("complete although WHM failed and its settings file names no handler")
	}
	for _, call := range []string{"whmapi1 modsec_get_configs", "whmapi1 modsec_get_vendors --output=json"} {
		h.commands = func(got string) ([]byte, error) {
			if strings.HasPrefix(got, call) {
				return []byte("<html>busy</html>"), nil
			}
			return answers(got)
		}
		if incomplete, _ := h.scan(t, "waf_status", CheckWAFStatus); !incomplete {
			t.Errorf("complete although %q answered with no list", call)
		}
	}
	withHostIPv6AddrSource(t, func() ([]string, error) { return nil, syscall.EIO })
	ipv4Only := func(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
		cfg.Firewall.IPv6 = false
		return CheckFirewall(ctx, cfg, st)
	}
	if incomplete, _ := h.scan(t, "firewall", ipv4Only); !incomplete {
		t.Error("complete although the host's IPv6 addresses are unknown")
	}
}

// Where a second source can answer, only the loss of both is a failure.
func TestCheckIsIncompleteWhenBothSourcesFail(t *testing.T) {
	for name, prefix := range map[string]string{"perf_memory": "dmesg", "perf_php_handler": "whmapi1"} {
		h := newFullInputHost(t)
		if name == "perf_php_handler" {
			if err := os.Remove(filepath.Join(h.root, "etc/cpanel/ea4/ea4.conf")); err != nil {
				t.Fatal(err)
			}
		}
		if incomplete, _ := h.scan(t, name, scheduledCheck(t, name)); incomplete {
			t.Errorf("%s: incomplete although %s answers", name, prefix)
		}
		answers := h.commands
		h.commands = func(call string) ([]byte, error) {
			if strings.HasPrefix(call, prefix) {
				return nil, syscall.EIO
			}
			return answers(call)
		}
		if incomplete, _ := h.scan(t, name, scheduledCheck(t, name)); !incomplete {
			t.Errorf("%s: complete although every form of %s fails", name, prefix)
		}
	}
}

// filepath.Glob takes a directory it cannot list for an empty one.
func TestRealGlobReportsAnUnreadableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	root := t.TempDir()
	for _, dir := range []string{"a", "b"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, dir, "x"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("loop", filepath.Join(root, "loop")); err != nil {
		t.Fatal(err)
	}
	pattern := filepath.Join(root, "*", "x")
	if got, err := (realOS{}).Glob(pattern); err != nil || len(got) != 2 {
		t.Fatalf("readable tree with a looping link: %q, %v", got, err)
	}
	if err := os.Chmod(filepath.Join(root, "b"), 0); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(filepath.Join(root, "b"), 0o755) }()
	got, err := (realOS{}).Glob(filepath.Join(root, "*", "x*"))
	if !errors.Is(err, errPartialListing) || !slices.Equal(got, []string{filepath.Join(root, "a", "x")}) {
		t.Errorf("unreadable directory: %q, %v, want the readable match and an error", got, err)
	}
	if got, err := (realOS{}).Glob(filepath.Join(root, "absent", "*")); err != nil || len(got) != 0 {
		t.Errorf("absent directory: %q, %v, want nothing", got, err)
	}
}

// A host that never lets CSM read its kernel log still retires a swap finding.
func TestDeniedKernelLogDoesNotKeepSwapFinding(t *testing.T) {
	ctx, _ := withIncompleteCheckCollector(context.Background())
	ctx, paths := withCoveragePathCollector(ctx)
	withMockOS(t, &mockOS{open: func(name string) (*os.File, error) {
		if name != "/proc/meminfo" {
			return nil, os.ErrNotExist
		}
		path := filepath.Join(t.TempDir(), "meminfo")
		if err := os.WriteFile(path, []byte("SwapTotal: 100 kB\nSwapFree: 100 kB\n"), 0o600); err != nil {
			return nil, err
		}
		return os.Open(path)
	}})
	withMockCmd(t, &mockCmd{runContext: func(context.Context, string, ...string) ([]byte, error) { return nil, os.ErrPermission }})
	CheckSwapAndOOM(ctx, &config.Config{}, nil)
	scopes := paths.completedScopes("perf_memory")
	if !checkMarkedIncomplete(ctx, "perf_memory") || !scopes[memoryScopeSwap] || scopes[memoryScopeKernelLog] {
		t.Errorf("incomplete = %v, completed scopes = %v", checkMarkedIncomplete(ctx, "perf_memory"), scopes)
	}
}

// One install that times out keeps its own findings only.
func TestLostCoreVerificationKeepsOnlyThatInstall(t *testing.T) {
	configs, _ := wpCoreQueueFixtures(t, 2)
	slow, verified := filepath.Dir(configs[0]), filepath.Dir(configs[1])
	withMockCmd(t, &mockCmd{runContext: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if slices.Contains(args, "--path="+slow) {
			return nil, context.DeadlineExceeded
		}
		return []byte("Success: WordPress installation verifies against checksums.\n"), nil
	}})
	ctx, collector := withIncompleteCheckCollector(context.Background())
	ctx, paths := withCoveragePathCollector(ctx)
	CheckWPCore(ctx, &config.Config{}, nil)
	scopes := paths.completedScopes("wp_core")
	if !collector.contains("wp_core") || scopes[wpCoreScope(slow)] || !scopes[wpCoreScope(verified)] {
		t.Errorf("incomplete = %v, completed installs = %v", collector.contains("wp_core"), scopes)
	}
}
