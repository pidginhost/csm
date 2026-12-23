package checks

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/store"
)

// checkedState is one audit result as the daily audit reads it.
func checkedState(t *testing.T, results []store.AuditResult, name string) string {
	t.Helper()
	r, ok := auditByName(results, name)
	switch {
	case !ok:
		t.Fatalf("%s missing", name)
	case r.NotChecked:
		return "not checked"
	}
	return r.Status
}

func wantStates(t *testing.T, results []store.AuditResult, want string, names ...string) {
	t.Helper()
	for _, name := range names {
		if got := checkedState(t, results, name); got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
}

func filesOS(files map[string]any) *mockOS {
	return &mockOS{readFile: func(path string) ([]byte, error) {
		switch v := files[path].(type) {
		case string:
			return []byte(v), nil
		case error:
			return nil, v
		}
		return nil, os.ErrNotExist
	}}
}

func TestHardeningNotCheckedSSH(t *testing.T) {
	names := []string{"ssh_port", "ssh_password_auth"}
	parse := func(t *testing.T, body string) []store.AuditResult {
		path := filepath.Join(t.TempDir(), "sshd_config")
		if body != "" {
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		prev := sshdConfigPath
		sshdConfigPath = path
		t.Cleanup(func() { sshdConfigPath = prev })
		return auditSSH()
	}
	t.Run("read", func(t *testing.T) {
		wantStates(t, parse(t, "PasswordAuthentication yes\n"), "fail", "ssh_password_auth")
	})
	t.Run("missing", func(t *testing.T) { wantStates(t, parse(t, ""), "not checked", names...) })
	t.Run("missing include", func(t *testing.T) {
		wantStates(t, parse(t, "Include /nonexistent/drop-in.conf\nPasswordAuthentication yes\n"), "fail", "ssh_password_auth")
	})
	t.Run("unreadable include", func(t *testing.T) {
		// Opening a path below a regular file fails for root too.
		blocker := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(blocker, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		withMockOS(t, &mockOS{
			open: func(path string) (*os.File, error) {
				if path == filepath.Join(blocker, "x.conf") {
					return nil, os.ErrPermission
				}
				return os.Open(path)
			},
			glob: func(p string) ([]string, error) { return []string{p}, nil },
		})
		wantStates(t, parse(t, "Include "+filepath.Join(blocker, "x.conf")+"\nPasswordAuthentication yes\n"), "not checked", names...)
	})
}

func TestHardeningNotCheckedFirewall(t *testing.T) {
	const listening = "sl local rem st\n 0: 00000000:0017 00000000:0000 0A\n"
	drop := "table inet filter {\n chain input {\n type filter hook input priority 0; policy drop;\n }\n}\n"
	missing := &exec.Error{Name: "x", Err: exec.ErrNotFound}
	failed := errors.New("exit status 1")
	v6 := "20010db8000000000000000000000001 02 40 00 80 eth0\n"
	type answer struct {
		out string
		err error
	}
	for name, tc := range map[string]struct {
		nft, ipt answer
		files    map[string]any
		want     map[string]string
	}{
		"flushed": {answer{}, answer{err: missing}, map[string]any{"/proc/net/tcp": "", "/proc/net/if_inet6": v6},
			map[string]string{"fw_active": "fail", "fw_default_policy": "fail", "fw_ipv6": "fail", "fw_telnet": "pass"}},
		"drop": {answer{out: drop}, answer{err: failed}, map[string]any{"/proc/net/tcp": listening, "/proc/net/if_inet6": v6},
			map[string]string{"fw_active": "pass", "fw_default_policy": "pass", "fw_ipv6": "pass", "fw_telnet": "fail"}},
		"nft failed": {answer{err: failed}, answer{err: missing}, map[string]any{"/proc/net/tcp": "", "/proc/net/if_inet6": v6},
			map[string]string{"fw_active": "not checked", "fw_default_policy": "not checked", "fw_ipv6": "not checked"}},
		"iptables failed": {answer{}, answer{err: failed}, map[string]any{"/proc/net/if_inet6": v6},
			map[string]string{"fw_active": "not checked", "fw_ipv6": "not checked"}},
		"iptables defers to nft": {answer{}, answer{"iptables: table `filter' is incompatible, use 'nft' tool.", failed}, map[string]any{"/proc/net/if_inet6": v6},
			map[string]string{"fw_active": "fail", "fw_ipv6": "fail"}},
		"no tools": {answer{err: missing}, answer{err: missing}, map[string]any{"/proc/net/if_inet6": v6},
			map[string]string{"fw_active": "not checked", "fw_ipv6": "not checked"}},
		"sockets unreadable": {answer{out: drop}, answer{err: missing}, map[string]any{"/proc/net/tcp": os.ErrPermission, "/proc/net/if_inet6": os.ErrPermission},
			map[string]string{"fw_telnet": "not checked", "fw_mysql_exposed": "not checked", "fw_ipv6": "not checked"}},
		"tcp6 unreadable": {answer{out: drop}, answer{err: missing}, map[string]any{"/proc/net/tcp": "", "/proc/net/tcp6": os.ErrPermission},
			map[string]string{"fw_telnet": "not checked", "fw_mysql_exposed": "not checked", "fw_ipv6": "pass"}},
	} {
		t.Run(name, func(t *testing.T) {
			withMockOS(t, filesOS(tc.files))
			withMockCmd(t, &mockCmd{run: func(cmd string, _ ...string) ([]byte, error) {
				if cmd == "nft" {
					return []byte(tc.nft.out), tc.nft.err
				}
				return []byte(tc.ipt.out), tc.ipt.err
			}})
			results := auditFirewall()
			for check, want := range tc.want {
				wantStates(t, results, want, check)
			}
		})
	}
}

func TestHardeningNotCheckedOS(t *testing.T) {
	withMockOS(t, &mockOS{
		stat:     func(string) (os.FileInfo, error) { return nil, os.ErrPermission },
		readFile: func(string) ([]byte, error) { return nil, os.ErrPermission },
	})
	withMockCmd(t, &mockCmd{run: func(string, ...string) ([]byte, error) { return nil, errors.New("exit status 1") }})
	results := auditOS()
	wantStates(t, results, "not checked", "os_shadow_permissions", "os_tmp_permissions", "os_services",
		"os_sctp_blocked", "os_unprivileged_userns_blocked", algifAEADAuditID)
	for name := range sysctlFixes {
		if strings.HasPrefix(name, "os_") {
			wantStates(t, results, "not checked", name)
		}
	}
	if r := auditWebUserCrontab("/var/spool/cron", []string{"nobody"}); !r.NotChecked {
		t.Errorf("crontab = %+v", r)
	}
	for _, info := range []platform.Info{{}, {OS: platform.OSUbuntu, OSVersion: "x"}} {
		wantStates(t, evaluateDistroEOL(info, "name"), "not checked", "os_distro_eol")
	}
}

// A failure the audit can prove stays one: only the questions CSM could not
// answer are left out.
func TestHardeningCheckedAppArmorProfiles(t *testing.T) {
	withMockOS(t, &mockOS{
		lstat: func(string) (os.FileInfo, error) { return nil, nil },
		readFile: func(path string) ([]byte, error) {
			switch filepath.Base(path) {
			case "max_user_namespaces":
				return []byte("1000\n"), nil
			case "apparmor_restrict_unprivileged_userns":
				return []byte("1\n"), nil
			}
			return nil, os.ErrNotExist
		},
	})
	if r := auditUserNamespaces(); r.Status != "warn" || r.NotChecked {
		t.Errorf("result = %+v, want a warning CSM did check", r)
	}
}

func TestHardeningNotCheckedAlgif(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	blocked := map[string]string{"/etc/modprobe.d/x.conf": "install algif_aead /bin/false\nblacklist algif_aead\n"}
	for name, tc := range map[string]struct {
		confs  map[string]string
		kcare  error
		config any
		want   string
	}{
		"blocked":                 {blocked, exec.ErrNotFound, "CONFIG_CRYPTO_USER_API_AEAD=m\n", "pass"},
		"block lost":              {nil, exec.ErrNotFound, "CONFIG_CRYPTO_USER_API_AEAD=m\n", "fail"},
		"blocked, patch unknown":  {blocked, errors.New("exit status 1"), "CONFIG_CRYPTO_USER_API_AEAD=m\n", "pass"},
		"lost, patch unknown":     {nil, errors.New("exit status 1"), "CONFIG_CRYPTO_USER_API_AEAD=m\n", "not checked"},
		"kernel config not found": {nil, exec.ErrNotFound, os.ErrPermission, "not checked"},
	} {
		t.Run(name, func(t *testing.T) {
			modules := filepath.Join(t.TempDir(), "modules")
			if err := os.WriteFile(modules, []byte("ext4 1 0 - Live\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			withMockCmd(t, &mockCmd{run: func(string, ...string) ([]byte, error) { return nil, tc.kcare }})
			withMockOS(t, &mockOS{
				open: func(string) (*os.File, error) { return os.Open(modules) },
				glob: func(string) ([]string, error) {
					var out []string
					for path := range tc.confs {
						out = append(out, path)
					}
					return out, nil
				},
				readFile: func(path string) ([]byte, error) {
					if body, ok := tc.confs[path]; ok {
						return []byte(body), nil
					}
					if path == "/proc/sys/kernel/osrelease" {
						return []byte("6.1.0\n"), nil
					}
					if body, ok := tc.config.(string); ok && path == "/boot/config-6.1.0" {
						return []byte(body), nil
					}
					return nil, os.ErrPermission
				},
			})
			wantStates(t, []store.AuditResult{auditAlgifAEAD()}, tc.want, algifAEADAuditID)
		})
	}
}

func TestHardeningNotCheckedCPanel(t *testing.T) {
	stat := func(string) (os.FileInfo, error) { return nil, os.ErrPermission }
	withMockCmd(t, &mockCmd{run: func(string, ...string) ([]byte, error) { return nil, errors.New("exit status 1") }})
	withMockOS(t, &mockOS{stat: stat, readFile: func(string) ([]byte, error) { return nil, os.ErrPermission }})
	wantStates(t, auditCPanel("cloudlinux"), "not checked", "cp_max_emails_hour", "cp_compilers", "cl_cagefs")

	withMockOS(t, filesOS(map[string]any{"/var/cpanel/cpanel.config": "maxemailsperhour=0\n"}))
	results := auditCPanel("cpanel")
	if r, _ := auditByName(results, "cp_max_emails_hour"); r.NotChecked {
		t.Errorf("a readable cpanel.config was not checked: %+v", r)
	}
	wantStates(t, results, "pass", "cp_compilers")
}

func TestHardeningNotCheckedPHP(t *testing.T) {
	install := phpInstall{version: "8.3", shortID: "83", iniPath: "/php.ini", scanFilesKnown: true, scanFiles: []string{"/z.ini"}}
	ini := "expose_php = On\n"
	withMockOS(t, filesOS(map[string]any{"/php.ini": ini, "/z.ini": os.ErrPermission}))
	results := auditPHPInstalls([]phpInstall{install})
	wantStates(t, results, "not checked", "php_expose_83")
	if r, _ := auditByName(results, "php_version_83"); r.NotChecked {
		t.Error("the PHP version needs no ini file")
	}
	withMockOS(t, filesOS(map[string]any{"/php.ini": ini, "/z.ini": ""}))
	if got := checkedState(t, auditPHPInstalls([]phpInstall{install}), "php_expose_83"); got == "pass" || got == "not checked" {
		t.Errorf("php_expose_83 = %s, want a failure", got)
	}
}

func TestHardeningNotCheckedApache(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "ServerTokens Prod\n")
	r, _ := auditByName(auditApacheDirectives(main), "web_server_signature")
	if r.Status != "warn" || r.NotChecked {
		t.Fatalf("a directive that is not set = %+v", r)
	}
	writeApacheConf(t, main, "ServerTokens Prod\nInclude snippet.conf\n")
	// A directory opens but cannot be read as a file, for root too.
	if err := os.Mkdir(filepath.Join(root, "snippet.conf"), 0o000); err != nil {
		t.Fatal(err)
	}
	withMockOS(t, &mockOS{
		glob: filepath.Glob, stat: os.Stat, lstat: os.Lstat, open: os.Open, readDir: os.ReadDir,
		readFile: func(path string) ([]byte, error) {
			if path == main {
				return os.ReadFile(path)
			}
			return nil, os.ErrPermission
		},
		readRegularFile: func(path string) ([]byte, error) {
			if path == main {
				return os.ReadFile(path)
			}
			return nil, os.ErrPermission
		},
	})
	wantStates(t, auditApacheDirectives(main), "not checked", "web_server_tokens", "web_server_signature")
}

func TestHardeningNotCheckedWebTLS(t *testing.T) {
	for out, want := range map[string]string{
		"connect:errno=111\n":                                             "not checked",
		"s_client: Unknown option: -tls1\n":                               "not checked",
		"CONNECTED(00000003)\nerror:0A00042E:SSL routines::tlsv1 alert\n": "pass",
		"CONNECTED(00000003)\nSSL-Session:\n    Protocol  : TLSv1\n":      "fail",
	} {
		withMockCmd(t, &mockCmd{run: func(string, ...string) ([]byte, error) {
			if want == "fail" {
				return []byte(out), nil
			}
			return []byte(out), errors.New("exit status 1")
		}})
		wantStates(t, auditWebTLS(), want, "web_tls_version", "web_tls11_version")
	}
}

func TestHardeningNotCheckedMail(t *testing.T) {
	withMockMTA(t, platform.MTAExim)
	withMockCPanel(t, true)
	denied := func(string) ([]byte, error) { return nil, os.ErrPermission }
	refused := func(string) (os.FileInfo, error) { return nil, os.ErrPermission }
	withMockCmd(t, &mockCmd{run: func(string, ...string) ([]byte, error) { return nil, errors.New("exit status 1") }})
	withMockOS(t, &mockOS{readFile: denied, stat: refused})
	wantStates(t, auditMail(), "not checked", "mail_root_forwarder", "mail_exim_logging", "mail_exim_tls", "mail_secure_auth", "mail_dovecot_tls")

	dir := t.TempDir()
	present := func(string) (os.FileInfo, error) { return os.Stat(dir) }
	conf := func(string) ([]byte, error) { return []byte("ssl = yes\n"), nil }
	for name, tc := range map[string]struct {
		out  string
		err  error
		want string
	}{
		"weak":          {"ssl_min_protocol = TLSv1\n", nil, "fail"},
		"strong":        {"ssl_min_protocol = TLSv1.2\n", nil, "pass"},
		"timed out":     {"", nil, "not checked"},
		"failed":        {"", errors.New("exit status 89"), "not checked"},
		"not installed": {"", &exec.Error{Name: "doveconf", Err: exec.ErrNotFound}, "fail"},
	} {
		t.Run(name, func(t *testing.T) {
			withMockCmd(t, &mockCmd{run: func(string, ...string) ([]byte, error) { return []byte(tc.out), tc.err }})
			withMockOS(t, &mockOS{readFile: conf, stat: present})
			wantStates(t, auditMail(), tc.want, "mail_dovecot_tls")
		})
	}

	withMockMTA(t, platform.MTAPostfix)
	withMockCmd(t, &mockCmd{run: func(string, ...string) ([]byte, error) { return nil, errors.New("exit status 1") }})
	withMockOS(t, &mockOS{})
	if !slices.ContainsFunc(auditMail(), func(r store.AuditResult) bool { return strings.HasPrefix(r.Name, "mail_postfix") && r.NotChecked }) {
		t.Error("a postfix CSM could not query counts as checked")
	}
}

func TestHardeningNotCheckedReport(t *testing.T) {
	withMockOS(t, &mockOS{})
	withMockCmd(t, &mockCmd{run: func(string, ...string) ([]byte, error) { return nil, os.ErrPermission }})
	report := RunHardeningAudit(nil)
	passed := 0
	for _, r := range report.Results {
		if r.NotChecked && r.AutoFix != "" {
			t.Errorf("%s offers an automatic fix without evidence", r.Name)
		}
		if r.Status == "pass" && !r.NotChecked {
			passed++
		}
	}
	if report.Score != passed {
		t.Errorf("score = %d, want %d verified passes", report.Score, passed)
	}
}

func TestHardeningNotCheckedIncompleteInputs(t *testing.T) {
	withMockOS(t, filesOS(map[string]any{
		"/proc/swaps": os.ErrPermission, "/etc/pure-ftpd.conf": os.ErrPermission,
		"/etc/cpupdate.conf": os.ErrPermission, "/proc/sys/fs/enforce_symlinksifowner": os.ErrPermission,
		"/proc/sys/fs/proc_can_see_other_uid": os.ErrPermission,
		"/proc/sys/net/ipv4/tcp_syncookies":   "", "/php.ini": os.ErrPermission,
		"/proc/net/tcp": " 0: 00000000:0CEA 00000000:0000 0A\n",
	}))
	withMockCmd(t, &mockCmd{run: func(string, ...string) ([]byte, error) { return nil, os.ErrPermission }})
	t.Run("os", func(t *testing.T) { wantStates(t, auditOS(), "not checked", "os_swap", "os_sysctl_syncookies") })
	t.Run("cp", func(t *testing.T) {
		wantStates(t, auditCPanel("cloudlinux"), "not checked", "cp_ftp_anonymous", "cp_updates", "cl_symlink_protection", "cl_proc_virtualization")
	})
	t.Run("php", func(t *testing.T) {
		wantStates(t, auditPHPInstalls([]phpInstall{{iniPath: "/php.ini", version: "8.3", shortID: "83"}}), "not checked", "php_expose_83")
	})
	t.Run("mysql", func(t *testing.T) { wantStates(t, auditFirewall(), "not checked", "fw_mysql_exposed") })
	withMockCmd(t, &mockCmd{run: func(string, ...string) ([]byte, error) {
		return []byte("CONNECTED(00000003)\nerror:SSL routines::no protocols available\n"), errors.New("exit status 1")
	}})
	t.Run("tls", func(t *testing.T) {
		wantStates(t, auditWebTLS(), "not checked", "web_tls_version", "web_tls11_version")
	})
}

func TestHardeningAuditDistinctPHPBuilds(t *testing.T) {
	withFakePHPFiles(t, map[string]string{
		"/opt/cpanel/ea-php83/root/etc/php.ini": "expose_php = Off",
		"/opt/alt/php83/etc/php.ini":            "expose_php = On",
	})
	installs := discoverPHPInstalls("cloudlinux")
	rows := auditPHPInstalls(installs)
	annotateAutoFixes(rows, installs)
	wantStates(t, rows, "pass", "php_expose_83")
	var other int
	for _, r := range rows {
		if strings.HasPrefix(r.Name, "php_expose_") && r.Status != "pass" {
			other++
			if r.Name == "php_expose_83" || r.AutoFix != "" {
				t.Fatalf("alt-php used the EA4 identity or fix: %+v", r)
			}
		}
	}
	if other != 1 {
		t.Fatalf("got %d alt-php results, want 1", other)
	}
}

func TestHardeningNotCheckedPostfixPreservesHistory(t *testing.T) {
	h := newDriftHost(t)
	h.set(driftPass("mail_postfix_tls"))
	h.run()
	h.set(driftFail("mail_postfix_tls"))
	h.run()
	before, _ := h.st.GetRaw(hardeningDriftStateKey)
	delete(h.results, "mail_postfix_tls")
	withMockCmd(t, &mockCmd{run: func(string, ...string) ([]byte, error) { return nil, os.ErrPermission }})
	h.set(auditPostfix()...)
	for range 10 {
		h.run()
	}
	if after, _ := h.st.GetRaw(hardeningDriftStateKey); after != before {
		t.Fatalf("unavailable postconf changed history: %s", after)
	}
}

func TestHardeningNotCheckedSSHTruncation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(path, []byte("Include "+strings.Repeat(" ", 65536)+"settings.conf\nUseDNS yes\n"), 0600); err != nil {
		t.Fatal(err)
	}
	prev := sshdConfigPath
	sshdConfigPath = path
	t.Cleanup(func() { sshdConfigPath = prev })
	wantStates(t, auditSSH(), "not checked", "ssh_use_dns")
}

func TestHardeningNotCheckedPartialPostfix(t *testing.T) {
	withMockCmd(t, postfixCmd("disable_vrfy_command = yes\n"))
	rows := auditPostfix()
	wantStates(t, rows, "pass", "mail_postfix_vrfy")
	wantStates(t, rows, "not checked", "mail_postfix_tls", "mail_postfix_auth_only", "mail_postfix_tls_protocols", "mail_postfix_relay")
}

func TestHardeningNotCheckedInvalidKernelValues(t *testing.T) {
	withMockOS(t, filesOS(map[string]any{
		"/proc/sys/fs/enforce_symlinksifowner": "", "/proc/sys/fs/proc_can_see_other_uid": "invalid",
	}))
	withMockCmd(t, &mockCmd{run: func(string, ...string) ([]byte, error) { return nil, os.ErrPermission }})
	wantStates(t, auditCloudLinux(), "not checked", "cl_symlink_protection", "cl_proc_virtualization")
}

func TestHardeningAuditUsesOneSocketSnapshot(t *testing.T) {
	reads := 0
	withMockOS(t, &mockOS{readFile: func(path string) ([]byte, error) {
		if path != "/proc/net/tcp" {
			return nil, os.ErrNotExist
		}
		reads++
		if reads > 1 {
			return nil, os.ErrPermission
		}
		return []byte("0: 00000000:0017 00000000:0000 0A\n1: 00000000:0CEA 00000000:0000 0A\n"), nil
	}})
	withMockCmd(t, &mockCmd{run: func(string, ...string) ([]byte, error) { return nil, nil }})
	wantStates(t, auditFirewall(), "fail", "fw_telnet", "fw_mysql_exposed")
}
