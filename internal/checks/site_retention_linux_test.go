package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/platform"
)

func TestSiteProgramsRequirePositiveCoverage(t *testing.T) {
	for _, tc := range []struct {
		name, path, scope string
	}{
		{"refused nested scope from parent", "var/www/a/b", "var/www/a"},
		{"escaped nested name", "var/www/a/b\u202e", ""},
		{"refused linked target", "var/www/a/real", ""},
		{"unread glob", "var/www/a/sites/x", ""},
		{"unread glob through alias", "var/www/a/sites/x", "var/www/a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newPlainSiteHost(t)
			dir := h.dir(t, tc.path)
			var scope string
			if tc.scope != "" {
				scope = webRootCoverageScope(h.p(tc.scope))
			}
			switch tc.name {
			case "refused nested scope from parent":
				h.fail[dir] = os.ErrPermission
			case "escaped nested name":
				h.conf(t, "etc/nginx/c.conf", "server {\n root @/"+tc.path+";\n}\n")
				h.fail[dir] = os.ErrPermission
			case "refused linked target":
				h.link(t, dir, "srv/link")
				h.own(uidBob, "srv/link")
				h.conf(t, "etc/nginx/c.conf", "server {\n root @/srv/link;\n}\n")
			case "unread glob through alias":
				h.modelConfiguredPaths(t, nil)
				alias := h.link(t, h.p("var/www/a"), "srv/link")
				sites := filepath.Join(alias, "sites")
				h.cfg.AccountRoots = []string{alias, filepath.Join(sites, "*")}
				withMockOS(t, unreadableDirOS{OS: osFS, dir: sites})
			case "unread glob":
				h.cfg.AccountRoots = []string{h.p("var/www/a/sites/*")}
				withMockOS(t, unreadableDirOS{OS: osFS, dir: filepath.Dir(dir)})
			}
			withMockOS(t, procTableOS{OS: osFS})
			snap := ResolveSiteRoots(context.Background(), h.cfg)
			if snap.Complete {
				t.Fatalf("unexpected discovery: %+v", snap)
			}
			st := errorLogTestStore(t)
			st.SetLatestFindings([]alert.Finding{
				{Check: "docroot_binary_exec", Message: "prior", FilePath: filepath.Join(dir, "program (deleted)"), CoverageScope: scope},
				{Check: "docroot_binary_exec", Message: "resolved", FilePath: h.p("var/www/a/other/program")},
			})
			h.cycle(t, st, []namedCheck{{"suspicious_processes", CheckSuspiciousProcesses}})
			got := st.LatestFindings()
			if len(got) != 1 || got[0].Message != "prior" {
				t.Fatalf("want only prior, got %+v", got)
			}
		})
	}
}

func TestSiteAccountReadFailureIsRunLocal(t *testing.T) {
	h := newPlainSiteHost(t)
	old := siteAccounts
	t.Cleanup(func() { siteAccounts = old })
	siteOwner = nil
	calls := 0
	siteAccounts = func() ([]platform.SiteAccount, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("account read failed")
		}
		return []platform.SiteAccount{{UID: uidAlice, Name: "alice"}}, nil
	}
	for run := 1; run <= 2; run++ {
		snap := ResolveSiteRoots(context.Background(), h.cfg)
		if calls != run || snap.Complete != (run == 2) || len(snap.ForAccount("alice")) != run-1 {
			t.Fatalf("run %d: calls %d snapshot %+v", run, calls, snap)
		}
	}
}

func TestSiteProgramsEmptyInventory(t *testing.T) {
	h := newPlainSiteHost(t)
	h.set(func(i *platform.Info) { i.NginxState = platform.ServiceInactive })
	withMockOS(t, procTableOS{OS: osFS})
	st := errorLogTestStore(t)
	st.SetLatestFindings([]alert.Finding{{Check: "docroot_binary_exec", Message: "prior", FilePath: h.p("var/www/c/program")}})
	h.cycle(t, st, []namedCheck{{"suspicious_processes", CheckSuspiciousProcesses}})
	if containsFindingCheck(st.LatestFindings(), "docroot_binary_exec") {
		t.Fatal("complete inventory without sites kept a program")
	}
}

func TestSiteSettingsFilesystems(t *testing.T) {
	for name, magic := range map[string]int64{
		"autofs": 0x187, "proc": 0x9fa0, "sysfs": 0x62656572, "efivarfs": 0xde5e81e4, "debugfs": 0x64626720, "tracefs": 0x74726163,
		"securityfs": 0x73636673, "cgroup": 0x27e0eb, "cgroup2": 0x63677270, "bpf": 0xcafe4a11, "configfs": 0x62656570,
		"pstore": 0x6165676c, "rpc_pipefs": 0x67596969, "bpf on 32-bit Linux": 0xcafe4a11 - 1<<32,
		"selinuxfs": 0xf97cff8c, "smackfs": 0x43415d53, "apparmorfs": 0x5a3c69f0, "binfmt_misc": 0x42494e4d,
		"resctrl": 0x7655821, "nfsd": 0x6e667364, "mqueue": 0x19800202, "fusectl": 0x65735543,
		"nsfs": 0x6e736673, "xenfs": 0xabba1974, "binderfs": 0x6c6f6f70,
	} {
		if !kernelFilesystem(magic) {
			t.Errorf("accepted %s", name)
		}
	}
	// virtiofs reports the fuse number, GlusterFS and sshfs mount through fuse.
	for name, magic := range map[string]int64{
		"ext4": 0xef53, "xfs": 0x58465342, "btrfs": 0x9123683e, "tmpfs": 0x1021994, "overlay": 0x794c7630, "zfs": 0x2fc12fc1,
		"nfs": 0x6969, "ceph": 0xc36400, "fuse": 0x65735546, "9p": 0x1021997, "cifs": 0xff534d42, "unknown": 0x12345678,
	} {
		if kernelFilesystem(magic) {
			t.Errorf("refused %s", name)
		}
	}
}

func TestSiteSettingLinkWalk(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "target", "dir"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "target", "shared"), []byte("ab"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"dir": "target/dir", "settings": "dir/../shared", "loop": "loop", "slash": "target/shared/"} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"settings", "loop", "slash"} {
		f, err := openSiteSettings(filepath.Join(dir, name), 0)
		if err != nil {
			if name == "settings" {
				t.Fatal(err)
			}
			continue
		}
		defer f.Close()
		if name != "settings" {
			t.Fatalf("opened %s", name)
		}
		flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
		if err != nil || flags&unix.O_NONBLOCK == 0 {
			t.Errorf("readable open can wait for a lease: flags %x, err %v", flags, err)
		}
	}
	for _, limit := range []int64{1, 2} {
		data, cut, err := readLinkedFileHead(filepath.Join(dir, "settings"), limit)
		if err != nil || cut != (limit == 1) || string(data) != "ab"[:limit] {
			t.Errorf("limit %d cut %t length %d err %v", limit, cut, len(data), err)
		}
	}
}

func TestSiteCronUnreadConfigKeepsFinding(t *testing.T) {
	h := newPlainSiteHost(t)
	config := h.wordpress(t, "var/www/c", "c_wp", "")
	st := errorLogTestStore(t)
	checks := []namedCheck{{"perf_wp_cron", CheckWPCron}}
	h.cycle(t, st, checks)
	if !containsFindingCheck(st.LatestFindings(), "perf_wp_cron") {
		t.Fatal("missing initial cron finding")
	}
	if err := os.Truncate(config, maxCMSConfigBytes+1); err != nil {
		t.Fatal(err)
	}
	h.cycle(t, st, checks)
	if !containsFindingCheck(st.LatestFindings(), "perf_wp_cron") {
		t.Fatal("unread configuration retired cron finding")
	}
}

func TestSiteCronSpecialConfigKeepsOnlyUnreadSite(t *testing.T) {
	h := newPlainSiteHost(t)
	path := h.wordpress(t, "var/www/a/b", "b_wp", "")
	h.wordpress(t, "var/www/c", "c_wp", "")
	st := errorLogTestStore(t)
	checks := []namedCheck{{"perf_wp_cron", CheckWPCron}}
	h.cycle(t, st, checks)
	if got := st.LatestFindings(); len(got) != 2 {
		t.Fatalf("want two initial cron findings, got %d", len(got))
	}
	h.wordpress(t, "var/www/c", "c_wp", "define( 'DISABLE_WP_CRON', true );\n")
	if err := os.Rename(path, path+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	purged := h.cycle(t, st, checks)
	if got := st.LatestFindings(); purged["perf_wp_cron"] || len(got) != 1 || !strings.Contains(got[0].Details, path) {
		t.Fatalf("complete=%t, want only unread site, got %+v", purged["perf_wp_cron"], got)
	}
}

func TestSiteRefusedNestedRootKeepsAliasedParentScope(t *testing.T) {
	h := newPlainSiteHost(t)
	h.modelConfiguredPaths(t, nil)
	alias := h.link(t, h.p("var/www/a"), "srv/link")
	h.cfg.AccountRoots = []string{alias}
	h.fail[h.p("var/www/a/b")] = os.ErrPermission
	st := errorLogTestStore(t)
	st.SetLatestFindings([]alert.Finding{
		{Check: "perf_wp_config", Message: "prior nested install", CoverageScope: webRootCoverageScope(alias)},
		{Check: "perf_wp_config", Message: "resolved", CoverageScope: webRootCoverageScope(h.p("var/www/c"))},
	})
	h.cycle(t, st, []namedCheck{{"perf_wp_config", CheckWPConfig}})
	if got := st.LatestFindings(); len(got) != 1 || got[0].Message != "prior nested install" {
		t.Fatalf("want only prior nested install, got %+v", got)
	}
}

func TestSiteRefusedNestedRootKeepsParentScope(t *testing.T) {
	h := newPlainSiteHost(t)
	h.fail[h.p("var/www/a/b")] = os.ErrPermission
	st := errorLogTestStore(t)
	st.SetLatestFindings([]alert.Finding{{Check: "perf_wp_config", Message: "prior nested install", CoverageScope: webRootCoverageScope(h.p("var/www/a"))}})
	h.cycle(t, st, []namedCheck{{"perf_wp_config", CheckWPConfig}})
	if !containsFindingCheck(st.LatestFindings(), "perf_wp_config") {
		t.Fatal("refused child retired an older parent scope")
	}
}

func TestSiteCronSkipsSharedConfig(t *testing.T) {
	h := newPlainSiteHost(t)
	path := h.wordpress(t, "var/www/c", "c_wp", "")
	target := path + ".shared"
	if err := os.Rename(path, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	for _, disabled := range []bool{false, true} {
		if disabled {
			if err := os.WriteFile(target, []byte("<?php define('DISABLE_WP_CRON', true);"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		ctx, inc := withIncompleteCheckCollector(context.Background())
		if got := CheckWPCron(ctx, h.cfg, nil); len(got) != 0 || inc.contains("perf_wp_cron") {
			t.Errorf("disabled=%v, findings=%d incomplete=%v", disabled, len(got), inc.contains("perf_wp_cron"))
		}
	}
}

func TestSiteCronRejectsReplacedConfig(t *testing.T) {
	h := newPlainSiteHost(t)
	path := h.wordpress(t, "var/www/c", "c_wp", "")
	listed, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".saved", path); err != nil {
		t.Fatal(err)
	}
	if _, err := readWPPerformanceFile(path, listed); err == nil {
		t.Fatal("replacement link authorized a cron edit")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	h.wordpress(t, "var/www/c", "c_wp", "")
	if _, err := readWPPerformanceFile(path, listed); !errors.Is(err, errFileChanged) {
		t.Fatalf("replacement regular file: got %v, want changed file", err)
	}
}

func TestSiteCronRejectsKernelFile(t *testing.T) {
	newPlainSiteHost(t)
	const path = "/proc/self/status"
	listed, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readWPPerformanceFile(path, listed); !errors.Is(err, errNonRegularFile) {
		t.Fatalf("kernel settings file: got %v, want refusal", err)
	}
}

func TestSiteUnreadUserDirKeepsProgram(t *testing.T) {
	h := newPlainSiteHost(t)
	userDirHomes("alice")(t, h.root)
	h.conf(t, "etc/apache2/apache2.conf", "DocumentRoot @/home/alice\nUserDir public_html\n")
	h.set(func(i *platform.Info) { i.ApacheState = platform.ServiceActive })
	prev := userDirStat
	t.Cleanup(func() { userDirStat = prev })
	userDirStat = func(string) (os.FileInfo, error) { return nil, os.ErrPermission }
	withMockOS(t, procTableOS{OS: osFS})
	st := errorLogTestStore(t)
	st.SetLatestFindings([]alert.Finding{
		{Check: "docroot_binary_exec", Message: "prior", FilePath: h.p("home/alice/public_html/program")},
		{Check: "docroot_binary_exec", Message: "resolved", FilePath: h.p("home/alice/other/program")},
	})
	h.cycle(t, st, []namedCheck{{"suspicious_processes", CheckSuspiciousProcesses}})
	if got := st.LatestFindings(); len(got) != 1 || got[0].Message != "prior" {
		t.Fatalf("want only prior, got %+v", got)
	}
}

// A complete run knows every site, so it clears the program finding of one
// that is gone. A run that missed any site cannot tell gone from unread.
func TestRemovedSiteProgramFollowsDiscovery(t *testing.T) {
	const removed = "var/www/c"
	for _, tc := range []struct {
		name string
		gone func(t *testing.T, h *plainSiteHost)
		kept bool
	}{
		{"removed from configuration", func(t *testing.T, h *plainSiteHost) {}, false},
		{"directory deleted too", func(t *testing.T, h *plainSiteHost) {
			if err := os.RemoveAll(h.p(removed)); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"directory deleted, still declared", func(t *testing.T, h *plainSiteHost) {
			h.conf(t, "etc/nginx/c.conf", plainSiteC)
			if err := os.RemoveAll(h.p(removed)); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"another site unread", func(t *testing.T, h *plainSiteHost) { h.fail[h.p("var/www/a/b")] = os.ErrPermission }, true},
	} {
		for _, scope := range []string{"", "own"} {
			t.Run(tc.name+"/scope="+scope, func(t *testing.T) {
				h := newPlainSiteHost(t)
				withMockOS(t, procTableOS{OS: osFS})
				prior := alert.Finding{Check: "docroot_binary_exec", Severity: alert.Critical, Message: "prior", FilePath: h.p(removed + "/program (deleted)")}
				if scope != "" {
					prior.CoverageScope = webRootCoverageScope(h.p(removed))
				}
				st := errorLogTestStore(t)
				st.SetLatestFindings([]alert.Finding{prior})
				h.conf(t, "etc/nginx/c.conf", "# site removed\n")
				tc.gone(t, h)
				if snap := ResolveSiteRoots(context.Background(), h.cfg); snap.Complete == tc.kept {
					t.Fatalf("unexpected discovery: %+v", snap)
				}
				h.cycle(t, st, []namedCheck{{"suspicious_processes", CheckSuspiciousProcesses}})
				if got := containsFindingCheck(st.LatestFindings(), "docroot_binary_exec"); got != tc.kept {
					t.Fatalf("finding kept=%t, want %t", got, tc.kept)
				}
			})
		}
	}
}

// A linked wp-config.php is never a WP-Cron target, and it must not hold
// back the ordinary installs beside it.
func TestLinkedCronConfigDoesNotHoldBackItsSite(t *testing.T) {
	h := newPlainSiteHost(t)
	linked := h.wordpress(t, "var/www/c/linked", "l_wp", "")
	if err := os.Rename(linked, linked+".shared"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(linked+".shared", linked); err != nil {
		t.Fatal(err)
	}
	plain := h.wordpress(t, "var/www/c/plain", "p_wp", "")
	st := errorLogTestStore(t)
	checks := []namedCheck{{"perf_wp_cron", CheckWPCron}}
	h.cycle(t, st, checks)
	if got := st.LatestFindings(); len(got) != 1 || !strings.Contains(got[0].Details, filepath.Dir(plain)) {
		t.Fatalf("want the ordinary install only, got %+v", got)
	}
	h.wordpress(t, "var/www/c/plain", "p_wp", "define( 'DISABLE_WP_CRON', true );\n")
	purged := h.cycle(t, st, checks)
	if got := st.LatestFindings(); len(got) != 0 || !purged["perf_wp_cron"] {
		t.Fatalf("complete=%t, kept %+v", purged["perf_wp_cron"], got)
	}
}
