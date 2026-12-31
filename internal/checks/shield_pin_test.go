package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
)

func TestShieldPinAllowed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*config.Config)
		want   bool
	}{
		{"cleanup on", func(*config.Config) {}, true},
		{"responses off", func(c *config.Config) { c.AutoResponse.Enabled = false }, false},
		{"cleanup off", func(c *config.Config) { c.AutoResponse.CleanHtaccess = false }, false},
		{"observe mode", func(c *config.Config) { c.Mode = config.ModeObserve }, false},
	} {
		cfg := &config.Config{}
		cfg.AutoResponse.Enabled, cfg.AutoResponse.CleanHtaccess = true, true
		cfg.AutoResponse.DryRun = new(false)
		tc.change(cfg)
		if got := ShieldPinAllowed(cfg); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if ShieldPinAllowed(nil) {
		t.Error("allowed without a config")
	}
}

// Pinning makes PHP ignore the plugin's own setting, so the Shield has to
// know the plugin before that, and the daemon's rebuild must not lose it.
func TestPrepareShieldPinKeepsActivePlugins(t *testing.T) {
	cfg, ini, list, f := shieldResponseFixture(t, "")
	before, _ := os.ReadFile(ini)
	report, err := PrepareShieldPin(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(report.Kept, []string{ini}) || len(report.Stopped)+len(report.Deferred) != 0 {
		t.Fatalf("report = %+v", report)
	}
	if after, _ := os.ReadFile(ini); string(after) != string(before) {
		t.Errorf("customer file changed: %q", after)
	}
	for pass := range 2 {
		entries := phpshield.ReadPreludeList(list, os.Geteuid())
		if len(entries) != 1 || entries[0].Dir != filepath.Dir(ini) {
			t.Fatalf("pass %d: list = %+v", pass, entries)
		}
		if err := SyncPreludeList(cfg.StatePath); err != nil {
			t.Fatal(err)
		}
	}
	// The daemon still switches the setting off and keeps the plugin.
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		t.Fatal("response did not apply after preparing")
	}
	if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 1 {
		t.Fatalf("list after the response = %+v", got)
	}
}

func TestPrepareShieldPinDropsPluginNoLongerSet(t *testing.T) {
	cfg, ini, list, _ := shieldResponseFixture(t, "")
	if _, err := PrepareShieldPin(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ini, []byte("memory_limit = 256M\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := SyncPreludeList(cfg.StatePath); err != nil {
		t.Fatal(err)
	}
	if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 0 {
		t.Fatalf("plugin the customer removed still loads: %+v", got)
	}
}

// The operator has to see which files lose their effect.
func TestPrepareShieldPinReportsSettingsThatStop(t *testing.T) {
	cfg, ini, _, _ := shieldResponseFixture(t, "")
	site := filepath.Dir(ini)
	plugin, _ := os.ReadFile(ini)
	target := string(plugin[len("auto_prepend_file = '") : len(plugin)-2])
	write := func(dir, name, body string) string {
		t.Helper()
		path := filepath.Join(site, dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	custom := write("app", ".user.ini", "auto_prepend_file = /home/alice/own.php\n")
	scoped := write("scoped", ".htaccess", "<Files login.php>\nphp_value auto_prepend_file '"+target+"'\n</Files>\n")
	write("cleared", ".user.ini", "auto_prepend_file = none\n")
	report, err := PrepareShieldPin(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{custom, scoped}
	if !slices.Equal(report.Stopped, want) || !slices.Equal(report.Kept, []string{ini}) {
		t.Fatalf("report = %+v, want stopped %v", report, want)
	}
}

// Every PHP request reads the list, so one account must not be able to fill
// it, nor use up the room of the others.
func TestPrepareShieldPinCapsEachAccount(t *testing.T) {
	cfg, ini, list, _ := shieldResponseFixture(t, "")
	cfg.AutoResponse.MaxFileActionsPerAccountPerHour = 3
	body, _ := os.ReadFile(ini)
	for i := range 6 {
		dir := filepath.Join(filepath.Dir(ini), fmt.Sprintf("d%d", i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".user.ini"), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	report, err := PrepareShieldPin(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Kept) != 3 || len(report.Deferred) != 4 || len(phpshield.ReadPreludeList(list, os.Geteuid())) != 3 {
		t.Fatalf("report = %+v", report)
	}
	if !slices.Contains(report.Kept, ini) {
		t.Errorf("the site's own root lost its place to deeper files: %v", report.Kept)
	}
	// Running it again keeps the same files instead of adding more.
	again, err := PrepareShieldPin(context.Background(), cfg)
	if err != nil || !slices.Equal(again.Kept, report.Kept) {
		t.Fatalf("second run = %+v, %v", again, err)
	}
}

func TestShieldOverrideLockIsSharedBetweenProcesses(t *testing.T) {
	dir := t.TempDir()
	release, err := lockShieldOverrides(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Another process opens its own descriptor.
	if err := tryShieldOverrideFileLock(dir); err == nil {
		t.Error("lock not held against another process")
	}
	release()
	if err := tryShieldOverrideFileLock(dir); err != nil {
		t.Errorf("lock kept after release: %v", err)
	}
}

// tryShieldOverrideFileLock reports whether the file lock is free right now.
func tryShieldOverrideFileLock(statePath string) error {
	lock, err := os.OpenFile(filepath.Join(statePath, shieldOverrideLockName), os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer lock.Close()
	return unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}

func TestShieldPinOnlyRegistersLiveSettings(t *testing.T) {
	cfg, ini, list, _ := shieldResponseFixture(t, "")
	site := filepath.Dir(ini)
	plugin := filepath.Join(site, "wordfence-waf.php")
	line := "auto_prepend_file = '" + plugin + "'\n"
	for _, tc := range []struct{ name, file, body string }{
		{"unrecorded marker", ini, "auto_prepend_file = none\n" + shieldOffMarkerINI + line},
		{"wrong case", ini, "AUTO_PREPEND_FILE = '" + plugin + "'\n"},
		{"blocked continuation", filepath.Join(site, ".htaccess"), "php_value auto_prepend_file none\nphp_value auto_prepend_file \\\n" + shieldBlockedMarkerHtaccess + plugin + "\n"},
		{"hidden scope", filepath.Join(site, ".htaccess"), "<Files login.php>\n" + shieldOffMarkerHtaccess + "</Files>\nphp_value auto_prepend_file " + plugin + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.Remove(ini); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if err := os.WriteFile(tc.file, []byte(tc.body), 0644); err != nil {
				t.Fatal(err)
			}
			report, err := PrepareShieldPin(context.Background(), cfg)
			if err != nil || len(report.Kept) != 0 || len(phpshield.ReadPreludeList(list, os.Geteuid())) != 0 {
				t.Fatalf("registered an ineffective setting: %+v, %v", report, err)
			}
		})
	}
}

func TestShieldPinInvalidSiteNamesDoNotStopOtherSites(t *testing.T) {
	cfg, ini, list, _ := shieldResponseFixture(t, "")
	body, readErr := os.ReadFile(ini)
	if readErr != nil {
		t.Fatal(readErr)
	}
	for _, name := range []string{"bad\nname", "bad\xffname"} {
		dir := filepath.Join(filepath.Dir(ini), name)
		if err := os.Mkdir(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".user.ini"), body, 0644); err != nil {
			t.Fatal(err)
		}
	}
	report, err := PrepareShieldPin(context.Background(), cfg)
	if err != nil || !slices.Equal(report.Kept, []string{ini}) || len(report.Stopped) != 2 || len(phpshield.ReadPreludeList(list, os.Geteuid())) != 1 {
		t.Fatalf("invalid names affected the pin: %+v, %v", report, err)
	}
}

func TestShieldPinRebuildHonorsAccountLimit(t *testing.T) {
	cfg, ini, list, _ := shieldResponseFixture(t, "")
	cfg.AutoResponse.MaxFileActionsPerAccountPerHour = 1
	body, err := os.ReadFile(ini)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareShieldPin(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ini); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(filepath.Dir(ini), "second")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(dir, ".user.ini")
	if err := os.WriteFile(second, body, 0644); err != nil {
		t.Fatal(err)
	}
	if report, err := PrepareShieldPin(context.Background(), cfg); err != nil || !slices.Equal(report.Kept, []string{second}) {
		t.Fatalf("replacement = %+v, %v", report, err)
	}
	if err := os.WriteFile(ini, body, 0644); err != nil {
		t.Fatal(err)
	}
	if err := SyncPreludeList(cfg.StatePath); err != nil {
		t.Fatal(err)
	}
	if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 1 || got[0].Dir != dir {
		t.Fatalf("old registrations escaped the limit: %+v", got)
	}
}

func TestShieldSyncDoesNotRegisterActiveSettingsOnUpgrade(t *testing.T) {
	cfg, ini, list, _ := shieldResponseFixture(t, "")
	if err := recordShieldOverrideFile(cfg.StatePath, ini); err != nil {
		t.Fatal(err)
	}
	if err := SyncPreludeList(cfg.StatePath); err != nil {
		t.Fatal(err)
	}
	if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 0 {
		t.Fatalf("restore history alone authorized an active plugin: %+v", got)
	}
}

func TestShieldRestoreLeavesRegisteredOnlyFilesAlone(t *testing.T) {
	cfg, ini, list, _ := shieldResponseFixture(t, "")
	if _, err := PrepareShieldPin(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	body := shieldOffMarkerINI + "auto_prepend_file = none\n"
	if err := os.WriteFile(ini, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	n, err := RestoreAllShieldOverrides(context.Background(), cfg.StatePath)
	if err != nil || n != 0 || ShieldOverridesRecorded(cfg.StatePath) {
		t.Fatalf("restore = %d, %v", n, err)
	}
	if got, err := os.ReadFile(ini); err != nil || string(got) != body {
		t.Fatalf("edited a file that was only registered: %q, %v", got, err)
	}
	if _, err := os.Stat(list); !os.IsNotExist(err) {
		t.Fatalf("list left behind: %v", err)
	}
}

func TestShieldRestoreLocksBeforeCheckingForRecords(t *testing.T) {
	cfg, _, list, _ := shieldResponseFixture(t, "")
	if err := os.Mkdir(filepath.Join(cfg.StatePath, shieldOverrideLockName), 0700); err != nil {
		t.Fatal(err)
	}
	if err := phpshield.WritePreludeList(list, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreAllShieldOverrides(context.Background(), cfg.StatePath); err == nil {
		t.Fatal("removed records without the lock")
	}
	if _, err := os.Stat(list); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "absent")
	if n, err := RestoreAllShieldOverrides(context.Background(), missing); err != nil || n != 0 {
		t.Fatalf("missing state directory: %d, %v", n, err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("created state on uninstall: %v", err)
	}
	if _, err := os.Stat(list); !os.IsNotExist(err) {
		t.Fatalf("orphaned list: %v", err)
	}
}

func TestShieldPinDirsIncludesConfiguredAliases(t *testing.T) {
	useCPanelPlatform(t)
	alias := filepath.Join(t.TempDir(), "sites")
	if err := os.Symlink("/usr", alias); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{AccountRoots: []string{filepath.Join(alias, "bi*")}}
	if got := ShieldPinDirs(cfg); !slices.Contains(got, "/usr") {
		t.Fatalf("missed the target of a configured web root glob: %v", got)
	}
}

func TestClearShieldPinKeepsOnlyEditedSettings(t *testing.T) {
	cfg, ini, list, f := shieldResponseFixture(t, "")
	ht := filepath.Join(filepath.Dir(ini), ".htaccess")
	if err := os.WriteFile(ht, []byte("php_value auto_prepend_file "+filepath.Join(filepath.Dir(ini), "wordfence-waf.php")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if report, err := PrepareShieldPin(context.Background(), cfg); err != nil || len(report.Kept) != 2 {
		t.Fatalf("prepare = %+v, %v", report, err)
	}
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		t.Fatal("response failed")
	}
	if err := ClearShieldPin(cfg.StatePath); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 1 || got[0].Kind != phpshield.PreludeKindUserINI {
			t.Fatalf("entries after unlocking: %+v", got)
		}
		if err := SyncPreludeList(cfg.StatePath); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPrepareShieldPinRespectsObserveMode(t *testing.T) {
	cfg, _, list, _ := shieldResponseFixture(t, "")
	cfg.Mode = config.ModeObserve
	report, err := PrepareShieldPin(context.Background(), cfg)
	if err != nil || len(report.Kept) != 0 || ShieldOverridesRecorded(cfg.StatePath) {
		t.Fatalf("registered plugins in observe mode: %+v, %v", report, err)
	}
	if _, err := os.Stat(list); !os.IsNotExist(err) {
		t.Fatalf("created a list in observe mode: %v", err)
	}
}

func TestShieldPinPartialResponseKeepsRegisteredPlugin(t *testing.T) {
	cfg, ini, list, _ := shieldResponseFixture(t, "")
	plugin, err := os.ReadFile(ini)
	if err != nil {
		t.Fatal(err)
	}
	body := append([]byte("auto_prepend_file = none\n"), plugin...)
	if err := os.WriteFile(ini, body, 0644); err != nil {
		t.Fatal(err)
	}
	if report, err := PrepareShieldPin(context.Background(), cfg); err != nil || len(report.Kept) != 1 {
		t.Fatalf("prepare = %+v, %v", report, err)
	}
	runStaleFPM(t, installShieldForResponse(t, true, true))
	actions, fixed := AutoNeutralizeShieldOverrides(cfg, ShieldOverrideFindings(ini, body))
	if len(actions) != 1 || len(fixed) != 0 {
		t.Fatalf("partial response = %+v, %v", actions, fixed)
	}
	if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 1 || got[0].Dir != filepath.Dir(ini) {
		t.Fatalf("partial response lost the active plugin: %+v", got)
	}
}

func TestShieldPinRejectsMixedRequestSettings(t *testing.T) {
	cfg, ini, list, _ := shieldResponseFixture(t, "")
	site := filepath.Dir(ini)
	ht := filepath.Join(site, ".htaccess")
	if err := os.Remove(ini); err != nil {
		t.Fatal(err)
	}
	line := "php_value auto_prepend_file " + filepath.Join(site, "wordfence-waf.php") + "\n"
	if err := os.WriteFile(ht, []byte(line), 0644); err != nil {
		t.Fatal(err)
	}
	if report, err := PrepareShieldPin(context.Background(), cfg); err != nil || len(report.Kept) != 1 {
		t.Fatalf("prepare = %+v, %v", report, err)
	}
	for _, body := range []string{
		"SetEnvIf Request_URI ^/login PHP_VALUE=auto_prepend_file=none\n" + line,
		shieldBlockedMarkerHtaccess + line,
		"php_value auto_prepend_file \\\n" + shieldBlockedMarkerHtaccess + filepath.Join(site, "wordfence-waf.php") + "\n",
		"<Files login.php>\n" + line + "</Files>\n",
	} {
		if err := os.WriteFile(ht, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
		if err := SyncPreludeList(cfg.StatePath); err != nil {
			t.Fatal(err)
		}
		if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 0 {
			t.Errorf("registered %q as directory-wide: %+v", body, got)
		}
	}
}

func TestShieldPinFailedPublicationDoesNotAuthorizeActivePlugin(t *testing.T) {
	cfg, _, list, _ := shieldResponseFixture(t, "")
	if err := os.WriteFile(filepath.Dir(list), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareShieldPin(context.Background(), cfg); err == nil {
		t.Fatal("accepted an unwritable list")
	}
	if err := os.Remove(filepath.Dir(list)); err != nil {
		t.Fatal(err)
	}
	if err := SyncPreludeList(cfg.StatePath); err != nil {
		t.Fatal(err)
	}
	if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 0 {
		t.Fatalf("failed registration became active after sync: %+v", got)
	}
}

func TestShieldPinDirsIgnoreStalePanelData(t *testing.T) {
	withMockOS(t, phpIniFS(map[string]string{
		userdataDomainsPath: "example.com: alice==root==main==example.com==/oldvolume/alice/public_html\n",
	}))
	t.Cleanup(StubSiteDiscoveryForTest(func() SiteRoots {
		return SiteRoots{Roots: []SiteRoot{{Path: "/scanonly/site"}}}
	}))
	setCallerPanel(t, platform.PanelNone)
	if got := ShieldPinDirs(&config.Config{}); slices.Contains(got, "/oldvolume") || slices.Contains(got, "/scanonly") {
		t.Errorf("stale or scan-only site selected for pinning: %v", got)
	}
	setCallerPanel(t, platform.PanelCPanel)
	if got := ShieldPinDirs(&config.Config{}); !slices.Contains(got, "/oldvolume") {
		t.Errorf("lost cPanel document root: %v", got)
	}
}

// An account can put CSM's marker in a file itself. A path the list cannot
// store must not stop the rebuild for every other site.
func TestShieldUnstorableDirectoryDoesNotStopTheRebuild(t *testing.T) {
	cfg, ini, list, f := shieldResponseFixture(t, "")
	body, err := os.ReadFile(ini)
	if err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(filepath.Dir(ini), "a\nb", ".user.ini")
	if err := os.MkdirAll(filepath.Dir(bad), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, append([]byte(shieldOffMarkerINI), body...), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := recordShieldOverrideFile(cfg.StatePath, bad); err != nil {
		t.Fatal(err)
	}
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		t.Fatal("response failed")
	}
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}
	if err := SyncPreludeList(cfg.StatePath); err != nil {
		t.Fatal(err)
	}
	if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 1 || got[0].Dir != filepath.Dir(ini) {
		t.Fatalf("list = %+v", got)
	}
}

// Failures count against the whole host, so files CSM can never record must
// not be tried.
func TestShieldUnstorablePathsDoNotPauseOtherSites(t *testing.T) {
	cfg, ini, _, f := shieldResponseFixture(t, "")
	body, err := os.ReadFile(ini)
	if err != nil {
		t.Fatal(err)
	}
	_, _, failures := fileResponseLimits(cfg)
	var findings []alert.Finding
	for i := range failures + 1 {
		path := filepath.Join(filepath.Dir(ini), fmt.Sprintf("x\xff%d", i), ".user.ini")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0o644); err != nil {
			t.Fatal(err)
		}
		findings = append(findings, alert.Finding{Check: "php_shield_override", FilePath: path})
	}
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, append(findings, f)); !slices.Equal(fixed, []string{f.Key()}) {
		t.Fatalf("fixed = %v, want the other site's finding", fixed)
	}
}

// PHP also ends an ini line at a lone carriage return, so text CSM takes for
// a comment can hold a live setting.
func TestShieldOverrideAfterCarriageReturn(t *testing.T) {
	const path = "/home/alice/public_html/.user.ini"
	for _, before := range []string{"; note\r", "# note\r", "[a]\r", "display_errors=0\r", "error_log=\"a\"\r"} {
		for _, setting := range []string{"auto_prepend_file=/tmp/x.php\n", "auto_prepend_file=\"/tmp/x\r.php\"\r\n", "auto_prepend_file=none\r"} {
			content := []byte(before + setting + "memory_limit=64M\n")
			found := FindShieldOverrides(path, content)
			if len(found) != 1 {
				t.Errorf("%q: found %+v", content, found)
				continue
			}
			marked := markShieldOverrides(path, content, found)
			if left := FindShieldOverrides(path, marked); len(left) != 0 {
				t.Errorf("%q still replaces the Shield: %+v", marked, left)
			}
			for line := range phpshield.INILines(marked) {
				if text := strings.TrimSpace(string(line)); strings.HasPrefix(text, ".php") {
					t.Errorf("%q leaves part of the value live", marked)
				}
			}
			if !strings.HasPrefix(string(marked), before) || !strings.HasSuffix(string(marked), "memory_limit=64M\n") {
				t.Errorf("%q changed other settings", marked)
			}
		}
	}
	quoted := []byte("error_log=\"a\rauto_prepend_file=/tmp/x.php\n\"\n")
	if found := FindShieldOverrides(path, quoted); len(found) != 0 {
		t.Errorf("text inside a quoted value reported: %+v", found)
	}
}

func TestShieldRestoresSettingAfterCarriageReturn(t *testing.T) {
	_, path, _, _ := shieldResponseFixture(t, "")
	body := "; note\rauto_prepend_file=\"none\"\rmemory_limit=64M\n"
	content := []byte(body)
	if err := os.WriteFile(path, markShieldOverrides(path, content, FindShieldOverrides(path, content)), 0o644); err != nil {
		t.Fatal(err)
	}
	if n, err := RestoreShieldOverrides(path); err != nil || n != 1 {
		t.Fatalf("restored %d, %v", n, err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != body {
		t.Fatalf("restored %q, %v; want %q", got, err, body)
	}
}

func TestPHPIniSettingsAfterCarriageReturn(t *testing.T) {
	sets := parsePHPIniDirectiveSets("; note\rallow_url_include=1\r\n# note\rdisable_functions=\n")
	if sets[0]["allow_url_include"] != "1" {
		t.Errorf("missed a live setting: %v", sets)
	}
	if _, ok := sets[0]["disable_functions"]; !ok {
		t.Errorf("missed a live setting: %v", sets)
	}
}

func TestShieldINIMixedLineNumbers(t *testing.T) {
	const body = "\ufeffauto_prepend_file=none\r; comment\r\nerror_log='a\\'\rauto_prepend_file=none\n" +
		"auto_prepend_file=prefix\"first\rsecond\"\r\nauto_prepend_file=none"
	found := FindShieldOverrides(".user.ini", []byte(body))
	var lines []int
	for _, o := range found {
		lines = append(lines, o.Line)
	}
	if !slices.Equal(lines, []int{1, 4, 5, 7}) {
		t.Fatalf("lines = %v, want 1, 4, 5, 7", lines)
	}
	want := shieldOffMarkerINI + "\ufeffauto_prepend_file=none\r; comment\r\nerror_log='a\\'\r" +
		shieldOffMarkerINI + "auto_prepend_file=none\n" +
		shieldBlockedMarkerINI + "auto_prepend_file=prefix\"first\r" + shieldBlockedMarkerINI + "second\"\r\n" +
		shieldOffMarkerINI + "auto_prepend_file=none"
	if got := markShieldOverrides(".user.ini", []byte(body), found); string(got) != want {
		t.Fatalf("marked = %q, want %q", got, want)
	}
}

func TestShieldSyncIgnoresQuotedPluginText(t *testing.T) {
	cfg, ini, list, _ := shieldResponseFixture(t, "")
	plugin, err := os.ReadFile(ini)
	if err != nil {
		t.Fatal(err)
	}
	if report, err := PrepareShieldPin(context.Background(), cfg); err != nil || len(report.Kept) != 1 {
		t.Fatalf("prepare = %+v, %v", report, err)
	}
	if err := recordShieldOverrideFile(cfg.StatePath, ini); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"prefix", "\"first\""} {
		for _, marker := range []string{"", shieldOffMarkerINI, shieldBlockedMarkerINI} {
			body := "error_prepend_string=" + prefix + "\"text\r" + marker + string(plugin) + "end\"\r"
			if err := os.WriteFile(ini, []byte(body), 0644); err != nil {
				t.Fatal(err)
			}
			if err := SyncPreludeList(cfg.StatePath); err != nil {
				t.Fatal(err)
			}
			if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 0 {
				t.Errorf("quoted text registered a plugin: %+v", got)
			}
			if found := FindShieldOverrides(ini, []byte(body)); len(found) != 0 {
				t.Errorf("quoted text treated as an override: %+v", found)
			}
			if n, err := RestoreShieldOverrides(ini); err != nil || n != 0 {
				t.Errorf("restored a marker inside a string: %d, %v", n, err)
			}
			if got, err := os.ReadFile(ini); err != nil || string(got) != body {
				t.Fatalf("changed quoted text: %q, %v", got, err)
			}
		}
	}
}

func TestPHPIniSettingsIgnoreQuotedLines(t *testing.T) {
	for _, value := range []string{
		"\"text\rallow_url_include=0\rend\"",
		"prefix'text\rallow_url_include=0\rend'",
		"\"a\"\"b\rallow_url_include=0\rend\"",
	} {
		body := "allow_url_include=1\rerror_log=" + value + " ; \"\rdisplay_errors=0\r"
		if got := parsePHPIniDirectiveSets(body)[0]["allow_url_include"]; got != "1" {
			t.Errorf("%q: quoted text replaced the active value with %q", body, got)
		}
	}
}

func TestShieldINIOnlyTrimsPHPWhitespace(t *testing.T) {
	site, plugin := shieldOverrideSite(t)
	parser := newShieldParser(filepath.Join(site, ".user.ini"))
	for _, setting := range []string{
		"\u00a0auto_prepend_file=" + plugin,
		"auto_prepend_file=\u00a0" + plugin,
		"auto_prepend_file=" + plugin + "\u00a0",
	} {
		if got := parser.prelude([]byte("; note\r"+setting), ""); len(got) != 0 {
			t.Errorf("registered a different key or filename: %q", setting)
		}
	}
	for _, prefix := range []string{"\ufeff", "\u00a0"} {
		body := "\ufeffallow_url_include=1\r" + prefix + "allow_url_include=0"
		if got := parsePHPIniDirectiveSets(body)[0]["allow_url_include"]; got != "1" {
			t.Errorf("a different key replaced the real setting: %q", body)
		}
	}
}

func TestShieldOverrideInsideALine(t *testing.T) {
	const path = "/home/alice/public_html/.user.ini"
	for _, before := range []string{"[a] ", "a\t", "#\t", "a=''\t", "a=x\x00", "a=\"x\\\"\n", "a=$\"\r"} {
		body := before + "auto_prepend_file=none\nmemory_limit=64M\n"
		found := FindShieldOverrides(path, []byte(body))
		if len(found) != 1 {
			t.Errorf("%q: found %+v", body, found)
			continue
		}
		marked := markShieldOverrides(path, []byte(body), found)
		if left := FindShieldOverrides(path, marked); len(left) != 0 {
			t.Errorf("%q still replaces the Shield", marked)
		}
		var back strings.Builder
		for line := range shieldMarkerLines(path, marked) {
			back.WriteString(strings.TrimPrefix(string(line), shieldOffMarkerINI))
		}
		if back.String() != body {
			t.Errorf("restored %q, want %q", back.String(), body)
		}
	}
}

// PHP versions disagree about where this quote ends. Naming the Shield in one
// reading must not hide what the other one loads.
func TestShieldPathDoesNotHideOtherReading(t *testing.T) {
	const path = "/home/alice/public_html/.user.ini"
	shield := "auto_prepend_file=" + phpshield.ScriptPath
	for name, body := range map[string]string{
		"before PHP 8": "a=\"\\\\\" \r" + shield + " ; \"\x00auto_prepend_file=/tmp/x.php\n",
		"since PHP 8":  "a=\"\\\\\" \"\r" + shield + " ; \"\x00auto_prepend_file=/tmp/x.php\n",
	} {
		found := FindShieldOverrides(path, []byte(body))
		if len(found) == 0 {
			t.Errorf("%s: missed the override", name)
		}
		marked, clean := newShieldParser(path).switchOff([]byte(body), found, false)
		if left := FindShieldOverrides(path, marked); !clean || len(left) != 0 {
			t.Errorf("%s: left %+v", name, left)
		}
	}
	env := "SetEnv PHP_VALUE 'a=\"\\\\\" \r" + shield + " ; \"\x00auto_prepend_file=/tmp/x.php\r" + shield + " ; '\n"
	if o, ok := apacheShieldSetting([]string{"SetEnv", "PHP_VALUE", env}, false); !ok || o.Target == phpshield.ScriptPath {
		t.Errorf("environment value: %+v, %v", o, ok)
	}
}

// Commenting out the rest of a line also removes a quote opened on it.
func TestShieldMarksSettingsUncoveredByTheMark(t *testing.T) {
	const path = "/home/alice/public_html/.user.ini"
	for _, open := range []string{"auto_prepend_file=/tmp/x.php\x00", "auto_prepend_file=''\t"} {
		body := []byte(open + "a=\"\rauto_prepend_file=/tmp/y.php\r\"\rmemory_limit=64M\n")
		marked := markShieldOverrides(path, body, FindShieldOverrides(path, body))
		if left := FindShieldOverrides(path, marked); len(left) != 0 {
			t.Errorf("%q still replaces the Shield", marked)
		}
		if !strings.HasSuffix(string(marked), "\rmemory_limit=64M\n") {
			t.Errorf("%q lost another setting", marked)
		}
	}
}

func TestPHPIniSettingsEndWherePHPEndsThem(t *testing.T) {
	for _, body := range []string{
		"allow_url_include=1''\n", "allow_url_include=on''\n", "allow_url_include=on\x00\n",
		"a=\"\\\\\" \"\rallow_url_include=1\r;\"\n", "a=\"\\\\\" \rallow_url_include=1\r;\"\n",
	} {
		if got := PHPConfigSecurityBypasses(body); len(got) != 1 {
			t.Errorf("%q: %v", body, got)
		}
	}
}

// A file built to need one more cleaning pass than CSM makes must still end up
// without a live setting.
func TestShieldSwitchOffCannotBeExhausted(t *testing.T) {
	const path = "/home/alice/public_html/.user.ini"
	content := []byte("a=\"\\\\\" \"\r''\r" + strings.Repeat("\x00\rauto_prepend_file=/ea=\"\\\\\" \r[a]", 12))
	marked, clean := newShieldParser(path).switchOff(content, FindShieldOverrides(path, content), false)
	if left := FindShieldOverrides(path, marked); !clean || len(left) != 0 {
		t.Fatalf("clean = %v, %d settings still live", clean, len(left))
	}
}

func TestShieldPluginDoesNotHideOtherReading(t *testing.T) {
	site, plugin := shieldOverrideSite(t)
	path := filepath.Join(site, ".user.ini")
	for _, quote := range []string{"a=\"\\\\\" \r", "a=\"\\\\\" \"\r"} {
		body := []byte(quote + "auto_prepend_file=" + plugin + " ; \"\x00auto_prepend_file=/tmp/x.php\n")
		found := FindShieldOverrides(path, body)
		if len(shieldOverridesToSwitchOff(path, found, true)) == 0 {
			t.Errorf("%q: kept as a plugin", body)
		}
		if marked, _ := newShieldParser(path).switchOff(body, found, false); strings.Contains(string(marked), shieldOffMarkerINI) {
			t.Errorf("%q would be restored", marked)
		}
	}
}

// Two readings joined into one text must not name a file the account made.
func TestShieldJoinedReadingsAreNoPath(t *testing.T) {
	site, plugin := shieldOverrideSite(t)
	path := filepath.Join(site, ".user.ini")
	body, err := os.ReadFile(plugin)
	if err != nil {
		t.Fatal(err)
	}
	for _, joint := range []string{" or ", "\n"} {
		decoy := site + "/x" + joint + plugin
		for _, file := range []string{decoy, filepath.Join(filepath.Dir(decoy), "wp-content/plugins/wordfence/waf/bootstrap.php")} {
			if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, body, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, quote := range []string{"a=\"\\\\\" \r", "a=\"\\\\\" \"\r"} {
		content := []byte(quote + "auto_prepend_file=" + site + "/x ; \"\x00auto_prepend_file=" + plugin + "\n")
		for _, o := range FindShieldOverrides(path, content) {
			if overrideChainable(path, o) {
				t.Errorf("%q: chained %q", content, o.Target)
			}
		}
	}
}

// A site can make PHP versions disagree on purpose. A plugin that only one of
// them loads must not keep another file, or the missing Shield, in place.
func TestShieldDoubtfulPluginProtectsNothing(t *testing.T) {
	site, plugin := shieldOverrideSite(t)
	path := filepath.Join(site, ".user.ini")
	for _, quote := range []string{"\x00a=\"\\\\\" \x00", "\x00a=\"\\\\\" \"\x00", "\ra=\"\\\\\" \r", "\ra=\"\\\\\" \"\r"} {
		body := []byte("auto_prepend_file=/tmp/x.php" + quote + "auto_prepend_file=" + plugin + "\r; \"\n")
		for _, stale := range []bool{false, true} {
			found := shieldOverridesToSwitchOff(path, FindShieldOverrides(path, body), stale)
			marked, clean := newShieldParser(path).switchOff(body, found, stale)
			if left := FindShieldOverrides(path, marked); !clean || len(left) != 0 {
				t.Errorf("%q, stale Shield %v: %q leaves %d live", body, stale, marked, len(left))
			}
		}
	}
}
