package checks

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// phpWorker is one lsphp process over the real filesystem.
type phpWorker struct {
	realOS
	cmdline   string
	cwd, root string
	argSize   int
	environ   string
	uid       int
	denied    string // A /proc file that cannot be read.
	owners    map[string]int
}

func (w phpWorker) ReadDir(name string) ([]os.DirEntry, error) {
	if name == "/proc" {
		return procDir("700")(name)
	}
	return w.realOS.ReadDir(name)
}

func (w phpWorker) ReadFile(name string) ([]byte, error) {
	switch name {
	case w.denied:
		return nil, os.ErrPermission
	case "/proc/700/cmdline":
		return []byte(w.cmdline), nil
	case "/proc/700/status":
		uid := strconv.Itoa(cmp.Or(w.uid, phpWorkerUID()))
		return []byte("Name:\tlsphp\nUid:\t" + strings.Join([]string{uid, uid, uid, uid}, "\t") + "\n"), nil
	case "/proc/700/stat":
		return []byte("700 (a) b) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 1" + strings.Repeat(" 0", 25) + " 4096 " + strconv.Itoa(4096+w.argSize) + " 0 0 0"), nil
	case "/proc/700/environ":
		return []byte(w.environ), nil
	}
	return w.realOS.ReadFile(name)
}

func (w phpWorker) Readlink(name string) (string, error) {
	switch name {
	case w.denied:
		return "", os.ErrPermission
	case "/proc/700/exe":
		return lsphpPath, nil
	case "/proc/700/cwd":
		if w.cwd == "" {
			return "", os.ErrPermission
		}
		return w.cwd, nil
	case "/proc/700/root":
		return filepath.Join("/", w.root), nil
	}
	return w.realOS.Readlink(w.at(name))
}

// at follows the links the kernel shows for the process.
func (w phpWorker) at(name string) string {
	if rest, ok := strings.CutPrefix(name, "/proc/700/cwd"); ok && w.cwd != "" {
		return w.cwd + rest
	}
	if rest, ok := strings.CutPrefix(name, "/proc/700/root"); ok {
		// The /tmp of the test machine is not part of the fixture.
		if isPathWithinOrEqual(rest, "/tmp") {
			return "/proc/700/root"
		}
		return w.root + rest
	}
	return name
}

func (w phpWorker) Open(name string) (*os.File, error) {
	if filepath.Clean(name) == w.denied {
		return nil, os.ErrPermission
	}
	return w.realOS.Open(w.at(name))
}
func (w phpWorker) Lstat(name string) (os.FileInfo, error) {
	info, err := w.realOS.Lstat(w.at(name))
	return w.owned(name, info), err
}
func (w phpWorker) Stat(name string) (os.FileInfo, error) {
	info, err := w.realOS.Stat(w.at(name))
	return w.owned(name, info), err
}

// owned shows the file as one of another user when the test names one.
func (w phpWorker) owned(name string, info os.FileInfo) os.FileInfo {
	if rest, ok := strings.CutPrefix(name, "/proc/self/fd/"); ok {
		fd, below, _ := strings.Cut(rest, "/")
		dir, _ := os.Readlink("/proc/self/fd/" + fd)
		name = filepath.Join(strings.TrimPrefix(dir, w.root), below)
	}
	uid, ok := w.owners[strings.TrimPrefix(name, "/proc/700/root")]
	if !ok || info == nil {
		return info
	}
	st := *info.Sys().(*syscall.Stat_t)
	st.Uid = uint32(uid) // #nosec G115 -- small test numbers.
	return otherOwner{info, &st}
}

// phpWorkerUID is not root, which is never stopped.
func phpWorkerUID() int {
	if uid := os.Getuid(); uid != 0 {
		return uid
	}
	return 1001
}

// lsphpTitleOf is the title LiteSpeed's PHP gives itself for a script.
func lsphpTitleOf(script string) string {
	return "lsphp:" + script[max(0, len(script)-lsphpTitlePath):] + "\x00"
}

// phpHost has one site, a private temp directory of the account and a stand-in
// for the shared /tmp.
type phpHost struct {
	home, site, tmp string
	cfg             *config.Config
}

func newPHPHost(t *testing.T) phpHost {
	t.Helper()
	withInventoryPanel(t, platform.PanelCPanel)
	// The usual test directory is below /tmp, which is what is judged here.
	base, err := os.MkdirTemp(".", "php-script-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if base, err = filepath.Abs(base); err == nil {
		base, err = filepath.EvalSymlinks(base)
	}
	if err != nil {
		t.Fatal(err)
	}
	h := phpHost{home: filepath.Join(base, "home/alice"), tmp: filepath.Join(base, "tmp")}
	h.site = filepath.Join(h.home, "public_html")
	withAccountRoots(t, filepath.Dir(h.home))
	t.Cleanup(SetUserdataDomainsPathForTest(filepath.Join(base, "no-domain-map")))
	long := strings.Repeat("d", 60)
	for _, dir := range []string{
		h.tmp, filepath.Join(h.tmp, long), filepath.Join(h.home, "tmp"), filepath.Join(h.home, ".config/htop"),
		filepath.Join(h.site, "tmp"), filepath.Join(h.site, ".config"), filepath.Join(h.site, long, "tmp"),
		filepath.Join(h.site, "wp-content/uploads/2026"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chown(h.site, phpWorkerUID(), -1); err != nil {
		t.Fatal(err)
	}
	old := quarantineExtraRoots
	quarantineExtraRoots = []string{h.tmp, "/tmp"}
	t.Cleanup(func() { quarantineExtraRoots = old })
	h.cfg = &config.Config{AccountRoots: []string{h.site}}
	h.cfg.AutoResponse.Enabled, h.cfg.AutoResponse.KillProcesses = true, true
	h.cfg.AutoResponse.DryRun = new(false)
	return h
}

// phpOutcome returns the severity the scan reports, or -1, and whether the
// check before the signal agrees to stop the process. That check sees a
// Critical finding even when the scan did not make one: a worker can change
// its script in between.
func phpOutcome(t *testing.T, h phpHost, w phpWorker) (severity int, stopped bool) {
	t.Helper()
	withMockOS(t, w)
	findings := CheckPHPProcesses(context.Background(), h.cfg, nil)
	severity = -1
	if len(findings) > 1 {
		t.Fatalf("findings = %+v", findings)
	}
	if len(findings) == 1 {
		severity = int(findings[0].Severity)
	}
	calls := withSimulatedProcessSignal(t)
	critical := []alert.Finding{{Severity: alert.Critical, Check: "php_suspicious_execution", PID: 700, Timestamp: time.Now()}}
	AutoKillProcesses(context.Background(), h.cfg, critical)
	return severity, slices.Equal(calls.signaled, []int{700})
}

func TestPHPProcessJudgesWhereTheScriptIs(t *testing.T) {
	h := newPHPHost(t)
	long := strings.Repeat("d", 60)
	longName := strings.Repeat("n", 60) + ".php"
	write := func(path string) string {
		t.Helper()
		if err := errors.Join(os.WriteFile(path, []byte("<?php"), 0o644), os.Chown(path, phpWorkerUID(), -1)); err != nil {
			t.Fatal(err)
		}
		return path
	}
	link := func(target, path string) string {
		t.Helper()
		if err := errors.Join(os.Symlink(target, path), os.Lchown(path, phpWorkerUID(), -1)); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write(filepath.Join(h.tmp, longName))
	write(filepath.Join(h.tmp, long, "x.php"))
	write(filepath.Join(h.site, long, "tmp/x.php"))
	siteTmp := write(filepath.Join(h.site, "tmp/task.php"))
	write(filepath.Join(h.site, long, "tmp/deep.php"))
	if err := os.MkdirAll(filepath.Join(h.home, "app/tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(h.home, "app/tmp/linked.php"))
	link(filepath.Join(h.home, "app"), filepath.Join(h.site, "app"))
	link(h.home, filepath.Join(filepath.Dir(h.home), "alias"))
	const none = -1
	high, critical := int(alert.High), int(alert.Critical)

	for _, tc := range []struct {
		name     string
		script   string // Shown whole, as on a command line.
		title    string // The process title, when it differs from that.
		cwd      string
		argSize  int // Size of the original command line, when it matters.
		environ  string
		severity int
		stopped  bool
	}{
		{name: "tmp of a site", script: siteTmp, severity: high},
		{name: "hidden directory of a site", script: filepath.Join(h.site, ".config/run.php"), severity: high},
		{name: "tmp of a site through a linked home", script: filepath.Join(filepath.Dir(h.home), "alias/public_html/tmp/task.php"), severity: high},
		{name: "ordinary script", script: filepath.Join(h.site, "index.php"), severity: none},

		{name: "system temp", script: write(filepath.Join(h.tmp, "evil.php")), severity: critical, stopped: true},
		{name: "system temp, deleted script", script: filepath.Join(h.tmp, "gone.php"), severity: critical, stopped: true},
		{name: "system temp through a link in the site", script: link(filepath.Join(h.tmp, "evil.php"), filepath.Join(h.site, "ok.php")), severity: critical, stopped: true},
		{name: "system temp through a dangling link", script: link(filepath.Join(h.tmp, "gone.php"), filepath.Join(h.site, "ok2.php")), severity: critical, stopped: true},
		{name: "link in system temp to a site", script: link(siteTmp, filepath.Join(h.tmp, "in.php")), severity: critical, stopped: true},
		{name: "relative name in system temp", script: "evil.php", cwd: h.tmp, severity: critical, stopped: true},
		{name: "uploads", script: write(filepath.Join(h.site, "wp-content/uploads/2026/up.php")), severity: critical, stopped: true},
		{name: "temp of the account, outside its site", script: write(filepath.Join(h.home, "tmp/x.php")), severity: critical, stopped: true},
		{name: "hidden directory of the account", script: write(filepath.Join(h.home, ".config/htop/x.php")), severity: critical, stopped: true},
		{name: "hidden directory through a link in the site", script: link(filepath.Join(h.home, ".config/htop/x.php"), filepath.Join(h.site, "ok3.php")), severity: high},

		{name: "cut title, site", title: lsphpTitleOf(filepath.Join(h.site, long, "tmp/x.php")), cwd: filepath.Join(h.site, long, "tmp"), severity: high},
		{name: "cut title, word visible, site", title: "lsphp:" + "/tmp/" + strings.Repeat("e", 36) + ".php\x00", cwd: filepath.Join(h.site, "tmp"), severity: high},
		{name: "cut title, script changed directory", title: "lsphp:" + "l/tmp/" + strings.Repeat("e", 35) + ".php\x00", cwd: "/", severity: high},
		{name: "cut title, no working directory", title: "lsphp:" + "l/tmp/" + strings.Repeat("e", 35) + ".php\x00", severity: high},
		{name: "cut title, system temp directory", title: lsphpTitleOf(filepath.Join(h.tmp, long, "x.php")), cwd: filepath.Join(h.tmp, long), severity: critical, stopped: true},
		{name: "cut title, removed directory", title: lsphpTitleOf(filepath.Join(h.tmp, long, "x.php")), cwd: filepath.Join(h.tmp, long) + " (deleted)", severity: high},
		{name: "cut title, long name in system temp", title: lsphpTitleOf(filepath.Join(h.tmp, longName)), cwd: h.tmp, severity: critical, stopped: true},
		{name: "cut title, linked directory in system temp", title: lsphpTitleOf(filepath.Join(link(filepath.Join(h.tmp, long), filepath.Join(h.site, "ln")), "x.php")), cwd: filepath.Join(h.tmp, long), severity: critical, stopped: true},
		{name: "cut title, deleted script behind a link", title: lsphpTitleOf(link(filepath.Join(h.tmp, "gone.php"), filepath.Join(h.site, "ok4.php"))), cwd: "/", severity: critical, stopped: true},
		{name: "cut title, site script changed directory", title: lsphpTitleOf(siteTmp), cwd: h.tmp, severity: high},
		{name: "cut title, uploads script changed directory", title: lsphpTitleOf(write(filepath.Join(h.site, "wp-content/uploads/2026/m.php"))), cwd: "/", severity: critical, stopped: true},
		{name: "cut title, deleted long name in system temp", title: lsphpTitleOf(filepath.Join(h.tmp, "z"+strings.Repeat("y", 60)+".php")), cwd: h.tmp, severity: high},
		{name: "cut title, site script working in system temp", title: lsphpTitleOf(filepath.Join(h.site, long, "index.php")), cwd: h.tmp, severity: none},

		// Newer LiteSpeed builds keep no more than the original command line
		// had room for, so a short title can be cut as well.
		{name: "short title with room left", title: "lsphp:/tmp/e.php\x00\x00\x00\x00", cwd: "/", argSize: 20, severity: critical, stopped: true},
		{name: "short title without room", title: "lsphp:/tmp/e.php\x00", cwd: "/", argSize: 17, severity: high},
		{name: "short title, other length set", title: "lsphp:/tmp/e.php\x00\x00\x00\x00", cwd: "/", argSize: 20, environ: "A=b\x00LSAPI_MAX_CMD_SCRIPT_PATH_LEN=11\x00", severity: high},
		{name: "short title without room, site", title: "lsphp:/tmp/x.php\x00", cwd: filepath.Join(h.site, long, "tmp"), argSize: 17, severity: high},
		{name: "short title without room, site script working in system temp", title: "lsphp:tmp/task.php\x00", cwd: h.tmp, argSize: 19, severity: high},
		{name: "short title without room, site script", title: "lsphp:dd/index.php\x00", cwd: h.tmp, argSize: 19, severity: none},
		{name: "short title without room, system temp", title: "lsphp:/x.php\x00", cwd: filepath.Join(h.tmp, long), argSize: 13, severity: critical, stopped: true},

		// The end of an older title looks like the argument of a program that
		// only claims to be a worker.
		{name: "older title behind the current one", title: "lsphp:/srv/a.php\x00/tmp/task.php\x00", cwd: "/srv", severity: high},
		{name: "older title of a script deep in a site", title: "lsphp:/srv/a.php\x00/tmp/deep.php\x00", cwd: "/srv", severity: high},
		{name: "older title of a script behind a linked directory", title: "lsphp:/srv/a.php\x00/tmp/linked.php\x00", cwd: "/srv", severity: high},
		{name: "end of no script of a site", title: "lsphp:/srv/a.php\x00/tmp/old.php\x00", cwd: "/srv", severity: critical, stopped: true},
		{name: "older title of a site script", title: "lsphp:/srv/a.php\x00" + siteTmp + "\x00", cwd: "/srv", severity: high},
		{name: "older title, no temp directory", title: "lsphp:/srv/a.php\x00l/old.php\x00", cwd: "/srv", severity: none},
		{name: "worker title in front of a system temp script", title: "lsphp:" + filepath.Join(h.site, "a.php") + "\x00" + filepath.Join(h.tmp, "evil.php") + "\x00", cwd: "/", severity: critical, stopped: true},
		{name: "worker title in front of options", title: "lsphp:/srv/a.php\x00-c\x00/srv\x00-q\x00" + filepath.Join(h.tmp, "evil.php") + "\x00", cwd: "/", severity: critical, stopped: true},
		{name: "worker title in front of a relative name", title: "lsphp:/srv/a.php\x00evil.php\x00", cwd: h.tmp, severity: critical, stopped: true},
		{name: "worker title in front of a link", title: "lsphp:/srv/a.php\x00" + filepath.Join(h.site, "ok.php") + "\x00", cwd: "/", severity: critical, stopped: true},
		{name: "worker title in front of a deleted script", title: "lsphp:/srv/a.php\x00" + filepath.Join(h.tmp, "gone.php") + "\x00", cwd: "/", severity: critical, stopped: true},
		{name: "worker title in front of a deleted uploads script", title: "lsphp:/srv/a.php\x00" + filepath.Join(h.site, "wp-content/uploads/2026/gone.php") + "\x00", cwd: "/", severity: critical, stopped: true},
		{name: "worker title in front of a deleted script of the account", title: "lsphp:/srv/a.php\x00" + filepath.Join(h.home, "tmp/gone.php") + "\x00", cwd: "/", severity: critical, stopped: true},
		{name: "worker title in front of a directory", title: "lsphp:/srv/a.php\x00" + filepath.Join(h.tmp, long) + "\x00", cwd: "/", severity: critical, stopped: true},
		{name: "worker title of a system temp script in front of a site script", title: "lsphp:" + "/tmp/e.php\x00" + filepath.Join(h.site, "index.php") + "\x00", cwd: "/", severity: critical, stopped: true},
		{name: "argument of a site script", title: "lsphp\x00" + filepath.Join(h.site, "cron.php") + "\x00" + filepath.Join(h.tmp, "out") + "\x00", severity: none},
		{name: "settings file of a site script", title: "lsphp\x00-c\x00" + filepath.Join(h.tmp, "php.ini") + "\x00-q\x00" + filepath.Join(h.site, "cron.php") + "\x00", severity: none},
		{name: "title without an end", title: "lsphp\x00" + filepath.Join(h.tmp, "evil.php"), cwd: "/", severity: high},
		{name: "idle worker", title: "lsphp" + strings.Repeat("\x00", 50), cwd: h.tmp, severity: none},
	} {
		t.Run(tc.name, func(t *testing.T) {
			title := tc.title
			if title == "" {
				title = "lsphp\x00" + tc.script + "\x00"
			}
			severity, stopped := phpOutcome(t, h, phpWorker{cmdline: title, cwd: tc.cwd, argSize: tc.argSize, environ: tc.environ})
			if severity != tc.severity || stopped != tc.stopped {
				t.Errorf("severity = %d, stopped = %v; want %d, %v (title %q)", severity, stopped, tc.severity, tc.stopped, title)
			}
		})
	}
}

// Without these reads CSM cannot tell where the script is.
func TestPHPProcessUnreadableLocation(t *testing.T) {
	h := newPHPHost(t)
	if err := os.WriteFile(filepath.Join(h.site, "index.php"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		denied, title string
		severity      int
	}{
		{"/proc/700/cwd", lsphpTitleOf(filepath.Join(h.site, "index.php")), -1},
		{"/proc/700/root", lsphpTitleOf(filepath.Join(h.site, "index.php")), -1},
		{"/proc/700/stat", "lsphp:/tmp/e.php\x00\x00", int(alert.High)},
		{"/proc/700/environ", "lsphp:/tmp/e.php\x00\x00", int(alert.High)},
		{"/proc/700/root" + h.tmp, lsphpTitleOf(filepath.Join(h.site, "index.php")), -1},
	} {
		w := phpWorker{cmdline: tc.title, cwd: "/", argSize: 18}
		if severity, stopped := phpOutcome(t, h, w); tc.severity == int(alert.High) && (severity != int(alert.Critical) || !stopped) {
			t.Fatalf("%s: fixture is not stopped when readable: %d", tc.denied, severity)
		}
		w.denied = tc.denied
		withMockOS(t, w)
		ctx, collector := withIncompleteCheckCollector(context.Background())
		severity := -1
		for _, f := range CheckPHPProcesses(ctx, h.cfg, nil) {
			severity = int(f.Severity)
		}
		if severity != tc.severity || !collector.hasFailed("php_processes") {
			t.Errorf("%s: severity = %d, want %d; incomplete = %v, want true", tc.denied, severity, tc.severity, collector.hasFailed("php_processes"))
		}
	}
}

// Another account must not get a worker stopped with a link of its own that
// ends like the script of that worker.
func TestPHPProcessIgnoresLinksOfOtherSites(t *testing.T) {
	h := newPHPHost(t)
	other := filepath.Join(filepath.Dir(h.home), "bob/public_html")
	victim := filepath.Join(h.site, strings.Repeat("d", 60), "public_html/x.php")
	target := filepath.Join(h.tmp, "x.php")
	if err := errors.Join(os.MkdirAll(other, 0o755), os.WriteFile(target, nil, 0o644), os.Symlink(target, filepath.Join(other, "x.php"))); err != nil {
		t.Fatal(err)
	}
	h.cfg.AccountRoots = append(h.cfg.AccountRoots, other)
	title := "lsphp:public_html/x.php\x00"
	if !strings.HasSuffix(victim+"\x00", strings.TrimPrefix(title, "lsphp:")) {
		t.Fatal("fixture title does not end like the script")
	}
	w := phpWorker{cmdline: title, cwd: "/", argSize: len(title), uid: phpWorkerUID() + 1}
	if severity, stopped := phpOutcome(t, h, w); severity != -1 || stopped {
		t.Errorf("severity = %d, stopped = %v", severity, stopped)
	}
	// Two sites of one account that fit leave the script unknown as well.
	if err := os.WriteFile(filepath.Join(h.site, "x.php"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{h.site, other} {
		if err := os.Chown(dir, phpWorkerUID(), -1); err != nil {
			t.Fatal(err)
		}
	}
	w.uid = 0
	if severity, stopped := phpOutcome(t, h, w); severity != -1 || stopped {
		t.Errorf("two sites: severity = %d, stopped = %v", severity, stopped)
	}
}

// Anybody can put a file into a shared temporary directory. One that belongs to
// another account does not confirm what a worker runs.
func TestPHPProcessIgnoresPlantedNames(t *testing.T) {
	h := newPHPHost(t)
	path := filepath.Join(h.tmp, "planted.php")
	if err := errors.Join(os.WriteFile(path, nil, 0o644), os.Chown(path, phpWorkerUID(), -1)); err != nil {
		t.Fatal(err)
	}
	title := "lsphp:tmp/planted.php\x00"
	for uid, want := range map[int]bool{phpWorkerUID(): true, phpWorkerUID() + 1: false} {
		severity, stopped := phpOutcome(t, h, phpWorker{cmdline: title, cwd: h.tmp, argSize: len(title), uid: uid})
		if (severity == int(alert.Critical)) != want || stopped != want {
			t.Errorf("uid %d: severity = %d, stopped = %v, want stopped %v", uid, severity, stopped, want)
		}
		// A command line that names the script needs no such proof.
		severity, stopped = phpOutcome(t, h, phpWorker{cmdline: "lsphp:/srv/a.php\x00" + path + "\x00", cwd: h.tmp, uid: uid})
		if severity != int(alert.Critical) || !stopped {
			t.Errorf("behind a title, uid %d: severity = %d, stopped = %v", uid, severity, stopped)
		}
	}
}

// A script can leave its directory. The title still ends like one script of the
// worker in a system temporary directory.
func TestPHPProcessCutTitleInSystemTemp(t *testing.T) {
	long := strings.Repeat("d", 60)
	const none = -1
	high, critical := int(alert.High), int(alert.Critical)
	put := func(t *testing.T, path string) {
		t.Helper()
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, nil, 0o644), os.Chown(path, phpWorkerUID(), -1)); err != nil {
			t.Fatal(err)
		}
	}
	link := func(t *testing.T, target, path string) {
		t.Helper()
		if err := errors.Join(os.Symlink(target, path), os.Lchown(path, phpWorkerUID(), -1)); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name     string
		script   string // Below the temporary directory.
		title    string // The visible end, when it is shorter than usual.
		change   func(*testing.T, phpHost, *phpWorker)
		severity int
		stopped  bool
	}{
		{name: "long directory", script: long + "/x.php", severity: critical, stopped: true},
		{name: "long name", script: long + ".php", severity: critical, stopped: true},
		{name: "deep directory", script: "a/b/" + long + "/x.php", severity: critical, stopped: true},
		{name: "directory visible", script: "x.php", title: "tmp/x.php", severity: critical, stopped: true},
		{name: "linked directory", script: "ln/x.php", title: "tmp/ln/x.php", change: func(t *testing.T, h phpHost, _ *phpWorker) {
			put(t, filepath.Join(h.home, "data/x.php"))
			if err := os.RemoveAll(filepath.Join(h.tmp, "ln")); err != nil {
				t.Fatal(err)
			}
			link(t, filepath.Join(h.home, "data"), filepath.Join(h.tmp, "ln"))
		}, severity: critical, stopped: true},
		{name: "directory linked by another account", script: "e/ln/lib/x.php", title: "ln/lib/x.php", change: func(t *testing.T, h phpHost, w *phpWorker) {
			put(t, filepath.Join(h.site, "ln/lib/x.php"))
			if err := os.RemoveAll(filepath.Join(h.tmp, "e/ln")); err != nil {
				t.Fatal(err)
			}
			link(t, filepath.Join(h.site, "ln"), filepath.Join(h.tmp, "e/ln"))
			w.owners = map[string]int{filepath.Join(h.tmp, "e/ln"): phpWorkerUID() + 1}
		}, severity: none},
		{name: "two scripts", script: long + "/x.php", change: func(t *testing.T, h phpHost, _ *phpWorker) {
			put(t, filepath.Join(h.tmp, "a", long, "x.php"))
		}, severity: critical, stopped: true},
		{name: "in a cage", script: long + "/x.php", change: func(t *testing.T, h phpHost, w *phpWorker) {
			w.root = filepath.Join(filepath.Dir(h.tmp), "cage")
			put(t, w.root+filepath.Join(h.tmp, long, "x.php"))
			if err := os.RemoveAll(filepath.Join(h.tmp, long)); err != nil {
				t.Fatal(err)
			}
		}, severity: critical, stopped: true},

		// A copy of a site can be in a temporary directory.
		{name: "same script in a site", script: "copy/lib/x.php", title: "lib/x.php", change: func(t *testing.T, h phpHost, _ *phpWorker) {
			put(t, filepath.Join(h.site, "app/lib/x.php"))
		}, severity: high},
		{name: "same script in a site, directory visible", script: "x.php", title: "tmp/x.php", change: func(t *testing.T, h phpHost, _ *phpWorker) {
			put(t, filepath.Join(h.site, "tmp/x.php"))
		}, severity: high},
		{name: "linked directory in a site", script: long + "/x.php", change: func(t *testing.T, h phpHost, _ *phpWorker) {
			link(t, h.home, filepath.Join(h.site, "files"))
		}, severity: high},
		{name: "linked file in a site", script: long + "/x.php", change: func(t *testing.T, h phpHost, _ *phpWorker) {
			link(t, "index.php", filepath.Join(h.site, "home.php"))
			put(t, filepath.Join(h.site, "index.php"))
		}, severity: critical, stopped: true},
		{name: "script of a site that leads to system temp", script: "public_html/x.php", title: "public_html/x.php", change: func(t *testing.T, h phpHost, _ *phpWorker) {
			link(t, filepath.Join(h.tmp, "public_html/x.php"), filepath.Join(h.site, "x.php"))
		}, severity: critical, stopped: true},
		{name: "unreadable directory in a site", script: long + "/x.php", change: func(_ *testing.T, h phpHost, w *phpWorker) {
			w.denied = filepath.Join(h.site, "tmp")
		}, severity: high},
		{name: "sites not known", script: long + "/x.php", change: func(t *testing.T, _ phpHost, _ *phpWorker) {
			withInventoryPanel(t, platform.PanelPlesk)
		}, severity: high},
		{name: "no site of the worker", script: long + "/x.php", change: func(t *testing.T, h phpHost, _ *phpWorker) {
			h.cfg.AccountRoots = nil
			if err := os.RemoveAll(h.site); err != nil {
				t.Fatal(err)
			}
		}, severity: high},
		{name: "same script in a site directory of root", script: "copy/lib/x.php", title: "lib/x.php", change: func(t *testing.T, h phpHost, w *phpWorker) {
			second := filepath.Join(h.home, "shop")
			put(t, filepath.Join(second, "lib/x.php"))
			h.cfg.AccountRoots = append(h.cfg.AccountRoots, second)
			w.owners = map[string]int{second: 0}
		}, severity: high},
		{name: "same script in a site directory of root, linked", script: "x.php", title: "/x.php", change: func(t *testing.T, h phpHost, w *phpWorker) {
			second := filepath.Join(h.home, "shop")
			put(t, filepath.Join(second, "x.php"))
			link(t, filepath.Join(h.tmp, "x.php"), filepath.Join(h.site, "x.php"))
			h.cfg.AccountRoots = append(h.cfg.AccountRoots, second)
			w.owners = map[string]int{second: 0}
		}, severity: high},
		{name: "same script in a site outside every home", script: "copy/lib/x.php", title: "lib/x.php", change: func(t *testing.T, h phpHost, w *phpWorker) {
			second := filepath.Join(filepath.Dir(filepath.Dir(h.home)), "www")
			put(t, filepath.Join(second, "lib/x.php"))
			h.cfg.AccountRoots = append(h.cfg.AccountRoots, second)
			w.owners = map[string]int{second: 33}
		}, severity: high},
		{name: "same script in a site of another account", script: "copy/lib/x.php", title: "lib/x.php", change: func(t *testing.T, h phpHost, w *phpWorker) {
			other := filepath.Join(filepath.Dir(h.home), "bob")
			second := filepath.Join(other, "public_html")
			put(t, filepath.Join(second, "lib/x.php"))
			h.cfg.AccountRoots = append(h.cfg.AccountRoots, second)
			w.owners = map[string]int{other: phpWorkerUID() + 1, second: 0}
		}, severity: critical, stopped: true},

		{name: "script of another account", script: long + "/x.php", change: func(_ *testing.T, _ phpHost, w *phpWorker) {
			w.uid = phpWorkerUID() + 1
		}, severity: none},
		{name: "directory with that name", script: long + "/x.php/y", title: "d/x.php", severity: none},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newPHPHost(t)
			path := filepath.Join(h.tmp, tc.script)
			put(t, path)
			w := phpWorker{cmdline: lsphpTitleOf(path), cwd: "/"}
			if tc.title != "" {
				w.cmdline = "lsphp:" + tc.title + "\x00"
				w.argSize = len(w.cmdline)
			}
			if tc.change != nil {
				tc.change(t, h, &w)
			}
			if severity, stopped := phpOutcome(t, h, w); severity != tc.severity || stopped != tc.stopped {
				t.Errorf("severity = %d, stopped = %v; want %d, %v (title %q)", severity, stopped, tc.severity, tc.stopped, w.cmdline)
			}
		})
	}
}

// The account chooses how many names a search meets and how long they are.
func TestPHPProcessSearchMemory(t *testing.T) {
	h := newPHPHost(t)
	put := func(path string) {
		t.Helper()
		if err := errors.Join(os.WriteFile(path, nil, 0o644), os.Chown(path, phpWorkerUID(), -1)); err != nil {
			t.Fatal(err)
		}
	}
	script := filepath.Join(h.tmp, strings.Repeat("d", 60), "x.php")
	put(script)
	deep := h.site
	for len(deep) < 3500 {
		deep += "/" + strings.Repeat("s", 200)
		if len(h.cfg.AccountRoots) < 6 {
			h.cfg.AccountRoots = append(h.cfg.AccountRoots, deep) // One site in another.
		}
	}
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, site := range h.cfg.AccountRoots {
		if err := os.Chown(site, phpWorkerUID(), -1); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 500 {
		put(filepath.Join(deep, strconv.Itoa(i)))
	}
	withMockOS(t, phpWorker{cwd: "/"})
	ctx, collector := withIncompleteCheckCollector(context.Background())
	scripts := newPHPScripts(ctx, h.cfg)
	scripts.sites() // The site list is needed anyway.
	heap := func() int64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc) // #nosec G115 -- far below the limit.
	}
	before := heap()
	risk := scripts.judge("700", []byte(lsphpTitleOf(script)))
	if kept := heap() - before; kept > 1<<20 {
		t.Errorf("the search keeps %d bytes", kept)
	}
	runtime.KeepAlive(scripts)
	if risk == nil || risk.severity != alert.Critical || collector.hasFailed("php_processes") {
		t.Errorf("risk = %+v, incomplete = %v", risk, collector.hasFailed("php_processes"))
	}

	// A command line can be much longer than any path.
	asked := len(scripts.searches)
	if risk := scripts.judge("700", []byte("lsphp:"+strings.Repeat("n", 1<<16)+"\x00")); risk != nil || len(scripts.searches) != asked {
		t.Errorf("long name: risk = %+v, %d searches kept", risk, len(scripts.searches)-asked)
	}

	// What is left is for all searches of the user together.
	uid := strconv.Itoa(phpWorkerUID())
	used := lsphpSearchBytes - scripts.budgets[uid].left
	if used < 6*500*2500 {
		t.Errorf("searches in 6 sites cost %d bytes", used)
	}
	scripts = newPHPScripts(ctx, h.cfg)
	scripts.budgets[uid] = &phpBudget{left: used - 1, links: lsphpSearchLinks}
	if risk := scripts.judge("700", []byte(lsphpTitleOf(script))); risk == nil || risk.severity != alert.High {
		t.Errorf("without room for the last site: risk = %+v", risk)
	}
	// The same question again costs nothing.
	scripts.budgets[uid].left = 0
	if risk := scripts.judge("700", []byte(lsphpTitleOf(script))); risk == nil || risk.severity != alert.High {
		t.Errorf("again: risk = %+v", risk)
	}
	scripts.budgets[uid+" "+h.tmp].left = 0
	if risk := scripts.judge("700", []byte(lsphpTitleOf(script+"5"))); risk == nil || risk.severity != alert.High || !collector.hasFailed("php_processes") {
		t.Errorf("no room: risk = %+v, incomplete = %v", risk, collector.hasFailed("php_processes"))
	}
}

// vanishingWorker is gone for every read of it after the first ones.
type vanishingWorker struct {
	phpWorker
	reads int
	gone  string // A directory that is no longer there when it is opened.
	mount string // What the kernel says of an open directory, when not empty.
}

func (w *vanishingWorker) alive(name string) bool {
	if strings.HasPrefix(name, "/proc/700/") {
		w.reads--
	}
	return w.reads >= 0 || !strings.HasPrefix(name, "/proc/700/")
}

func (w *vanishingWorker) ReadFile(name string) ([]byte, error) {
	if w.mount != "" && strings.HasPrefix(name, "/proc/self/fdinfo/") {
		return []byte(w.mount), nil
	}
	if !w.alive(name) {
		return nil, syscall.ESRCH
	}
	return w.phpWorker.ReadFile(name)
}

func (w *vanishingWorker) Readlink(name string) (string, error) {
	if !w.alive(name) {
		return "", os.ErrNotExist
	}
	return w.phpWorker.Readlink(name)
}

func (w *vanishingWorker) Open(name string) (*os.File, error) {
	if !w.alive(name) || w.gone != "" && strings.HasSuffix(name, w.gone) {
		return nil, os.ErrNotExist
	}
	return w.phpWorker.Open(name)
}

func (w *vanishingWorker) Lstat(name string) (os.FileInfo, error) {
	if !w.alive(name) {
		return nil, os.ErrNotExist
	}
	return w.phpWorker.Lstat(name)
}

func (w *vanishingWorker) Stat(name string) (os.FileInfo, error) {
	if !w.alive(name) {
		return nil, os.ErrNotExist
	}
	return w.phpWorker.Stat(name)
}

// An account can start a worker that ends while CSM looks for its script. What
// CSM could not see of that one says nothing about the next worker.
func TestPHPProcessSearchOutlivesTheWorker(t *testing.T) {
	h := newPHPHost(t)
	script := filepath.Join(h.tmp, strings.Repeat("d", 60), "x.php")
	if err := errors.Join(os.WriteFile(script, nil, 0o644), os.Chown(script, phpWorkerUID(), -1)); err != nil {
		t.Fatal(err)
	}
	title := []byte(lsphpTitleOf(script))
	next := func(name string, first *vanishingWorker) *phpScriptRisk {
		t.Helper()
		scripts := newPHPScripts(context.Background(), h.cfg)
		withMockOS(t, first)
		risk := scripts.judge("700", title)
		withMockOS(t, phpWorker{cwd: "/"})
		if again := scripts.judge("700", title); again == nil || again.severity != alert.Critical {
			t.Errorf("%s: the next worker: risk = %+v", name, again)
		}
		return risk
	}
	const most = 100
	reads := 0
	for ; reads < most; reads++ {
		w := &vanishingWorker{phpWorker: phpWorker{cwd: "/"}, reads: reads}
		next(fmt.Sprintf("gone after %d reads", reads), w)
		if w.reads >= 0 {
			break // It lived to the end.
		}
	}
	if reads < 3 || reads == most {
		t.Errorf("a worker is read %d times", reads)
	}
	alive := phpWorker{cwd: "/"}
	next("renamed directory", &vanishingWorker{phpWorker: alive, reads: most, gone: strings.Repeat("d", 60) + "/"})
	// A process can cover a part of the directory with a mount of its own.
	hidden := alive
	hidden.owners = map[string]int{script: phpWorkerUID() + 1}
	if risk := next("other mount", &vanishingWorker{phpWorker: hidden, reads: most, mount: "mnt_id:\t1\n"}); risk != nil {
		t.Errorf("fixture: the first worker sees the script: %+v", risk)
	}
}

// An account chooses how many links a search meets, where they lead and how long
// its titles are. A search must not take longer than its limits say.
func TestPHPProcessSearchLinks(t *testing.T) {
	const links = 2000
	// It is below the temporary directory, so the sites are searched too.
	const title = "lsphp:p/x.php\x00"
	uid := strconv.Itoa(phpWorkerUID())
	for _, inSite := range []bool{false, true} {
		h := newPHPHost(t)
		script := filepath.Join(h.tmp, "x.php")
		if err := errors.Join(os.WriteFile(script, nil, 0o644), os.Chown(script, phpWorkerUID(), -1)); err != nil {
			t.Fatal(err)
		}
		top, budget := h.tmp, uid+" "+h.tmp
		if inSite {
			top, budget = h.site, uid
		}
		// Every start of a title that ends in a slash is nearly the end of
		// every link.
		deep := top + strings.Repeat("/a", 1800)
		first := filepath.Join(deep, "9999b")
		if err := errors.Join(os.MkdirAll(deep, 0o755), os.Symlink("nothing", first), os.Lchown(first, phpWorkerUID(), -1)); err != nil {
			t.Fatal(err)
		}
		for i := range links {
			if err := os.Link(first, filepath.Join(deep, fmt.Sprintf("%04db", i))); err != nil {
				t.Fatal(err)
			}
		}
		crowd := phpCrowd{phpWorker: phpWorker{cwd: "/"}, cmdlines: []string{title}}
		for i := range 50 {
			crowd.cmdlines = append(crowd.cmdlines, "lsphp:"+strings.Repeat("a/", 1990)+strconv.Itoa(i)+"\x00")
		}
		withMockOS(t, crowd)
		scripts := newPHPScripts(context.Background(), h.cfg)
		scripts.judge("700", []byte(title))
		if left := scripts.budgets[budget].left; left > 0 {
			t.Errorf("in site %v: %d links and %d long titles leave %d bytes", inSite, links, len(crowd.cmdlines), left)
		}
	}
}

// linkCounter counts how often a link is followed.
type linkCounter struct {
	phpWorker
	links map[string]bool // By name.
	count *int
}

func (c linkCounter) follows(name string, last bool) {
	parts := strings.Split(name, "/")
	if !last {
		parts = parts[:len(parts)-1]
	}
	if slices.ContainsFunc(parts, func(part string) bool { return c.links[part] }) {
		*c.count++
	}
}

func (c linkCounter) Lstat(name string) (os.FileInfo, error) {
	c.follows(name, false)
	return c.phpWorker.Lstat(name)
}

func (c linkCounter) Stat(name string) (os.FileInfo, error) {
	c.follows(name, true)
	return c.phpWorker.Stat(name)
}

// The kernel can need a millisecond to follow one link of an account. Without
// following all of them, no site or temporary directory counts as searched.
func TestPHPProcessSearchFollowsFewLinks(t *testing.T) {
	const links = 3 * lsphpSearchLinks
	long := strings.Repeat("d", 60)
	for _, tc := range []struct {
		name     string
		inSite   bool
		links    int
		script   string // Below the temporary directory, when there is one.
		title    string // Can be a file behind each link when it starts with "l/".
		severity alert.Severity
	}{
		{"few links in a site", true, 10, long + "/x.php", "d/x.php", alert.Critical},
		{"links in a site", true, links, long + "/x.php", "d/x.php", alert.High},
		{"directories behind links in a site", true, links, "l/x.php", "l/x.php", alert.High},
		{"directories behind links in a temporary directory", false, links, "", "l/x.php", alert.High},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newPHPHost(t)
			top := h.tmp
			if tc.inSite {
				top = h.site
			}
			if tc.script != "" {
				script := filepath.Join(h.tmp, tc.script)
				if err := errors.Join(os.MkdirAll(filepath.Dir(script), 0o755), os.WriteFile(script, nil, 0o644), os.Chown(script, phpWorkerUID(), -1)); err != nil {
					t.Fatal(err)
				}
			}
			first := filepath.Join(top, "0l")
			if err := errors.Join(os.Symlink("nothing", first), os.Lchown(first, phpWorkerUID(), -1)); err != nil {
				t.Fatal(err)
			}
			c := linkCounter{phpWorker: phpWorker{cwd: "/"}, links: map[string]bool{"0l": true}, count: new(int)}
			for i := 1; i < tc.links; i++ {
				name := strconv.Itoa(i) + "l"
				c.links[name] = true
				if err := os.Link(first, filepath.Join(top, name)); err != nil {
					t.Fatal(err)
				}
			}
			withMockOS(t, c)
			risk := newPHPScripts(context.Background(), h.cfg).judge("700", []byte("lsphp:"+tc.title+"\x00"))
			if risk == nil || risk.severity != tc.severity {
				t.Errorf("risk = %+v, want %v", risk, tc.severity)
			}
			if want := min(tc.links, lsphpSearchLinks); *c.count != want {
				t.Errorf("followed %d of %d links, want %d", *c.count, tc.links, want)
			}
		})
	}
}

// phpCrowd shows a worker for each command line, from PID 700 on.
type phpCrowd struct {
	phpWorker
	cmdlines []string
}

func (c phpCrowd) ReadDir(name string) ([]os.DirEntry, error) {
	if name != "/proc" {
		return c.phpWorker.ReadDir(name)
	}
	var pids []string
	for i := range c.cmdlines {
		pids = append(pids, strconv.Itoa(700+i))
	}
	return procDir(pids...)(name)
}

// as returns the worker a /proc path is about, and the path for that worker.
func (c phpCrowd) as(name string) (phpWorker, string) {
	w := c.phpWorker
	if rest, ok := strings.CutPrefix(name, "/proc/7"); ok {
		pid, file, _ := strings.Cut(rest, "/")
		i, _ := strconv.Atoi(pid)
		w.cmdline = c.cmdlines[i]
		return w, "/proc/700/" + file
	}
	return w, name
}

func (c phpCrowd) ReadFile(name string) ([]byte, error) {
	w, name := c.as(name)
	return w.ReadFile(name)
}
func (c phpCrowd) Readlink(name string) (string, error) {
	w, name := c.as(name)
	return w.Readlink(name)
}
func (c phpCrowd) Open(name string) (*os.File, error) {
	w, name := c.as(name)
	return w.Open(name)
}
func (c phpCrowd) Lstat(name string) (os.FileInfo, error) {
	w, name := c.as(name)
	return w.Lstat(name)
}
func (c phpCrowd) Stat(name string) (os.FileInfo, error) {
	w, name := c.as(name)
	return w.Stat(name)
}

// More titles must not use up what a search can read. When it cannot read
// everything, a script that no site has is still worth a review.
func TestPHPProcessSearchBudget(t *testing.T) {
	h := newPHPHost(t)
	put := func(path string) string {
		t.Helper()
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, nil, 0o644), os.Chown(path, phpWorkerUID(), -1)); err != nil {
			t.Fatal(err)
		}
		return path
	}
	long := strings.Repeat("d", 60)
	planted := lsphpTitleOf(put(filepath.Join(h.tmp, long, "planted.php")))
	// The site script has moved away from its directory, so its title is cut.
	inSite := lsphpTitleOf(put(filepath.Join(h.site, long, "front/index.php")))
	missing := lsphpTitleOf(filepath.Join(h.site, long, "front/gone.php"))
	for _, dir := range []string{h.tmp, h.site} {
		deep := filepath.Join(dir, strings.Repeat("/"+strings.Repeat("s", 200), 15))
		for i := range 300 {
			put(filepath.Join(deep, strconv.Itoa(i)))
		}
	}
	const decoys = 40 // Each search of its own would read about 1 MB.
	crowd := phpCrowd{phpWorker: phpWorker{cwd: "/"}}
	for i := range decoys {
		crowd.cmdlines = append(crowd.cmdlines,
			fmt.Sprintf("lsphp:%s/decoy%d.php\x00", long[:30], i),
			fmt.Sprintf("lsphp:/srv/a.php\x00/tmp/decoy%d.php\x00", i))
	}
	crowd.cmdlines = append(crowd.cmdlines, inSite, planted)
	withMockOS(t, crowd)
	ctx, collector := withIncompleteCheckCollector(context.Background())
	severities := make(map[int]alert.Severity)
	for _, f := range CheckPHPProcesses(ctx, h.cfg, nil) {
		severities[f.PID-700] = f.Severity
	}
	last := len(crowd.cmdlines) - 1
	if got, ok := severities[last]; !ok || got != alert.Critical || collector.hasFailed("php_processes") {
		t.Errorf("behind %d decoys: severity = %v, found = %v, incomplete = %v", last-1, got, ok, collector.hasFailed("php_processes"))
	}
	if got, ok := severities[last-1]; ok {
		t.Errorf("site script: severity = %v", got)
	}

	// Without room for the temporary directory, which the account filled
	// itself. The site script can be there to hide another one.
	for _, title := range []string{planted, missing, inSite} {
		ctx, collector := withIncompleteCheckCollector(context.Background())
		scripts := newPHPScripts(ctx, h.cfg)
		scripts.budgets[strconv.Itoa(phpWorkerUID())+" "+h.tmp] = &phpBudget{left: 10, own: lsphpSearchBytes - 10, links: lsphpSearchLinks}
		risk := scripts.judge("700", []byte(title))
		if risk == nil || !collector.hasFailed("php_processes") {
			t.Errorf("%q: risk = %+v, incomplete = %v", title, risk, collector.hasFailed("php_processes"))
		} else if risk.severity != alert.High || risk.place != h.tmp+"/" || risk.path != "" {
			t.Errorf("%q: risk = %+v", title, risk)
		}
		// A scan that is stopped has not looked at the sites either.
		stopped, cancel := context.WithCancel(ctx)
		cancel()
		if risk := newPHPScripts(stopped, h.cfg).judge("700", []byte(title)); risk != nil {
			t.Errorf("%q: stopped scan: risk = %+v", title, risk)
		}
	}
}

// Everybody can fill a shared temporary directory or remove a part of it during
// a search. A worker is only reported for an unfinished search when its own
// account filled the directory, and then even when a site has such a script.
func TestPHPProcessBlamesWhoFilledTheDirectory(t *testing.T) {
	const names = 600
	owner := phpWorkerUID() // Of every file here. Other workers see files of another account.
	put := func(t *testing.T, path string) {
		t.Helper()
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, nil, 0o644), os.Chown(path, owner, -1)); err != nil {
			t.Fatal(err)
		}
	}
	long := strings.Repeat("d", 60)
	sessionName := func(i int) string { return fmt.Sprintf("sess_%026d", i) }
	flat := func(t *testing.T, h phpHost) {
		for i := range names {
			put(t, filepath.Join(h.tmp, sessionName(i)))
		}
	}
	for _, tc := range []struct {
		name  string
		uid   int
		title string
		room  int // How many times what the names in the directory need.
		fill  func(*testing.T, phpHost)
		gone  string
		mine  bool // The names in the directory are of this worker.
		want  bool
		whole bool // The search is complete.
	}{
		{name: "own files", uid: owner, title: "d/x.php", fill: flat, want: true},
		{name: "own files, script in a site", uid: owner, title: "app/x.php", fill: flat, want: true},
		{name: "own files, script in a site with a visible name", uid: owner, title: "public_html/app/x.php", fill: flat, want: true},
		{name: "own files, room for all", uid: owner, title: "app/x.php", room: 100, fill: flat, whole: true},
		{name: "own files in a shared directory", uid: owner + 1, title: "app/x.php", fill: flat, mine: true, want: true},
		{name: "files of another account", uid: owner + 1, title: "d/x.php", fill: flat},
		{name: "files of another account, script in a site", uid: owner + 1, title: "app/x.php", fill: flat},
		{name: "own directory with a path that is too long", uid: owner, title: "d/x.php", room: 100, fill: func(t *testing.T, h phpHost) {
			deepDirectory(t, h.tmp)
		}, want: true},
		{name: "directory of another account with a path that is too long", uid: owner + 1, title: "d/x.php", room: 100, fill: func(t *testing.T, h phpHost) {
			deepDirectory(t, h.tmp)
		}},
		{name: "removed directory", uid: owner, title: "d/x.php", room: 100, fill: flat, gone: long + "/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newPHPHost(t)
			put(t, filepath.Join(h.site, "app/x.php"))
			tc.fill(t, h)
			w := phpWorker{cwd: "/", uid: tc.uid, owners: map[string]int{h.site: tc.uid}}
			if tc.mine {
				for i := range names {
					w.owners[filepath.Join(h.tmp, sessionName(i))] = tc.uid
				}
			}
			withMockOS(t, &vanishingWorker{phpWorker: w, reads: 1 << 20, gone: tc.gone})
			ctx, collector := withIncompleteCheckCollector(context.Background())
			scripts := newPHPScripts(ctx, h.cfg)
			scripts.budgets[strconv.Itoa(tc.uid)+" "+h.tmp] = &phpBudget{left: max(1, tc.room) * names * 64, links: lsphpSearchLinks}
			risk := scripts.judge("700", []byte("lsphp:"+tc.title+"\x00"))
			if (risk != nil) != tc.want || risk != nil && (risk.severity != alert.High || risk.place != h.tmp+"/" || risk.path != "") {
				t.Errorf("risk = %+v, want a review of the directory: %v", risk, tc.want)
			}
			if collector.hasFailed("php_processes") == tc.whole {
				t.Errorf("complete = %v, want %v", !tc.whole, tc.whole)
			}
			// The next title finds the directory in the same state.
			if risk := scripts.judge("700", []byte("lsphp:"+tc.title+"5\x00")); tc.gone == "" && (risk != nil) != tc.want {
				t.Errorf("next title: risk = %+v", risk)
			}
		})
	}
}

// deepDirectory makes a directory whose path is longer than the kernel takes.
func deepDirectory(t *testing.T, dir string) {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	name := strings.Repeat("s", 200)
	for range 25 {
		if err = errors.Join(root.Mkdir(name, 0o755), root.Lchown(name, phpWorkerUID(), -1)); err != nil {
			t.Fatal(err)
		}
		below, err := root.OpenRoot(name)
		if err != nil {
			t.Fatal(err)
		}
		_ = root.Close()
		root = below
	}
	_ = root.Close()
}

// A site can hold a copy of the path that a title shows. That must not hide
// what the title says itself.
func TestPHPProcessTitleShowsSharedMemory(t *testing.T) {
	h := newPHPHost(t)
	quarantineExtraRoots = append(quarantineExtraRoots, "/dev/shm")
	script := "/dev/shm/" + strings.Repeat("z", 31) + ".php"
	short := script[:20] + ".php"
	copied := filepath.Join(h.site, script)
	if err := errors.Join(os.MkdirAll(filepath.Dir(copied), 0o755), os.WriteFile(copied, nil, 0o644), os.WriteFile(filepath.Join(h.site, short), nil, 0o644)); err != nil {
		t.Fatal(err)
	}
	const setting = "LSAPI_MAX_CMD_SCRIPT_PATH_LEN=100\x00"
	for _, tc := range []struct {
		name, cmdline, cwd, environ string
		severity                    alert.Severity
	}{
		{"whole title", "lsphp:/dev/shm/z.php\x00", "/", "", alert.Critical},
		{"title of the longest length", lsphpTitleOf(script), "/", "", alert.High},
		{"title of the longest length, in the copy", lsphpTitleOf(script), filepath.Dir(copied), "", alert.High},
		{"other length set", "lsphp:" + short + "\x00", "/", setting, alert.High},
		{"command line", "lsphp\x00" + script + "\x00", "/", "", alert.Critical},
		{"command line, in the site", "lsphp\x00" + copied + "\x00", "/", "", alert.High},
		{"command line, in the home", "lsphp\x00" + filepath.Join(h.home, script) + "\x00", "/", "", alert.Critical},
	} {
		severity, stopped := phpOutcome(t, h, phpWorker{cmdline: tc.cmdline, cwd: tc.cwd, environ: tc.environ, argSize: 200})
		if severity != int(tc.severity) || stopped != (tc.severity == alert.Critical) {
			t.Errorf("%s: severity = %d, stopped = %v, want %d", tc.name, severity, stopped, tc.severity)
		}
	}
}

// Sites come from the domain map of the panel or from discovery, too.
func TestPHPProcessFindsTheSite(t *testing.T) {
	for _, panel := range []platform.Panel{platform.PanelCPanel, platform.PanelNone} {
		t.Run(string(panel), func(t *testing.T) {
			h := newPHPHost(t)
			site := h.site
			if panel == platform.PanelCPanel {
				site = filepath.Join(h.home, "tmp/shop")
				domains := filepath.Join(t.TempDir(), "domains")
				if err := errors.Join(os.MkdirAll(site, 0o755), os.WriteFile(domains, []byte("shop.example.com: alice==root==addon==example.com=="+site+"==192.0.2.10:80==\n"), 0o600)); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(SetUserdataDomainsPathForTest(domains))
			} else {
				withInventoryPanel(t, panel)
			}
			for script, want := range map[string]bool{
				filepath.Join(site, "tmp/x.php"):   false,
				filepath.Join(h.home, "tmp/x.php"): true,
			} {
				severity, stopped := phpOutcome(t, h, phpWorker{cmdline: "lsphp\x00" + script + "\x00"})
				if (severity == int(alert.Critical)) != want || stopped != want || severity == -1 {
					t.Errorf("%s: severity = %d, stopped = %v, want stopped %v", script, severity, stopped, want)
				}
			}
		})
	}
}

// Without the full list of sites, a tmp directory can belong to one of them.
func TestPHPProcessUnknownSites(t *testing.T) {
	h := newPHPHost(t)
	h.cfg.AccountRoots = []string{filepath.Join(h.home, "public_[html")}
	for script, want := range map[string]bool{
		filepath.Join(h.home, "tmp/x.php"): false,
		filepath.Join(h.tmp, "x.php"):      true,
	} {
		severity, stopped := phpOutcome(t, h, phpWorker{cmdline: "lsphp\x00" + script + "\x00"})
		if severity == -1 || (severity == int(alert.Critical)) != want || stopped != want {
			t.Errorf("%s: severity = %d, stopped = %v, want stopped %v", script, severity, stopped, want)
		}
	}
}

// A cage gives the process its own root, and the kernel names the working
// directory from the root of the host.
func TestPHPProcessInACage(t *testing.T) {
	h := newPHPHost(t)
	cage := filepath.Join(filepath.Dir(filepath.Dir(h.home)), "cage")
	for dir, want := range map[string]bool{
		filepath.Join(h.tmp, strings.Repeat("d", 60)):         true,
		filepath.Join(h.site, strings.Repeat("d", 60), "tmp"): false,
	} {
		script := dir + "/caged.php"
		if err := errors.Join(
			os.MkdirAll(cage+dir, 0o755), os.WriteFile(cage+script, nil, 0o644), os.Chown(cage+script, phpWorkerUID(), -1),
		); err != nil {
			t.Fatal(err)
		}
		severity, stopped := phpOutcome(t, h, phpWorker{cmdline: lsphpTitleOf(script), cwd: cage + dir, root: cage})
		if severity == -1 || (severity == int(alert.Critical)) != want || stopped != want {
			t.Errorf("%s: severity = %d, stopped = %v, want stopped %v", script, severity, stopped, want)
		}
	}
}

func TestPHPProcessNamesTheResolvedScript(t *testing.T) {
	h := newPHPHost(t)
	link := filepath.Join(h.site, "ok.php")
	target := filepath.Join(h.tmp, "evil.php")
	if err := errors.Join(os.WriteFile(target, nil, 0o644), os.Symlink(target, link)); err != nil {
		t.Fatal(err)
	}
	withMockOS(t, phpWorker{cmdline: "lsphp\x00" + link + "\x00"})
	findings := CheckPHPProcesses(context.Background(), h.cfg, nil)
	if len(findings) != 1 || !strings.Contains(findings[0].Details, "\nScript: "+target) {
		t.Fatalf("findings = %+v", findings)
	}
}

// Only cPanel tells CSM every site. On the other panels a tmp or .config
// directory can belong to a site that nobody listed.
func TestPHPProcessOnPanelsWithoutASiteList(t *testing.T) {
	for _, panel := range []platform.Panel{platform.PanelPlesk, platform.PanelDA} {
		for _, listed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s listed=%v", panel, listed), func(t *testing.T) {
				h := newPHPHost(t)
				withInventoryPanel(t, panel)
				if !listed {
					h.cfg.AccountRoots = nil
				}
				site := filepath.Join(h.home, "domains/example.com/public_html")
				for script, want := range map[string]alert.Severity{
					filepath.Join(site, "tmp/task.php"):                  alert.High,
					filepath.Join(site, ".config/task.php"):              alert.High,
					filepath.Join(h.tmp, "x.php"):                        alert.Critical,
					filepath.Join(site, "wp-content/uploads/2026/x.php"): alert.Critical,
				} {
					severity, stopped := phpOutcome(t, h, phpWorker{cmdline: "lsphp\x00" + script + "\x00"})
					if severity != int(want) || stopped != (want == alert.Critical) {
						t.Errorf("%s: severity = %d, stopped = %v, want %d", script, severity, stopped, want)
					}
				}
			})
		}
	}
}

// sharedHost shows the directory of as at path, like a bind mount, and home
// as the directory of another user.
type sharedHost struct {
	phpWorker
	path, as, home string
}

func (h sharedHost) Stat(name string) (os.FileInfo, error) {
	if name == h.path {
		name = h.as
	}
	info, err := h.phpWorker.Stat(name)
	if err != nil || name != h.home {
		return info, err
	}
	st := *info.Sys().(*syscall.Stat_t)
	st.Uid++
	return otherOwner{info, &st}, nil
}

type otherOwner struct {
	os.FileInfo
	st *syscall.Stat_t
}

func (o otherOwner) Sys() any { return o.st }

// An account chooses what stands at its document root. A link there must not
// turn a private directory, of this or of another account, into a site.
func TestPHPProcessLinkedDocroot(t *testing.T) {
	h := newPHPHost(t)
	h.cfg.AccountRoots = nil
	base := filepath.Dir(filepath.Dir(h.home))
	bob := filepath.Join(filepath.Dir(h.home), "bob")
	alias, disk := filepath.Join(base, "alias"), filepath.Join(base, "disk/alice")
	hidden := filepath.Join(h.home, ".config/htop/x.php")
	temp := filepath.Join(h.home, "tmp/app/tmp/x.php")
	shm := filepath.Join(h.home, "dev/shm/app/x.php")
	release := filepath.Join(h.home, "releases/3/tmp/x.php")
	moved := filepath.Join(disk, "tmp/x.php")
	for _, dir := range []string{
		filepath.Join(bob, "public_html"), alias, filepath.Join(disk, "tmp"), filepath.Dir(temp), filepath.Dir(shm), filepath.Dir(release),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, home, target, script string
		stopped                    bool
	}{
		{"no link", h.home, "", hidden, true},
		{"own home", h.home, h.home, hidden, true},
		{"own home, relative", h.home, ".", hidden, true},
		{"above the homes", h.home, filepath.Dir(h.home), hidden, true},
		{"root, from another account", bob, "/", hidden, true},
		{"another home", bob, h.home, hidden, true},
		{"release directory of another home", bob, filepath.Join(h.home, "releases/3"), release, true},
		{"the hidden directory", h.home, filepath.Join(h.home, ".config"), hidden, true},
		{"below the hidden directory", h.home, filepath.Join(h.home, ".config/htop"), hidden, true},
		{"below the temp directory", h.home, filepath.Join(h.home, "tmp/app"), temp, true},
		{"below a shm directory", h.home, filepath.Dir(shm), shm, true},
		{"home behind a bind mount", h.home, alias, filepath.Join(alias, ".config/x.php"), true},
		{"release directory", h.home, filepath.Join(h.home, "releases/3"), release, false},
		{"other disk", h.home, disk, moved, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			docroot := filepath.Join(tc.home, "public_html")
			if tc.target != "" {
				if err := errors.Join(os.Rename(docroot, docroot+".old"), os.Symlink(tc.target, docroot)); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := errors.Join(os.Remove(docroot), os.Rename(docroot+".old", docroot)); err != nil {
						t.Fatal(err)
					}
				}()
			}
			// The scan and the signal use the same judge.
			withMockOS(t, sharedHost{phpWorker{}, alias, h.home, bob})
			risk := newPHPScripts(context.Background(), h.cfg).judge("700", []byte("lsphp\x00"+tc.script+"\x00"))
			if risk == nil || (risk.severity == alert.Critical) != tc.stopped {
				t.Errorf("risk = %+v, want stopped %v", risk, tc.stopped)
			}
		})
	}
}

// A link that leads to itself in one account says nothing about the others.
func TestPHPProcessLoopInAnotherAccount(t *testing.T) {
	h := newPHPHost(t)
	bob := filepath.Join(filepath.Dir(h.home), "bob")
	h.cfg.AccountRoots = []string{filepath.Join(filepath.Dir(h.home), "*/domains/*/public_html")}
	if err := errors.Join(os.Mkdir(bob, 0o755), os.Symlink("domains", filepath.Join(bob, "domains"))); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(h.home, ".config/htop/x.php")
	if severity, stopped := phpOutcome(t, h, phpWorker{cmdline: "lsphp\x00" + script + "\x00"}); severity != int(alert.Critical) || !stopped {
		t.Errorf("severity = %d, stopped = %v", severity, stopped)
	}
}

// An account can chain links so that following them takes the scan minutes, or
// so many that the walk gives up. Neither may hide where the script is.
func TestPHPProcessLongLinkChain(t *testing.T) {
	h := newPHPHost(t)
	script := filepath.Join(h.tmp, "x.php")
	if err := errors.Join(os.WriteFile(script, []byte("<?php"), 0o644), os.Chown(script, phpWorkerUID(), -1)); err != nil {
		t.Fatal(err)
	}
	deep := filepath.Join(h.home, strings.Repeat("a/", 100))
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	chain := func(name string, links int, detour string) string {
		target := script
		for i := range links {
			next := filepath.Join(h.site, fmt.Sprintf("%s%d", name, i))
			if err := os.Symlink(target, next); err != nil {
				t.Fatal(err)
			}
			target = h.home + "/" + detour + strings.TrimPrefix(next, h.home+"/")
		}
		return filepath.Join(h.site, fmt.Sprintf("%s%d", name, links-1))
	}
	for _, tc := range []struct {
		name, script string
		want         alert.Severity
	}{
		{"few links", chain("few", 3, ""), alert.Critical},
		{"more links than the walk follows", chain("many", 300, ""), alert.High},
		{"long targets", chain("long", 30, strings.Repeat("a/", 100)+strings.Repeat("../", 100)), alert.High},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := phpWorker{cmdline: "lsphp\x00" + tc.script + "\x00", cwd: "/", uid: phpWorkerUID()}
			w.argSize = len(w.cmdline)
			if got, _ := phpOutcome(t, h, w); got != int(tc.want) {
				t.Errorf("severity = %d, want %d", got, tc.want)
			}
		})
	}
}
