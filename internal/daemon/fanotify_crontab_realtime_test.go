//go:build linux

package daemon

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// withCronSpoolDir redirects cronSpoolWatchDir for a single test so
// checkCrontab's path-prefix gating accepts files under t.TempDir()
// instead of the real /var/spool/cron.
func withCronSpoolDir(t *testing.T, dir string) {
	t.Helper()
	old := cronSpoolWatchDir
	cronSpoolWatchDir = dir
	t.Cleanup(func() { cronSpoolWatchDir = old })
}

// openRawFd opens path read-only and returns a raw fd, registering an
// explicit unix.Close via t.Cleanup so the test owns the lifetime
// end-to-end. Mirrors how production fanotify event fds are owned: the
// kernel hands the daemon a raw fd and the daemon calls unix.Close
// itself. Skips the os.File path, which (a) registers the fd with the
// runtime poller and (b) installs a GC finalizer that may close the
// underlying fd if the *os.File is found unreachable. Adopted after an
// intermittent EBADF in t.TempDir cleanup on CI job 93822 under -race +
// coverage; the os.File ownership story added moving parts that are
// unnecessary for tests handing fds to syscalling code.
func openRawFd(t *testing.T, path string) int {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("unix.Open(%s): %v", path, err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

// TestCheckCrontab_GsocketDefunctFires is the realtime regression for the
// 2026-03-24 production attack: a write to /var/spool/cron/<user> carrying
// the defunct-kernel template must surface a Critical suspicious_crontab
// alert without any polled scan having to run.
func TestCheckCrontab_GsocketDefunctFires(t *testing.T) {
	dir := t.TempDir()
	withCronSpoolDir(t, dir)

	target := filepath.Join(dir, "victim1")
	payload, err := os.ReadFile(filepath.Join("..", "checks", "testdata", "crontabs",
		"gsocket_defunct_kernel_01.crontab"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if writeErr := os.WriteFile(target, payload, 0600); writeErr != nil {
		t.Fatalf("stage crontab: %v", writeErr)
	}
	fd := openRawFd(t, target)

	ch := make(chan alert.Finding, 4)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch}
	fm.checkCrontab(fd, target, "test")

	select {
	case got := <-ch:
		if got.Check != "suspicious_crontab" {
			t.Errorf("Check = %q, want suspicious_crontab", got.Check)
		}
		if got.Severity != alert.Critical {
			t.Errorf("Severity = %v, want Critical", got.Severity)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("expected suspicious_crontab alert, none arrived")
	}
}

// TestCheckCrontab_Base64WrappedFires asserts the deep matcher path is
// wired in: a crontab whose markers only appear after one base64 decode
// must still trip the realtime alert.
func TestCheckCrontab_Base64WrappedFires(t *testing.T) {
	dir := t.TempDir()
	withCronSpoolDir(t, dir)

	target := filepath.Join(dir, "victim2")
	payload, err := os.ReadFile(filepath.Join("..", "checks", "testdata", "crontabs",
		"gsocket_b64_wrapped.crontab"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if writeErr := os.WriteFile(target, payload, 0600); writeErr != nil {
		t.Fatalf("stage: %v", writeErr)
	}
	fd := openRawFd(t, target)

	ch := make(chan alert.Finding, 4)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch}
	fm.checkCrontab(fd, target, "test")

	select {
	case got := <-ch:
		if got.Check != "suspicious_crontab" {
			t.Errorf("Check = %q, want suspicious_crontab", got.Check)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("expected suspicious_crontab alert from base64-wrapped variant, none arrived")
	}
}

func TestCheckCrontabUsesActiveConfigBlobCap(t *testing.T) {
	prev := config.Active()
	config.SetActive(nil)
	t.Cleanup(func() { config.SetActive(prev) })

	dir := t.TempDir()
	withCronSpoolDir(t, dir)

	body := strings.Repeat("padding\n", 2500) + "base64 -d|bash"
	encoded := base64.StdEncoding.EncodeToString([]byte(body))
	if len(encoded) <= 16384 || len(encoded) > 32768 {
		t.Fatalf("encoded length %d must sit between default and configured caps", len(encoded))
	}

	target := filepath.Join(dir, "victim3")
	payload := []byte("* * * * * echo " + encoded + "\n")
	if err := os.WriteFile(target, payload, 0600); err != nil {
		t.Fatalf("stage: %v", err)
	}
	fd := openRawFd(t, target)

	active := &config.Config{}
	active.Thresholds.CrontabBase64BlobMaxBytes = 32768
	config.SetActive(active)

	ch := make(chan alert.Finding, 4)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch}
	fm.checkCrontab(fd, target, "test")

	select {
	case got := <-ch:
		if got.Check != "suspicious_crontab" {
			t.Errorf("Check = %q, want suspicious_crontab", got.Check)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("expected suspicious_crontab alert using active crontab cap, none arrived")
	}
}

// TestCheckCrontab_BenignSilent ensures a normal user crontab does not
// emit a finding. False positives here would alarm the operator on every
// legitimate `crontab -e` save.
func TestCheckCrontab_BenignSilent(t *testing.T) {
	dir := t.TempDir()
	withCronSpoolDir(t, dir)

	target := filepath.Join(dir, "alice")
	benign := []byte("# regular schedule\n*/5 * * * * /usr/bin/php /home/alice/cron.php >/dev/null\n")
	if err := os.WriteFile(target, benign, 0600); err != nil {
		t.Fatalf("stage: %v", err)
	}
	fd := openRawFd(t, target)

	ch := make(chan alert.Finding, 4)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch}
	fm.checkCrontab(fd, target, "test")

	select {
	case got := <-ch:
		t.Errorf("benign crontab produced unexpected alert: %+v", got)
	case <-time.After(100 * time.Millisecond):
		// expected: no alert
	}
}

// TestCheckCrontab_RootSkipped defers root-crontab handling to the polled
// CheckCrontabs (which baseline-hashes root). Realtime would double-fire
// otherwise; worse, the polled path is the one the operator expects to
// drive root-crontab review through.
func TestCheckCrontab_RootSkipped(t *testing.T) {
	dir := t.TempDir()
	withCronSpoolDir(t, dir)

	target := filepath.Join(dir, "root")
	bad := []byte("0 * * * * /tmp/x defunct-kernel\n")
	if err := os.WriteFile(target, bad, 0600); err != nil {
		t.Fatalf("stage: %v", err)
	}
	fd := openRawFd(t, target)

	ch := make(chan alert.Finding, 4)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch}
	fm.checkCrontab(fd, target, "test")

	select {
	case got := <-ch:
		t.Errorf("root crontab should be skipped by realtime path, got alert: %+v", got)
	case <-time.After(100 * time.Millisecond):
		// expected: no alert
	}
}

func TestCheckCrontabReadBoundary(t *testing.T) {
	dir := t.TempDir()
	withCronSpoolDir(t, dir)
	path := filepath.Join(dir, "alice")
	ch := make(chan alert.Finding, 4)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch}
	check := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		fm.checkCrontab(openRawFd(t, path), path, "test")
	}
	comment := "#" + strings.Repeat(" ", 65534) + "\n"
	check(comment)
	if len(ch) != 0 {
		t.Fatal("complete benign crontab raised an alert")
	}
	check(comment + "\n")
	// A size warning must not suppress a later match on the same path.
	check("defunct-kernel\n" + comment)
	if len(ch) != 2 {
		t.Fatalf("got %d alerts, want a size warning and a match", len(ch))
	}
	for _, want := range []alert.Severity{alert.High, alert.Critical} {
		if got := <-ch; got.Check != "suspicious_crontab" || got.FilePath != path || got.Severity != want {
			t.Fatalf("unexpected crontab alert: %+v", got)
		}
	}
}
