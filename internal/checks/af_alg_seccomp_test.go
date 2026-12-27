package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeFS captures filesystem mutations so tests can assert what was
// written, what was removed, and what directories were created without
// touching the real filesystem.
type fakeFS struct {
	exists  map[string]bool        // path -> present
	written map[string][]byte      // path -> contents written
	mkdirs  map[string]os.FileMode // dir path -> perm at MkdirAll time
	removed []string               // paths passed to Remove
}

func newFakeFS() *fakeFS {
	return &fakeFS{
		exists:  make(map[string]bool),
		written: make(map[string][]byte),
		mkdirs:  make(map[string]os.FileMode),
	}
}

func (f *fakeFS) attachToMockOS() *mockOS {
	return &mockOS{
		stat: func(name string) (os.FileInfo, error) {
			if f.exists[name] {
				return fakeFileInfo{name: filepath.Base(name), size: 1}, nil
			}
			return nil, os.ErrNotExist
		},
		writeFile: func(name string, data []byte, perm os.FileMode) error {
			f.written[name] = append([]byte(nil), data...)
			f.exists[name] = true
			return nil
		},
		mkdirAll: func(path string, perm os.FileMode) error {
			f.mkdirs[path] = perm
			return nil
		},
		remove: func(name string) error {
			if !f.exists[name] {
				return os.ErrNotExist
			}
			delete(f.exists, name)
			f.removed = append(f.removed, name)
			return nil
		},
	}
}

// systemctlMock returns a runAllowNonZero handler that reports unit
// existence based on the given allowlist and counts daemon-reload /
// try-restart invocations the production code emits.
type systemctlMock struct {
	exists           map[string]bool
	daemonReloads    int
	reloadOrRestarts []string
}

func (s *systemctlMock) handler() func(string, ...string) ([]byte, error) {
	// `list-unit-files` (existence check) and `try-restart`. runHandler()
	// below adds `daemon-reload`.
	return func(name string, args ...string) ([]byte, error) {
		if name != "systemctl" {
			return nil, nil
		}
		if len(args) >= 2 && args[0] == "list-unit-files" {
			if s.exists[args[1]] {
				return []byte(args[1] + " enabled\n"), nil
			}
			return nil, nil
		}
		if len(args) >= 2 && args[0] == "try-restart" {
			s.reloadOrRestarts = append(s.reloadOrRestarts, args[1])
			return nil, nil
		}
		return nil, nil
	}
}

func (s *systemctlMock) runHandler() func(string, ...string) ([]byte, error) {
	return func(name string, args ...string) ([]byte, error) {
		if name == "systemctl" && len(args) == 1 && args[0] == "daemon-reload" {
			s.daemonReloads++
			return nil, nil
		}
		return s.handler()(name, args...)
	}
}

func TestApplyAFAlgSeccompDropIns_WritesCorrectContent(t *testing.T) {
	fs := newFakeFS()
	withMockOS(t, fs.attachToMockOS())

	sc := &systemctlMock{exists: map[string]bool{
		"php-fpm.service": true,
		"crond.service":   true,
	}}
	withMockCmd(t, &mockCmd{
		run: sc.runHandler(),
	})

	written, err := ApplyAFAlgSeccompDropIns()
	if err != nil {
		t.Fatalf("ApplyAFAlgSeccompDropIns: %v", err)
	}
	if len(written) != 2 {
		t.Fatalf("wrote drop-ins for %d units, want 2; got %v", len(written), written)
	}
	expectPath := func(unit string) string {
		return filepath.Join("/etc/systemd/system", unit+".d", SeccompDropInBaseName)
	}
	for _, u := range []string{"php-fpm.service", "crond.service"} {
		path := expectPath(u)
		body, ok := fs.written[path]
		if !ok {
			t.Errorf("expected drop-in for %s at %s", u, path)
			continue
		}
		if !strings.Contains(string(body), "RestrictAddressFamilies=~AF_ALG") {
			t.Errorf("drop-in for %s missing the RestrictAddressFamilies directive: %q", u, string(body))
		}
		if !strings.Contains(string(body), "managed by CSM") {
			t.Errorf("drop-in for %s should self-identify as CSM-managed for future operators", u)
		}
	}
	if sc.daemonReloads != 1 {
		t.Errorf("expected exactly one systemctl daemon-reload, got %d", sc.daemonReloads)
	}
	if len(sc.reloadOrRestarts) != 2 {
		t.Errorf("expected try-restart for both units, got %v", sc.reloadOrRestarts)
	}
}

func TestApplyAFAlgSeccompDropIns_SkipsAlreadyCovered(t *testing.T) {
	fs := newFakeFS()
	// Pre-populate the file as if a prior CSM run already wrote it.
	covered := filepath.Join("/etc/systemd/system", "crond.service.d", SeccompDropInBaseName)
	fs.exists[covered] = true
	fs.written[covered] = []byte("(pre-existing)")

	withMockOS(t, fs.attachToMockOS())
	sc := &systemctlMock{exists: map[string]bool{"crond.service": true}}
	withMockCmd(t, &mockCmd{
		run: sc.runHandler(),
	})

	written, err := ApplyAFAlgSeccompDropIns()
	if err != nil {
		t.Fatalf("ApplyAFAlgSeccompDropIns: %v", err)
	}
	if len(written) != 0 {
		t.Errorf("expected no new writes when drop-in already present; got %v", written)
	}
	// Idempotent re-run should not touch systemd.
	if sc.daemonReloads != 0 {
		t.Errorf("idempotent re-run must NOT call daemon-reload; got %d", sc.daemonReloads)
	}
	if len(sc.reloadOrRestarts) != 0 {
		t.Errorf("idempotent re-run must NOT restart units; got %v", sc.reloadOrRestarts)
	}
	// The pre-existing file must NOT have been overwritten.
	if string(fs.written[covered]) != "(pre-existing)" {
		t.Error("idempotent re-run must NOT overwrite an existing drop-in")
	}
}

func TestApplyAFAlgSeccompDropIns_SkipsUnitsNotInstalled(t *testing.T) {
	fs := newFakeFS()
	withMockOS(t, fs.attachToMockOS())
	// No units exist in systemctl's view.
	sc := &systemctlMock{exists: map[string]bool{}}
	withMockCmd(t, &mockCmd{
		run: sc.runHandler(),
	})

	written, err := ApplyAFAlgSeccompDropIns()
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if len(written) != 0 {
		t.Errorf("nothing should have been written when no candidate units exist; got %v", written)
	}
}

func TestRemoveAFAlgSeccompDropIns_RemovesAllAndRestartsUnits(t *testing.T) {
	fs := newFakeFS()
	for _, u := range []string{"php-fpm.service", "crond.service"} {
		fs.exists[filepath.Join("/etc/systemd/system", u+".d", SeccompDropInBaseName)] = true
	}
	withMockOS(t, fs.attachToMockOS())
	sc := &systemctlMock{exists: map[string]bool{
		"php-fpm.service": true,
		"crond.service":   true,
	}}
	withMockCmd(t, &mockCmd{
		run: sc.runHandler(),
	})

	removed, err := RemoveAFAlgSeccompDropIns()
	if err != nil {
		t.Fatalf("RemoveAFAlgSeccompDropIns: %v", err)
	}
	if len(removed) != 2 {
		t.Errorf("expected 2 removed, got %v", removed)
	}
	if sc.daemonReloads != 1 {
		t.Errorf("expected exactly one daemon-reload, got %d", sc.daemonReloads)
	}
	if len(sc.reloadOrRestarts) != 2 {
		t.Errorf("expected restart for each removed unit, got %v", sc.reloadOrRestarts)
	}
}

func TestRemoveAFAlgSeccompDropIns_NoOpWhenNothingPresent(t *testing.T) {
	fs := newFakeFS()
	withMockOS(t, fs.attachToMockOS())
	sc := &systemctlMock{exists: map[string]bool{}}
	withMockCmd(t, &mockCmd{
		run: sc.runHandler(),
	})

	removed, err := RemoveAFAlgSeccompDropIns()
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if len(removed) != 0 {
		t.Errorf("nothing to remove yet got %v", removed)
	}
	if sc.daemonReloads != 0 {
		t.Errorf("must NOT touch systemd when there is nothing to remove")
	}
}

func TestSummarizeAFAlgSeccompCoverage_PartitionsCorrectly(t *testing.T) {
	fs := newFakeFS()
	covered := filepath.Join("/etc/systemd/system", "lshttpd.service.d", SeccompDropInBaseName)
	fs.exists[covered] = true
	withMockOS(t, fs.attachToMockOS())
	sc := &systemctlMock{exists: map[string]bool{
		"lshttpd.service": true,
		"crond.service":   true,
	}}
	withMockCmd(t, &mockCmd{
		run: sc.runHandler(),
	})

	got := SummarizeAFAlgSeccompCoverage()
	wantCovered := []string{"lshttpd.service"}
	wantUncovered := []string{"crond.service"}
	if !sliceEqual(got.Covered, wantCovered) {
		t.Errorf("Covered = %v, want %v", got.Covered, wantCovered)
	}
	if !sliceEqual(got.Uncovered, wantUncovered) {
		t.Errorf("Uncovered = %v, want %v", got.Uncovered, wantUncovered)
	}
	// Every other candidate should be in NotInstalled.
	if len(got.NotInstalled) != len(afAlgSeccompCandidateUnits)-2 {
		t.Errorf("NotInstalled = %d entries, want %d (all candidates minus the two existing)",
			len(got.NotInstalled), len(afAlgSeccompCandidateUnits)-2)
	}
}

func TestApplyAFAlgSeccompDropIns_PropagatesWriteFailure(t *testing.T) {
	withMockOS(t, &mockOS{
		stat: func(name string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		mkdirAll: func(path string, perm os.FileMode) error {
			return errors.New("readonly filesystem")
		},
	})
	withMockCmd(t, &mockCmd{
		run: (&systemctlMock{exists: map[string]bool{"php-fpm.service": true}}).handler(),
	})

	_, err := ApplyAFAlgSeccompDropIns()
	if err == nil {
		t.Fatal("expected write failure to propagate")
	}
	if !strings.Contains(err.Error(), "php-fpm.service") {
		t.Errorf("error should name the unit it failed on; got %v", err)
	}
}

func sliceEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// A systemctl call that hangs leaves the running services as they were, so
// neither direction may report success.
func TestAFAlgSeccompDropInsReportSystemctlTimeouts(t *testing.T) {
	prev := cmdTimeout
	cmdTimeout = 200 * time.Millisecond
	t.Cleanup(func() { cmdTimeout = prev })
	for _, tc := range []struct {
		name, hang string
		restarted  string
		remains    bool // the drop-ins were not touched
	}{
		{"unit query", "list-unit-files crond.service", "", true},
		{"daemon-reload", "daemon-reload ", "", false},
		{"one restart", "try-restart crond.service", "exim.service\n", false},
	} {
		for _, remove := range []bool{false, true} {
			if remove && tc.hang == "list-unit-files crond.service" {
				continue // a removal needs no query
			}
			t.Run(fmt.Sprintf("%s/remove=%v", tc.name, remove), func(t *testing.T) {
				bin := t.TempDir()
				log := filepath.Join(bin, "restarted")
				script := `#!/bin/sh
[ "$1 $2" = "` + tc.hang + `" ] && exec sleep 30
case "$1 $2" in
"list-unit-files crond.service"|"list-unit-files exim.service") echo "$2 enabled" ;;
try-restart*) echo "$2" >>'` + log + `' ;;
esac
`
				if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(script), 0o755); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
				fs := newFakeFS()
				withMockOS(t, fs.attachToMockOS())
				change := ApplyAFAlgSeccompDropIns
				if remove {
					change = RemoveAFAlgSeccompDropIns
					fs.exists[seccompDropInPath("crond.service")] = true
					fs.exists[seccompDropInPath("exim.service")] = true
				}
				units, err := change()
				if err == nil || !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("units %v, error = %v, want the timeout", units, err)
				}
				if tc.remains && len(fs.exists) != 0 {
					t.Errorf("drop-ins written before systemd answered: %v", fs.exists)
				}
				if got, _ := os.ReadFile(log); string(got) != tc.restarted {
					t.Errorf("restarted %q, want %q", got, tc.restarted)
				}
			})
		}
	}
}

// fakeSystemctl puts a systemctl with the given case branches first in PATH.
func fakeSystemctl(t *testing.T, branches string) {
	t.Helper()
	bin := t.TempDir()
	script := "#!/bin/sh\ncase \"$*\" in\n" + branches + "\nesac\n"
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// A service that does not come back after its restart is down, so the command
// must say so. systemctl also refuses a masked unit, which is no failure
// unless the unit still runs with the old policy.
func TestAFAlgSeccompDropInsReportFailedRestart(t *testing.T) {
	const loaded, masked = "LoadState=loaded\nActiveState=failed", "LoadState=masked\nActiveState=inactive"
	for _, tc := range []struct {
		name, show string
		want       bool
	}{
		{"start failed", loaded, true},
		{"masked", masked, false},
		{"masked but running", "LoadState=masked\nActiveState=active", true},
		{"not installed", "LoadState=not-found\nActiveState=inactive", false},
		{"no state", "", true},
	} {
		for _, remove := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/remove=%v", tc.name, remove), func(t *testing.T) {
				log := filepath.Join(t.TempDir(), "restarted")
				fakeSystemctl(t, `"list-unit-files crond.service "*|"list-unit-files exim.service "*) echo "$2 enabled" ;;
"try-restart crond.service") exit 1 ;;
try-restart*) echo "$2" >>'`+log+`' ;;
show*crond.service) printf '`+strings.ReplaceAll(tc.show, "\n", `\n`)+`\n' ;;`)
				fs := newFakeFS()
				withMockOS(t, fs.attachToMockOS())
				change := ApplyAFAlgSeccompDropIns
				if remove {
					change = RemoveAFAlgSeccompDropIns
					fs.exists[seccompDropInPath("crond.service")] = true
					fs.exists[seccompDropInPath("exim.service")] = true
				}
				units, err := change()
				if !sliceEqual(units, []string{"crond.service", "exim.service"}) {
					t.Errorf("units = %v", units)
				}
				if tc.want != (err != nil) {
					t.Fatalf("error = %v, want one: %v", err, tc.want)
				}
				if err != nil && (!strings.Contains(err.Error(), "crond.service") || strings.Contains(err.Error(), "exim.service")) {
					t.Errorf("error %q must name only the failed service", err)
				}
				if got, _ := os.ReadFile(log); string(got) != "exim.service\n" {
					t.Errorf("restarted %q, want the other service too", got)
				}
			})
		}
	}
}

// Without an answer from systemd a service without the drop-in may be
// installed and unprotected: the audit must not pass, nor call it absent.
func TestAFAlgSeccompCoverageUnansweredQuery(t *testing.T) {
	prev := cmdTimeout
	cmdTimeout = 200 * time.Millisecond
	t.Cleanup(func() { cmdTimeout = prev })
	builtIn := AFAlgKernelState{BuiltIn: true}
	for _, tc := range []struct {
		name, answers string
		unknown       []string
		status        string
		notChecked    bool
	}{
		{"answered", "", nil, "pass", false},
		{"unanswered", `"list-unit-files crond.service "*) exec sleep 30 ;;`, []string{"crond.service"}, "warn", true},
		{"unanswered, drop-in present", `"list-unit-files exim.service "*) exec sleep 30 ;;`, nil, "pass", false},
		{"unanswered beside an uncovered one", `"list-unit-files crond.service "*) exec sleep 30 ;;
"list-unit-files dovecot.service "*) echo "$2 enabled" ;;`, []string{"crond.service"}, "fail", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeSystemctl(t, tc.answers+"\n"+`"list-unit-files exim.service "*) echo "$2 enabled" ;;`)
			fs := newFakeFS()
			fs.exists[seccompDropInPath("exim.service")] = true
			withMockOS(t, fs.attachToMockOS())
			got := SummarizeAFAlgSeccompCoverage()
			if !sliceEqual(got.Unknown, tc.unknown) || !sliceEqual(got.Covered, []string{"exim.service"}) {
				t.Errorf("coverage = %+v, want unknown %v", got, tc.unknown)
			}
			r := auditAlgifAEADState(builtIn)
			if r.Status != tc.status || r.NotChecked != tc.notChecked {
				t.Errorf("audit = %+v, want %s, not checked %v", r, tc.status, tc.notChecked)
			}
			for _, u := range tc.unknown {
				if !strings.Contains(r.Message, u) {
					t.Errorf("audit message %q does not name %s", r.Message, u)
				}
			}
		})
	}
}
