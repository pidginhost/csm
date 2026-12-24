//go:build linux

package checks

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

func replaceWatchLink(t *testing.T, path, target string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func TestRootWatchTransitions(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	root := t.TempDir()
	watchBelow(t, root)
	unit := filepath.Join(root, "etc/systemd/system/job.service")
	link := filepath.Join(filepath.Dir(unit), "multi-user.target.wants/job.service")
	putFile(t, unit, "same")
	replaceWatchLink(t, link, "../job.service")
	st := newTestStore(t)
	poll := func() []alert.Finding { return CheckSensitiveFiles(context.Background(), nil, st) }
	if got := poll(); len(got) != 0 {
		t.Fatal(got)
	}
	seen, _ := snapshotOf(nil, "/")
	check := func(step, want string) {
		t.Helper()
		cur, content := snapshotOf(seen, "/")
		for backend, got := range map[string][]alert.Finding{"poll": poll(), "refresh": DiffSensitiveWatchset(seen, cur, content, nil)} {
			if want == "" && len(got) == 0 {
				continue
			}
			if len(got) != 1 || got[0].FilePath != want || got[0].Severity != alert.High {
				t.Errorf("%s %s got %+v, want %q", step, backend, got, want)
			}
		}
		seen = cur
	}
	if err := os.Chmod(unit, 0600); err != nil {
		t.Fatal(err)
	}
	check("chmod", unit)
	replaceWatchLink(t, link, unit)
	check("retarget", link)
	if err := os.Remove(unit); err != nil {
		t.Fatal(err)
	}
	check("absent", "")
	putFile(t, unit, "same")
	check("back", unit)
	replaceWatchLink(t, link, "/dev/null")
	check("mask", link)
	check("still masked", "")
	for _, name := range []string{"a", "b"} {
		target := filepath.Join(root, "vendor", name)
		putFile(t, target, "same")
		replaceWatchLink(t, link, target)
		check("vendor "+name, link)
	}
}

func TestRootWatchLinkChain(t *testing.T) {
	for _, dir := range []bool{false, true} {
		t.Run(map[bool]string{true: "directory", false: "file"}[dir], func(t *testing.T) {
			disableSensitiveProvenanceForTest(t)
			root := t.TempDir()
			watchBelow(t, root)
			st := newTestStore(t)
			link := filepath.Join(root, "etc/systemd/system/x.service")
			a, b := filepath.Join(root, "a/x.service"), filepath.Join(root, "b/x.service")
			putFile(t, a, "same")
			putFile(t, b, "same")
			hop := filepath.Join(root, "hop")
			dest := hop
			if dir {
				dest = filepath.Join(hop, "x.service")
				a, b = filepath.Dir(a), filepath.Dir(b)
			}
			replaceWatchLink(t, link, dest)
			replaceWatchLink(t, hop, a)
			prev, _ := snapshotOf(nil, "/")
			CheckSensitiveFiles(context.Background(), nil, st)
			replaceWatchLink(t, hop, b)
			cur, contents := snapshotOf(prev, "/")
			for backend, got := range map[string][]alert.Finding{"refresh": DiffSensitiveWatchset(prev, cur, contents, nil), "poll": CheckSensitiveFiles(context.Background(), nil, st)} {
				if len(got) != 1 || got[0].FilePath != link {
					t.Errorf("%s: got %+v, want one retarget", backend, got)
				}
			}
		})
	}
}

func TestRootWatchDowngrade(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	root := t.TempDir()
	watchBelow(t, root)
	st := newTestStore(t)
	old := filepath.Join(root, "etc/cron.daily/job")
	putFile(t, old, "old")
	unit := filepath.Join(root, "etc/systemd/system/x.service")
	putFile(t, unit, "one")
	CheckSensitiveFiles(context.Background(), nil, st)
	if raw, _ := st.GetRaw("_sensitive_file_hash:" + old); raw != hashBytes([]byte("old")) {
		t.Fatal("old reference changed format")
	}
	st.SetRaw(sensitiveFileBaselineKey, "1")
	putFile(t, unit, "two")
	putFile(t, filepath.Join(root, "etc/profile.d/x.sh"), "new")
	if got := CheckSensitiveFiles(context.Background(), nil, st); len(got) != 2 {
		t.Fatalf("after downgrade got %+v, want changed and new file", got)
	}
}

func TestRootWatchOversized(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	root := t.TempDir()
	watchBelow(t, root)
	st := newTestStore(t)
	unit := filepath.Join(root, "etc/systemd/system/x.service")
	link := filepath.Join(filepath.Dir(unit), "default.target.wants/x.service")
	putFile(t, unit, "old")
	replaceWatchLink(t, link, "../x.service")
	poll := func() []alert.Finding { return CheckSensitiveFiles(context.Background(), nil, st) }
	poll()
	before, _ := snapshotOf(nil, "/")
	if err := os.Truncate(unit, accountFileMaxBytes+1); err != nil {
		t.Fatal(err)
	}
	after, contents := snapshotOf(before, "/")
	requireOversizedFinding(t, DiffSensitiveWatchset(before, after, contents, nil), "sensitive_file_modified", unit)
	if got := poll(); len(got) != 1 {
		t.Errorf("want one size finding, got %v", got)
	} else {
		requireOversizedFinding(t, got, "sensitive_file_modified", unit)
	}
	if got := poll(); len(got) != 0 {
		t.Errorf("repeated %+v", got)
	}
	putFile(t, unit, "old")
	if got := poll(); len(got) != 1 || got[0].FilePath != unit {
		t.Errorf("size recovery: %v", got)
	}
}

func TestRootWatchClassAndSuppression(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	for _, path := range []string{"/etc/systemd/system/cron.d/job", "/etc/systemd/system/sudoers.d/job", "/etc/systemd/system/etc/passwd"} {
		if got := classifySensitive(path); got != "systemd" {
			t.Errorf("%s classified %q", path, got)
		}
	}
	for _, path := range []string{"/etc/pam.d/" + SeccompDropInBaseName, "/etc/systemd/system/other.service.d/" + SeccompDropInBaseName} {
		if _, ok := EvaluateSensitiveFileWriteSnapshot(path, 0, 1, "sh", []byte(seccompDropInContent), true); !ok {
			t.Errorf("ignored %s", path)
		}
	}
}

func TestRootWatchLiveWriteToManagedDropIn(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	path := seccompDropInPath("nginx.service")
	for _, uid := range []uint32{0, 1000} {
		f, ok := EvaluateSensitiveFileWriteSnapshot(path, uid, 42, "writer", []byte(seccompDropInContent), true)
		if !ok || f.FilePath != path || uid != 0 && f.Severity != alert.Critical {
			t.Errorf("uid %d: restored drop-in lost its live finding: %+v", uid, f)
		}
	}
}

func TestRootWatchDeliveryAndReversion(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	root := t.TempDir()
	watchBelow(t, root)
	st := newTestStore(t)
	path := filepath.Join(root, "etc/ld.so.preload")
	putFile(t, path, "initial")
	var got []alert.Finding
	poll := func(accept bool) {
		PollSensitiveFiles(nil, st, func(f alert.Finding) bool { got = append(got, f); return accept })
	}
	poll(true)
	putFile(t, path, "next")
	poll(false)
	poll(true)
	poll(true)
	putFile(t, path, "initial")
	poll(true)
	putFile(t, path, "next")
	poll(true)
	if len(got) != 4 || got[1].Key() == got[2].Key() || got[1].Key() == got[3].Key() {
		t.Fatalf("expected a retry and distinct change events, got %+v", got)
	}
}

func TestRootWatchRelativeAuditLinks(t *testing.T) {
	for _, call := range []string{"SYSCALL=symlink", "arch=c000003e syscall=88", "SYSCALL=symlinkat a1=ffffff9c", "arch=c000003e syscall=266 a1=ffffff9c", "arch=c00000b7 syscall=36 a1=ffffff9c"} {
		if _, ok := auditUsesCWD("type=SYSCALL " + call); !ok {
			t.Errorf("unrecognized cwd for %s", call)
		}
	}
	if _, ok := auditUsesCWD("type=SYSCALL SYSCALL=symlinkat a1=3"); ok {
		t.Fatal("descriptor-relative symlink is ambiguous")
	}
}

func TestRootWatchUnitAndEnablingLinkInstalledTogether(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	root := t.TempDir()
	watchBelow(t, root)
	st := newTestStore(t)
	poll := func() []alert.Finding { return CheckSensitiveFiles(context.Background(), nil, st) }
	poll()
	before, _ := snapshotOf(nil, "/")
	unit := filepath.Join(root, "etc/systemd/system/x.service")
	link := filepath.Join(filepath.Dir(unit), "multi-user.target.wants/x.service")
	putFile(t, unit, "[Service]")
	replaceWatchLink(t, link, "../x.service")
	after, contents := snapshotOf(before, "/")
	for backend, got := range map[string][]alert.Finding{"refresh": DiffSensitiveWatchset(before, after, contents, nil), "poll": poll()} {
		if len(got) != 1 || got[0].FilePath != unit {
			t.Errorf("%s: got %v, want the new unit", backend, got)
		}
	}
}

func TestRootWatchSnapEvidence(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	root := t.TempDir()
	transaction := filepath.Join(root, "state.json")
	putFile(t, transaction, "")
	snapTransactionFiles = []string{transaction}
	for _, tc := range []struct {
		name, comm string
		want       alert.Severity
	}{
		{"snap-core-1.mount", "snapd", alert.Warning},
		{"snap.core.task.service", "snapd", alert.Warning},
		{"admin.service", "", alert.High},
		{"snap-core-1.mount", "sh", alert.High},
	} {
		path := filepath.Join(root, "etc/systemd/system", tc.name)
		putFile(t, path, "[Unit]")
		var f alert.Finding
		if tc.comm == "" {
			f, _ = EvaluateSensitiveFileAppearance(path)
		} else {
			f, _ = EvaluateSensitiveFileWrite(path, 0, 45, tc.comm)
		}
		if f.Severity != tc.want {
			t.Errorf("%s from %q: %v, want %v", tc.name, tc.comm, f.Severity, tc.want)
		}
	}
}

func TestRootWatchAuditSnapshot(t *testing.T) {
	at := time.Unix(1797972475, 0)
	m := mockAuditLog(t, "", at)
	reads := 0
	m.lstat = func(string) (os.FileInfo, error) {
		reads++
		if reads > 1 {
			return nil, os.ErrNotExist
		}
		return timedFileInfo{fakeFileInfo{name: "x.service"}, at}, nil
	}
	path := "/etc/systemd/system/x.service"
	writes := []*auditWrite{{at: at, names: []string{path}, exe: "/usr/bin/install"}}
	if got := auditFileNote(path, at, writes); got == "" || reads != 1 {
		t.Errorf("writer note %q after %d lookups", got, reads)
	}
}

type rootWatchReadFailure struct {
	OS
	path string
}

func (fs rootWatchReadFailure) ReadFile(name string) ([]byte, error) {
	if name == fs.path {
		return nil, os.ErrPermission
	}
	return fs.OS.ReadFile(name)
}

func TestRootWatchUnreadableBaseline(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	root := t.TempDir()
	watchBelow(t, root)
	st := newTestStore(t)
	path := filepath.Join(root, "etc/crontab")
	putFile(t, path, "one")
	CheckSensitiveFiles(context.Background(), nil, st)
	putFile(t, path, "two")
	original := osFS
	osFS = rootWatchReadFailure{osFS, path}
	t.Cleanup(func() { osFS = original })
	scan := st.BeginBaseline()
	got := CheckSensitiveFiles(context.Background(), nil, scan)
	if err := scan.CommitBaseline(got); err != nil {
		t.Fatal(err)
	}
	osFS = original
	if got := CheckSensitiveFiles(context.Background(), nil, st); len(got) != 1 || got[0].FilePath != path {
		t.Fatalf("read failure lost the reference %v", got)
	}
}

func TestRootWatchVendorUnitAliases(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	root := t.TempDir()
	watchBelow(t, root)
	unit := filepath.Join(root, "etc/systemd/system/x.service")
	enabled := filepath.Join(filepath.Dir(unit), "multi-user.target.wants/x.service")
	vendor := filepath.Join(root, "vendor/x.service")
	putFile(t, vendor, "first")
	replaceWatchLink(t, unit, vendor)
	replaceWatchLink(t, enabled, vendor)
	st := newTestStore(t)
	poll := func() []alert.Finding { return CheckSensitiveFiles(context.Background(), nil, st) }
	poll()
	before, _ := snapshotOf(nil, "/")
	putFile(t, vendor, "second")
	after, contents := snapshotOf(before, "/")
	for backend, got := range map[string][]alert.Finding{"refresh": DiffSensitiveWatchset(before, after, contents, nil), "poll": poll()} {
		if len(got) != 1 || got[0].FilePath != unit {
			t.Errorf("%s: got %v, want the changed unit", backend, got)
		}
	}
	if got := DiffSensitiveWatchset(before, after, contents, map[string]SensitiveFileState{unit: after[unit]}); len(got) != 0 {
		t.Errorf("live write repeated for alias %v", got)
	}
	if err := os.Remove(unit); err != nil {
		t.Fatal(err)
	}
	if got := poll(); len(got) != 0 {
		t.Errorf("removing one alias triggered %v", got)
	}
	putFile(t, vendor, "third")
	if got := poll(); len(got) != 1 || got[0].FilePath != enabled {
		t.Errorf("remaining alias lost its target %v", got)
	}
}

func TestRootWatchOversizedVendorAliases(t *testing.T) {
	root := t.TempDir()
	watchBelow(t, root)
	unit := filepath.Join(root, "etc/systemd/system/x.service")
	enabled := filepath.Join(filepath.Dir(unit), "multi-user.target.wants/x.service")
	vendor := filepath.Join(root, "vendor/x.service")
	putFile(t, vendor, "first")
	if err := os.Truncate(vendor, accountFileMaxBytes+1); err != nil {
		t.Fatal(err)
	}
	replaceWatchLink(t, unit, vendor)
	replaceWatchLink(t, enabled, vendor)
	st := newTestStore(t)
	cur, contents := snapshotOf(nil, "/")
	for backend, got := range map[string][]alert.Finding{"refresh": DiffSensitiveWatchset(nil, cur, contents, nil), "poll": CheckSensitiveFiles(context.Background(), nil, st)} {
		if len(got) != 1 || got[0].FilePath != unit {
			t.Errorf("%s: got %d findings, want one for the oversized unit", backend, len(got))
		}
	}
}
