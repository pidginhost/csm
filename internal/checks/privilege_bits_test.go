package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

var (
	almaHost   = platform.Info{OS: platform.OSAlma, OSVersion: "9.4"}
	debianHost = platform.Info{OS: platform.OSDebian, OSVersion: "12"}
)

type recordSink struct{ records []actionlog.Record }

func (s *recordSink) Write(r actionlog.Record) error {
	s.records = append(s.records, r)
	return nil
}

func captureActions(t *testing.T) *recordSink {
	t.Helper()
	sink := &recordSink{}
	actionlog.SetSink(sink, "test")
	t.Cleanup(func() { actionlog.SetSink(nil, "") })
	return sink
}

// packageOwning makes both families report path as a file of sudo, shipped
// with rpmMode. dpkg records no mode.
func packageOwning(t *testing.T, rpmMode string, paths ...string) {
	t.Helper()
	rpm := "csm rpm 100755 /nonexistent/rpm\n"
	dpkg := "csm dpkg installed\n /nonexistent/dpkg\ncsm sudo installed\n"
	for _, p := range paths {
		rpm += fmt.Sprintf("csm sudo %s %s\n", rpmMode, p)
		dpkg += " " + p + "\n"
	}
	withPackageTools(t, false, map[string]toolReply{
		"rpm -q ":        {out: rpm},
		"dpkg-query -W ": {out: dpkg},
	})
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode()
}

func sudoFile(path string) []PrivilegeBitsFile {
	return []PrivilegeBitsFile{{Path: path, Package: "sudo", FindingID: "0011aabb"}}
}

func TestRemoveAddedPrivilegeBits(t *testing.T) {
	for _, tc := range []struct {
		name     string
		host     platform.Info
		shipped  string
		mode     os.FileMode
		want     os.FileMode
		status   string
		old, new string
	}{
		{"rpm setuid", almaHost, "100755", 0o755 | os.ModeSetuid, 0o755, "applied", "4755", "0755"},
		{"rpm setgid", almaHost, "100755", 0o755 | os.ModeSetgid, 0o755, "applied", "2755", "0755"},
		{"rpm keeps the shipped bit", almaHost, "104755", 0o755 | os.ModeSetuid | os.ModeSetgid, 0o755 | os.ModeSetuid, "applied", "6755", "4755"},
		{"rpm keeps other mode bits", almaHost, "100755", 0o711 | os.ModeSetuid | os.ModeSticky, 0o711 | os.ModeSticky, "applied", "5711", "1711"},
		{"rpm shipped bit only", almaHost, "104755", 0o755 | os.ModeSetuid, 0o755 | os.ModeSetuid, "unchanged", "", ""},
		{"debian both bits", debianHost, "", 0o755 | os.ModeSetuid | os.ModeSetgid, 0o755, "applied", "6755", "0755"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := packagedProgram(t, tc.mode)
			packageOwning(t, tc.shipped, path)
			sink := captureActions(t)

			got := RemoveAddedPrivilegeBits(context.Background(), tc.host, sudoFile(path), liveCfg())

			if len(got) != 1 || got[0].Path != path || got[0].Status != tc.status || got[0].OldMode != tc.old || got[0].NewMode != tc.new || got[0].Error != "" {
				t.Fatalf("results = %+v", got)
			}
			if mode := fileMode(t, path); mode != tc.want {
				t.Errorf("mode = %v, want %v", mode, tc.want)
			}
			if tc.status == "unchanged" {
				if len(sink.records) != 0 {
					t.Errorf("records = %+v, want none", sink.records)
				}
				return
			}
			if len(sink.records) != 1 {
				t.Fatalf("records = %+v, want one", sink.records)
			}
			r := sink.records[0]
			if r.Op != "respond.remove_privilege_bits" || r.Actor != actionlog.Daemon || r.Target != path || r.FindingID != "0011aabb" || r.Result != actionlog.Applied ||
				r.Undo != "chmod "+tc.old+" "+shellQuote(path) ||
				r.Before == nil || r.Before.Mode != tc.mode.String() || r.After == nil || r.After.Mode != tc.want.String() {
				t.Errorf("record = %+v", r)
			}
			// The recorded command must put the old mode back.
			if out, err := exec.Command("sh", "-c", r.Undo).CombinedOutput(); err != nil {
				t.Fatalf("undo: %v: %s", err, out)
			}
			if mode := fileMode(t, path); mode != tc.mode {
				t.Errorf("mode after undo = %v, want %v", mode, tc.mode)
			}
		})
	}
}

func TestRemoveAddedPrivilegeBitsChangesNothing(t *testing.T) {
	const suid = 0o755 | os.ModeSetuid
	owned := func(t *testing.T, path string) { packageOwning(t, "100755", path) }
	for _, tc := range []struct {
		name  string
		host  platform.Info
		setup func(t *testing.T, path string)
		why   string
	}{
		{"package query fails", almaHost, func(t *testing.T, _ string) {
			withPackageTools(t, false, map[string]toolReply{"rpm -q ": {err: packageExit(t, 1)}})
		}, "incomplete"},
		{"rpm answer has an unknown line", almaHost, func(t *testing.T, path string) {
			withPackageTools(t, false, map[string]toolReply{"rpm -q ": {out: "csm rpm 100755 /nonexistent/rpm\ncsm sudo 100755 " + path + "\nerror: rpmdb damaged\n"}})
		}, "incomplete"},
		{"dpkg interrupted", debianHost, func(t *testing.T, path string) {
			withPackageTools(t, false, map[string]toolReply{"dpkg-query -W ": {out: "csm dpkg installed\n /nonexistent/dpkg\ncsm sudo half-installed\n " + path + "\n"}})
		}, "incomplete"},
		{"package no longer lists the file", almaHost, func(t *testing.T, _ string) { packageOwning(t, "100755", "/nonexistent/sudo") }, "does not list"},
		{"another hard link", almaHost, func(t *testing.T, path string) {
			owned(t, path)
			if err := os.Link(path, path+".other"); err != nil {
				t.Fatal(err)
			}
		}, "hard link"},
		{"unverified debian release", platform.Info{OS: platform.OSDebian, OSVersion: "10"}, owned, "release"},
		{"unverified ubuntu release", platform.Info{OS: platform.OSUbuntu, OSVersion: "27.04"}, owned, "release"},
		{"debian without a version", platform.Info{OS: platform.OSDebian}, owned, "release"},
		{"unknown system", platform.Info{}, owned, "package system"},
		{"swapped before the change", almaHost, func(t *testing.T, path string) {
			owned(t, path)
			beforePrivilegeBitsChange = func() {
				if err := os.Rename(path, path+".old"); err != nil {
					t.Error(err)
				}
				if err := os.WriteFile(path, []byte("\x7fELF"), 0o600); err != nil {
					t.Error(err)
				}
				if err := os.Chmod(path, suid); err != nil {
					t.Error(err)
				}
			}
			t.Cleanup(func() {
				beforePrivilegeBitsChange = func() {}
				if mode := fileMode(t, path+".old"); mode != suid {
					t.Errorf("displaced file mode = %v, want %v", mode, os.FileMode(suid))
				}
			})
		}, "replaced"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := packagedProgram(t, suid)
			tc.setup(t, path)
			sink := captureActions(t)

			got := RemoveAddedPrivilegeBits(context.Background(), tc.host, sudoFile(path), liveCfg())

			if len(got) != 1 || got[0].Status != "refused" || !strings.Contains(got[0].Error, tc.why) {
				t.Fatalf("results = %+v, want refused with %q", got, tc.why)
			}
			if mode := fileMode(t, path); mode != suid {
				t.Errorf("mode = %v, want it untouched", mode)
			}
			if len(sink.records) != 1 || sink.records[0].Result != actionlog.Refused || sink.records[0].Undo != "" {
				t.Errorf("records = %+v, want one refusal", sink.records)
			}
		})
	}
}

func TestRemoveAddedPrivilegeBitsDoesNotFollowLink(t *testing.T) {
	target := packagedProgram(t, 0o755|os.ModeSetuid)
	link := filepath.Join(t.TempDir(), "sudo")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	packageOwning(t, "100755", link)
	got := RemoveAddedPrivilegeBits(context.Background(), almaHost, sudoFile(link), liveCfg())
	if len(got) != 1 || got[0].Status != "refused" {
		t.Fatalf("results = %+v, want refused", got)
	}
	if mode := fileMode(t, target); mode != 0o755|os.ModeSetuid {
		t.Errorf("link target mode = %v, want it untouched", mode)
	}
}

// Older releases list /bin/su while /bin links to usr/bin.
func TestRemoveAddedPrivilegeBitsFollowsLinkedDirectory(t *testing.T) {
	path := packagedProgram(t, 0o755|os.ModeSetuid)
	linked := filepath.Join(t.TempDir(), "bin")
	if err := os.Symlink(filepath.Dir(path), linked); err != nil {
		t.Fatal(err)
	}
	listed := filepath.Join(linked, filepath.Base(path))
	packageOwning(t, "", listed)
	got := RemoveAddedPrivilegeBits(context.Background(), debianHost, sudoFile(listed), liveCfg())
	if len(got) != 1 || got[0].Status != "applied" || fileMode(t, path) != 0o755 {
		t.Fatalf("results = %+v, mode = %v", got, fileMode(t, path))
	}
}

func TestRemoveAddedPrivilegeBitsReportsFailedChange(t *testing.T) {
	path := packagedProgram(t, 0o755|os.ModeSetuid)
	packageOwning(t, "100755", path)
	sink := captureActions(t)
	old := chmodFunc
	chmodFunc = func(*os.File, os.FileMode) error { return syscall.EPERM }
	t.Cleanup(func() { chmodFunc = old })

	got := RemoveAddedPrivilegeBits(context.Background(), almaHost, sudoFile(path), liveCfg())

	if len(got) != 1 || got[0].Status != "failed" || got[0].Error == "" {
		t.Fatalf("results = %+v, want failed", got)
	}
	if len(sink.records) != 1 || sink.records[0].Result != actionlog.Failed || sink.records[0].Undo != "" {
		t.Errorf("records = %+v, want one failure", sink.records)
	}
}

// A filesystem can accept a mode change and not apply it.
func TestRemoveAddedPrivilegeBitsVerifiesChange(t *testing.T) {
	path := packagedProgram(t, 0o755|os.ModeSetuid)
	packageOwning(t, "100755", path)
	old := chmodFunc
	chmodFunc = func(*os.File, os.FileMode) error { return nil }
	t.Cleanup(func() { chmodFunc = old })
	if got := RemoveAddedPrivilegeBits(context.Background(), almaHost, sudoFile(path), liveCfg()); len(got) != 1 || got[0].Status != "failed" {
		t.Fatalf("results = %+v, want failed", got)
	}
}

func TestRemoveAddedPrivilegeBitsDryRun(t *testing.T) {
	path := packagedProgram(t, 0o755|os.ModeSetuid)
	packageOwning(t, "100755", path)
	sink := captureActions(t)

	got := RemoveAddedPrivilegeBits(context.Background(), almaHost, sudoFile(path), &config.Config{})

	if len(got) != 1 || got[0].Status != "dry_run" || got[0].OldMode != "4755" || got[0].NewMode != "0755" {
		t.Fatalf("results = %+v, want dry_run", got)
	}
	if mode := fileMode(t, path); mode != 0o755|os.ModeSetuid {
		t.Errorf("mode = %v, want it untouched", mode)
	}
	if len(sink.records) != 1 || sink.records[0].Result != actionlog.DryRun || sink.records[0].Undo != "" {
		t.Errorf("records = %+v, want one dry run", sink.records)
	}
}

// One file that cannot be changed must not shield the others, however many
// there are.
func TestRemoveAddedPrivilegeBitsHandlesEveryFile(t *testing.T) {
	var files []PrivilegeBitsFile
	var paths []string
	for range 300 {
		path := packagedProgram(t, 0o755|os.ModeSetuid)
		paths = append(paths, path)
		files = append(files, PrivilegeBitsFile{Path: path, Package: "sudo"})
	}
	if err := os.Link(paths[0], paths[0]+".other"); err != nil {
		t.Fatal(err)
	}
	packageOwning(t, "100755", paths...)
	got := RemoveAddedPrivilegeBits(context.Background(), almaHost, files, liveCfg())
	if len(got) != len(files) || got[0].Status != "refused" {
		t.Fatalf("%d results, first %+v", len(got), got[0])
	}
	for i, r := range got[1:] {
		if r.Path != paths[i+1] || r.Status != "applied" || fileMode(t, r.Path) != 0o755 {
			t.Fatalf("result %d = %+v", i+1, r)
		}
	}
}

func TestHandlePrivilegeBitsRefusesBadRequest(t *testing.T) {
	for name, body := range map[string]string{
		"empty":            ``,
		"null":             `null`,
		"no files":         `{"files":[]}`,
		"unknown field":    `{"files":[{"path":"/usr/bin/x","package":"sudo"}],"mode":"4755"}`,
		"relative path":    `{"files":[{"path":"usr/bin/x","package":"sudo"}]}`,
		"unclean path":     `{"files":[{"path":"/usr/bin/../x","package":"sudo"}]}`,
		"root":             `{"files":[{"path":"/","package":"sudo"}]}`,
		"option package":   `{"files":[{"path":"/usr/bin/x","package":"--eval"}]}`,
		"bad finding id":   `{"files":[{"path":"/usr/bin/x","package":"sudo","finding_id":"x y"}]}`,
		"one bad of two":   `{"files":[{"path":"/usr/bin/x","package":"sudo"},{"path":"x","package":"sudo"}]}`,
		"trailing content": `{"files":[{"path":"/usr/bin/x","package":"sudo"}]}{}`,
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			err := HandlePrivilegeBits(strings.NewReader(body), &out, func([]PrivilegeBitsFile) ([]PrivilegeBitsResult, error) {
				t.Error("a bad request reached the remover")
				return nil, nil
			})
			if err == nil || out.Len() != 0 {
				t.Errorf("err = %v, out = %q", err, out.String())
			}
		})
	}
}

func privilegeFinding(path string) alert.Finding {
	return alert.Finding{Severity: alert.Critical, Check: "rpm_integrity", Message: privilegedPackageFile + path + " (package: sudo)"}
}

func liveCfg() *config.Config {
	cfg := &config.Config{}
	live := false
	cfg.AutoResponse.Enabled, cfg.AutoResponse.EnforcePermissions, cfg.AutoResponse.DryRun = true, true, &live
	return cfg
}

func stubPrivilegeBitsWorker(t *testing.T, fn func([]PrivilegeBitsFile) ([]PrivilegeBitsResult, error)) {
	t.Helper()
	old := runPrivilegeBitsWorker
	runPrivilegeBitsWorker = func(_ context.Context, _ *config.Config, files []PrivilegeBitsFile) ([]PrivilegeBitsResult, error) {
		return fn(files)
	}
	t.Cleanup(func() { runPrivilegeBitsWorker = old })
}

func TestAutoRemovePrivilegeBitsNeedsItsSwitches(t *testing.T) {
	stubPrivilegeBitsWorker(t, func([]PrivilegeBitsFile) ([]PrivilegeBitsResult, error) {
		t.Error("the worker ran")
		return nil, nil
	})
	sink := captureActions(t)
	off, noPerms, observe := liveCfg(), liveCfg(), liveCfg()
	off.AutoResponse.Enabled = false
	noPerms.AutoResponse.EnforcePermissions = false
	observe.Mode = config.ModeObserve
	changed := alert.Finding{Check: "rpm_integrity", Message: modifiedPackageFile + "/usr/bin/x (package: sudo)"}
	other := alert.Finding{Check: "suid_binary", Message: privilegedPackageFile + "/tmp/x (package: sudo)"}
	for name, tc := range map[string]struct {
		cfg *config.Config
		f   alert.Finding
	}{
		"no config":            {nil, privilegeFinding("/usr/bin/x")},
		"response off":         {off, privilegeFinding("/usr/bin/x")},
		"permissions off":      {noPerms, privilegeFinding("/usr/bin/x")},
		"observe mode":         {observe, privilegeFinding("/usr/bin/x")},
		"changed content only": {liveCfg(), changed},
		"another check":        {liveCfg(), other},
	} {
		actions, fixed := AutoRemovePrivilegeBits(context.Background(), tc.cfg, []alert.Finding{tc.f})
		if len(actions) != 0 || len(fixed) != 0 || len(sink.records) != 0 {
			t.Errorf("%s: actions=%v fixed=%v records=%v", name, actions, fixed, sink.records)
		}
	}
}

func TestAutoRemovePrivilegeBitsReportsOnlyConfirmedRemovals(t *testing.T) {
	findings := []alert.Finding{
		privilegeFinding("/usr/bin/a"), privilegeFinding("/usr/bin/b"),
		privilegeFinding("/usr/bin/c"), privilegeFinding("/usr/bin/d"),
		{Check: "dpkg_integrity", Message: privilegedPackageFile + "/usr/bin/e (package: --bad)"},
	}
	stubPrivilegeBitsWorker(t, func(files []PrivilegeBitsFile) ([]PrivilegeBitsResult, error) {
		if len(files) != 4 || files[0].Path != "/usr/bin/a" || files[0].Package != "sudo" || files[0].FindingID != alert.FindingID(findings[0]) {
			t.Errorf("files = %+v", files)
		}
		return []PrivilegeBitsResult{
			{Path: "/usr/bin/a", Status: "applied", OldMode: "4755", NewMode: "0755"},
			{Path: "/usr/bin/b", Status: "unchanged"},
			{Path: "/usr/bin/c", Status: "refused", Error: "x"},
			{Path: "/usr/bin/d", Status: "failed", Error: "x"},
		}, nil
	})
	actions, fixed := AutoRemovePrivilegeBits(context.Background(), liveCfg(), findings)
	if want := []string{findings[0].Key(), findings[1].Key()}; !slices.Equal(fixed, want) {
		t.Errorf("fixed = %v, want %v", fixed, want)
	}
	if len(actions) != 1 || actions[0].Check != "auto_response" || actions[0].Timestamp.IsZero() ||
		!strings.Contains(actions[0].Message, "/usr/bin/a") || !strings.Contains(actions[0].Message, "4755") || !strings.Contains(actions[0].Message, "0755") {
		t.Errorf("actions = %+v", actions)
	}
}

func TestAutoRemovePrivilegeBitsDefaultsToDryRun(t *testing.T) {
	stubPrivilegeBitsWorker(t, func([]PrivilegeBitsFile) ([]PrivilegeBitsResult, error) {
		t.Error("the worker ran in dry run")
		return nil, nil
	})
	sink := captureActions(t)
	cfg := liveCfg()
	cfg.AutoResponse.DryRun = nil
	actions, fixed := AutoRemovePrivilegeBits(context.Background(), cfg, []alert.Finding{privilegeFinding("/nonexistent/x")})
	if len(actions) != 0 || len(fixed) != 0 {
		t.Errorf("actions=%v fixed=%v", actions, fixed)
	}
	if len(sink.records) != 1 {
		t.Errorf("records = %+v, want the dry run decision", sink.records)
	}
}

func TestAutoRemovePrivilegeBitsKeepsFindingWhenWorkerFails(t *testing.T) {
	good := PrivilegeBitsResult{Path: "/usr/bin/a", Status: "applied", OldMode: "4755", NewMode: "0755"}
	for name, reply := range map[string]struct {
		results []PrivilegeBitsResult
		err     error
	}{
		"worker error": {nil, errors.New("unit failed")},
		"short reply":  {[]PrivilegeBitsResult{good}, nil},
		"wrong path":   {[]PrivilegeBitsResult{good, {Path: "/usr/bin/z", Status: "applied"}}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			stubPrivilegeBitsWorker(t, func([]PrivilegeBitsFile) ([]PrivilegeBitsResult, error) { return reply.results, reply.err })
			sink := captureActions(t)
			actions, fixed := AutoRemovePrivilegeBits(context.Background(), liveCfg(), []alert.Finding{privilegeFinding("/usr/bin/a"), privilegeFinding("/usr/bin/b")})
			if len(actions) != 0 || len(fixed) != 0 {
				t.Errorf("actions=%v fixed=%v", actions, fixed)
			}
			if len(sink.records) != 2 || sink.records[0].Result != actionlog.Failed || sink.records[1].Target != "/usr/bin/b" {
				t.Errorf("records = %+v, want a failure for each file", sink.records)
			}
		})
	}
}

func TestPrivilegeBitsWorkerRunsOutsideSandbox(t *testing.T) {
	cfg := &config.Config{ConfigFile: "/etc/csm/csm.yaml", ConfigDir: "/etc/csm/conf.d"}
	var argv []string
	var sent []byte
	run := func(_ context.Context, input []byte, name string, args ...string) ([]byte, error) {
		if args[len(args)-1] == "/bin/true" {
			return nil, nil
		}
		argv, sent = append([]string{name}, args...), input
		return json.Marshal(privilegeBitsReply{Results: []PrivilegeBitsResult{{Path: "/usr/bin/x", Status: "applied"}}})
	}
	lookPath := func(string) (string, error) { return "/usr/bin/systemd-run", nil }
	got, err := launchPrivilegeBitsWorker(context.Background(), "/usr/sbin/csm", cfg, lookPath, run, sudoFile("/usr/bin/x"))
	if err != nil || len(got) != 1 || got[0].Status != "applied" {
		t.Fatalf("results=%+v err=%v", got, err)
	}
	tail := argv[slices.Index(argv, "--")+1:]
	if argv[0] != "/usr/bin/systemd-run" || !slices.Contains(argv, "--pipe") ||
		!slices.Equal(tail, []string{"/usr/sbin/csm", "privilege-bits-worker", "--config", "/etc/csm/csm.yaml", "--config-dir", "/etc/csm/conf.d"}) {
		t.Errorf("argv = %v", argv)
	}
	if want := `{"files":[{"path":"/usr/bin/x","package":"sudo","finding_id":"0011aabb"}]}`; string(sent) != want {
		t.Errorf("request = %s, want %s", sent, want)
	}
}

func TestPrivilegeBitsRejectsStaleModeAndName(t *testing.T) {
	const suid = os.ModeSetuid | 0o755
	for _, change := range []string{"mode", "hard link", "parent", "cancel"} {
		t.Run(change, func(t *testing.T) {
			path := packagedProgram(t, suid)
			packageOwning(t, "100755", path)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			wantPath, wantMode := path, os.FileMode(suid)
			old := beforePrivilegeBitsChange
			t.Cleanup(func() { beforePrivilegeBitsChange = old })
			beforePrivilegeBitsChange = func() {
				var err error
				switch change {
				case "mode":
					wantMode = 0o600
					err = os.Chmod(path, wantMode)
				case "hard link":
					err = os.Link(path, path+".alias")
				case "parent":
					moved := filepath.Join(t.TempDir(), "old")
					err = os.Rename(filepath.Dir(path), moved)
					wantPath = filepath.Join(moved, filepath.Base(path))
				case "cancel":
					cancel()
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			got := RemoveAddedPrivilegeBits(ctx, almaHost, sudoFile(path), liveCfg())
			if len(got) != 1 || got[0].Status != "refused" || fileMode(t, wantPath) != wantMode {
				t.Fatalf("result %+v, mode %v, want refused and %v", got, fileMode(t, wantPath), wantMode)
			}
		})
	}
}

func TestPrivilegeBitsCoversSupportedReleases(t *testing.T) {
	for family, versions := range map[platform.OSFamily]string{
		platform.OSDebian: "11 12 13",
		platform.OSUbuntu: "20.04 20.10 21.04 21.10 22.04 22.10 23.04 23.10 24.04 24.10 25.04 25.10 26.04 26.10",
	} {
		for _, version := range strings.Fields(versions) {
			if _, err := privilegeBitsTools(platform.Info{OS: family, OSVersion: version}); err != nil {
				t.Errorf("%s %s: %v", family, version, err)
			}
		}
	}
}

func TestPrivilegeBitsRejectsUncheckedDebianPackage(t *testing.T) {
	path := packagedProgram(t, os.ModeSetuid|0o755)
	withPackageTools(t, false, map[string]toolReply{
		"dpkg-query -W ": {out: "csm dpkg installed\n /nonexistent/dpkg\ncsm unrelated installed\n " + path + "\n"},
	})
	got := RemoveAddedPrivilegeBits(t.Context(), debianHost, []PrivilegeBitsFile{{Package: "unrelated", Path: path}}, liveCfg())
	if len(got) != 1 || got[0].Status != "refused" || fileMode(t, path) != os.ModeSetuid|0o755 {
		t.Fatalf("unverified package modes used for remediation: %+v", got)
	}
}

func TestPrivilegeBitsFindingKeepsExactPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tool with spaces ")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	packageOwning(t, "100755", path)
	findings := rpmTools.checkPackages(t.Context(), []string{"sudo"})
	if len(findings) != 1 || findings[0].FilePath != path {
		t.Errorf("missing suppression path in %+v", findings)
	}
	var sent []PrivilegeBitsFile
	stubPrivilegeBitsWorker(t, func(files []PrivilegeBitsFile) ([]PrivilegeBitsResult, error) {
		sent = files
		return []PrivilegeBitsResult{{Path: path, Status: privilegeBitsUnchanged}}, nil
	})
	AutoRemovePrivilegeBits(t.Context(), liveCfg(), findings)
	if len(sent) != 1 || sent[0].Path != path {
		t.Errorf("worker got %+v, want exact path %q", sent, path)
	}
}

func TestPrivilegeBitsStopsTransientUnitOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var unit, stopped string
	run := func(ctx context.Context, input []byte, name string, args ...string) ([]byte, error) {
		if filepath.Base(name) == "systemctl" {
			if len(args) == 2 && args[0] == "stop" && ctx.Err() == nil {
				stopped = args[1]
			}
			return nil, nil
		}
		if len(input) == 0 {
			return nil, nil
		}
		for _, arg := range args {
			if strings.HasPrefix(arg, "--unit=") {
				unit = strings.TrimPrefix(arg, "--unit=")
			}
		}
		cancel()
		return nil, ctx.Err()
	}
	look := func(name string) (string, error) { return "/usr/bin/" + name, nil }
	_, err := launchPrivilegeBitsWorker(ctx, "/usr/sbin/csm", liveCfg(), look, run, sudoFile("/usr/bin/x"))
	if !errors.Is(err, context.Canceled) || unit == "" || stopped != unit {
		t.Fatalf("unit %q, stopped %q, error %v", unit, stopped, err)
	}
}

func TestPrivilegeBitsLargeScanReachesLastFile(t *testing.T) {
	const count = 3000
	findings := make([]alert.Finding, count)
	for i := range findings {
		findings[i] = privilegeFinding("/usr/" + strings.Repeat("long/", 600) + fmt.Sprint(i))
	}
	var calls, seen int
	stubPrivilegeBitsWorker(t, func(files []PrivilegeBitsFile) ([]PrivilegeBitsResult, error) {
		body, err := json.Marshal(privilegeBitsRequest{Files: files})
		if err != nil || len(body) > privilegeBitsRequestLimit {
			t.Fatalf("worker would reject %d bytes: %v", len(body), err)
		}
		calls++
		results := make([]PrivilegeBitsResult, len(files))
		for i, f := range files {
			results[i] = PrivilegeBitsResult{Path: f.Path, Status: "refused"}
			if seen == count-1 {
				results[i].Status = privilegeBitsUnchanged
			}
			seen++
		}
		return results, nil
	})
	_, fixed := AutoRemovePrivilegeBits(t.Context(), liveCfg(), findings)
	if seen != count || calls < 2 || !slices.Equal(fixed, []string{findings[count-1].Key()}) {
		t.Fatalf("seen %d in %d calls, fixed %d", seen, calls, len(fixed))
	}
}

func TestPrivilegeBitsUnconfirmedChangeKeepsFinding(t *testing.T) {
	for _, result := range []PrivilegeBitsResult{
		{Status: "applied"},
		{Status: "applied", OldMode: "4755", NewMode: "0777"},
		{Status: "applied", OldMode: "0755", NewMode: "0755"},
		{Status: "unchanged", Error: "not verified"},
	} {
		result.Path = "/usr/bin/x"
		stubPrivilegeBitsWorker(t, func([]PrivilegeBitsFile) ([]PrivilegeBitsResult, error) {
			return []PrivilegeBitsResult{result}, nil
		})
		actions, fixed := AutoRemovePrivilegeBits(t.Context(), liveCfg(), []alert.Finding{privilegeFinding(result.Path)})
		if len(actions) != 0 || len(fixed) != 0 {
			t.Errorf("accepted %+v", result)
		}
	}
}

func TestPrivilegeBitsCancelledWorkerDoesNotFloodLog(t *testing.T) {
	sink := captureActions(t)
	cfg := liveCfg()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stubPrivilegeBitsWorker(t, func([]PrivilegeBitsFile) ([]PrivilegeBitsResult, error) {
		cancel()
		return nil, ctx.Err()
	})
	var findings []alert.Finding
	for i := range 3000 {
		findings = append(findings, privilegeFinding(fmt.Sprintf("/usr/bin/tool%d", i)))
	}
	actions, fixed := AutoRemovePrivilegeBits(ctx, cfg, findings)
	if len(actions) != 0 || len(fixed) != 0 || len(sink.records) != 1 || sink.records[0].Result != actionlog.Failed ||
		sink.records[0].Count != 3000 || !strings.Contains(sink.records[0].Error, "3000") {
		t.Fatalf("cancelled scan got %d actions, %d fixed, %d records", len(actions), len(fixed), len(sink.records))
	}
}

func TestPrivilegeBitsChangeDuringChmodWithholdsUndo(t *testing.T) {
	path := packagedProgram(t, 0o755|os.ModeSetuid)
	packageOwning(t, "100755", path)
	sink := captureActions(t)
	old := chmodFunc
	t.Cleanup(func() { chmodFunc = old })
	chmodFunc = func(f *os.File, mode os.FileMode) error {
		if err := old(f, mode); err != nil {
			return err
		}
		return os.WriteFile(path, []byte("new program"), 0o600)
	}
	got := RemoveAddedPrivilegeBits(t.Context(), almaHost, sudoFile(path), liveCfg())
	if len(got) != 1 || got[0].Status != "failed" || len(sink.records) != 1 || sink.records[0].Undo != "" {
		t.Fatalf("changed program should have no confirmed result or undo: %+v, %+v", got, sink.records)
	}
}
