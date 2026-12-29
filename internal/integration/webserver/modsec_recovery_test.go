package webserver

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/modsec"
)

func TestModSecOwnership(t *testing.T) {
	for _, name := range []string{"overrides", "symlink", "dangling", "other integration"} {
		t.Run(name, func(t *testing.T) {
			f := newModSecHost(t, true)
			path := f.m.Paths.Include
			var err error
			switch name {
			case "overrides":
				path = f.m.Paths.Overrides
				err = os.WriteFile(path, []byte("# operator\n"), 0600)
			case "other integration":
				err = os.WriteFile(path, []byte(templateHeaderPrefix+"1\n# other service\n"), 0600)
			default:
				target := filepath.Join(t.TempDir(), "target")
				if name == "symlink" {
					if err = os.WriteFile(target, []byte(modSecHeader), 0600); err != nil {
						t.Fatal(err)
					}
				}
				err = os.Symlink(target, path)
			}
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.m.Install(); !errors.Is(err, ErrManualEdits) {
				t.Errorf("installed over %s: %v", name, err)
			}
			if _, err := f.m.Remove(); !errors.Is(err, ErrManualEdits) {
				t.Errorf("removed %s: %v", name, err)
			}
			if after, err := os.Lstat(path); err != nil || !os.SameFile(before, after) || f.reloads != 0 {
				t.Fatalf("changed %s or reloaded server", name)
			}
		})
	}
}

func TestModSecRecoversOldOverridesEvenWithCurrentFiles(t *testing.T) {
	eachModSecServer(t, func(t *testing.T, f *fakeModSecHost) {
		if _, err := f.m.Install(); err != nil {
			t.Fatal(err)
		}
		if err := modsec.WriteOverrides(f.m.Paths.Overrides, []int{900115}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.m.Install(); err != nil {
			t.Fatal(err)
		}
		got := readModSecFile(t, f.m.Paths.Overrides)
		if !strings.Contains(got, "ById 9900115\n") || strings.Contains(got, "ById 900115\n") || f.reloads != 2 {
			t.Fatalf("overrides %q, reloads %d", got, f.reloads)
		}
	})
}

func TestModSecRemoveDoesNotRestoreBrokenInclude(t *testing.T) {
	f := newModSecHost(t, true)
	if _, err := f.m.Install(); err != nil {
		t.Fatal(err)
	}
	f.active, f.moduleGone = false, true
	f.reloadErrs = []error{errors.New("reload failed")}
	if _, err := f.m.Remove(); err == nil {
		t.Fatal("reload failure lost")
	}
	if _, err := f.m.inspect(); err != nil {
		t.Fatalf("cannot start after removal: %v", err)
	}
}

func TestModSecRecoveryAfterMissingDependency(t *testing.T) {
	f := newModSecHost(t, true)
	if _, err := f.m.Install(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.m.Paths.Rules); err != nil {
		t.Fatal(err)
	}
	f.m.Rules = []byte("BROKEN\n")
	if _, err := f.m.Install(); err == nil {
		t.Fatal("accepted invalid replacement")
	}
	if _, err := os.Stat(f.m.Paths.Include); !os.IsNotExist(err) {
		t.Fatal("left include pointing to missing rules")
	}
}

type modSecDump string

func (d modSecDump) Run(context.Context, string, ...string) ([]byte, error) {
	return []byte(d), nil
}

func TestModSecNginxDirectiveDetection(t *testing.T) {
	f := newModSecHost(t, true)
	for dump, want := range map[modSecDump]bool{
		"server { modsecurity ON; }":         true,
		"modsecurity \"on\";":                true,
		"set $modsecurity on;":               false,
		"return 200 'modsecurity on;';":      false,
		"modsecurity off; # modsecurity on;": false,
	} {
		f.m.runner = dump
		if state, err := f.m.inspect(); err != nil || state.active != want {
			t.Errorf("%q: active=%v, %v", dump, state.active, err)
		}
	}
}

func TestModSecMissingDependencyAndBrokenOperatorConfig(t *testing.T) {
	f := newModSecHost(t, true)
	if _, err := f.m.Install(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.m.Paths.Rules); err != nil {
		t.Fatal(err)
	}
	f.broken = true
	if _, err := f.m.Install(); err == nil {
		t.Fatal("ignored broken site")
	}
	if _, err := os.Stat(f.m.Paths.Include); !os.IsNotExist(err) {
		t.Error("restored a dangling include")
	}
}

func TestModSecRollbackDoesNotPublishFailedDependency(t *testing.T) {
	dir := t.TempDir()
	include := filepath.Join(dir, "site.conf")
	bad := filepath.Join(dir, "missing", "rules")
	err := putAll([]managedFile{{path: bad, exists: true}, {path: include, data: []byte("Include " + bad), exists: true}})
	if err == nil {
		t.Fatal("missing parent accepted")
	}
	if _, err := os.Stat(include); !os.IsNotExist(err) {
		t.Fatal("published dangling include")
	}
}

func TestModSecDigestIncludesDisabledRules(t *testing.T) {
	f := newModSecHost(t, true)
	if _, err := f.m.Install(); err != nil {
		t.Fatal(err)
	}
	before, err := f.m.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if err := modsec.WriteOverrides(f.m.Paths.Overrides, []int{9900115}); err != nil {
		t.Fatal(err)
	}
	if after, err := f.m.Digest(); err != nil || after == before {
		t.Fatalf("unreloaded overrides invisible: %v", err)
	}
}

type modSecOperatorEdit struct {
	*fakeModSecHost
	edited bool
}

func (edit *modSecOperatorEdit) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := edit.fakeModSecHost.Run(ctx, name, args...)
	if !edit.edited {
		edit.edited = true
		if writeErr := os.WriteFile(edit.m.Paths.Include, []byte("# operator\n"), 0600); writeErr != nil {
			edit.t.Fatal(writeErr)
		}
	}
	return out, err
}

func TestModSecConcurrentOperatorEdit(t *testing.T) {
	f := newModSecHost(t, true)
	f.m.runner = &modSecOperatorEdit{fakeModSecHost: f}
	if _, err := f.m.Install(); err == nil {
		t.Error("accepted a changed file")
	}
	if got := readModSecFile(t, f.m.Paths.Include); got != "# operator\n" || f.reloads != 0 {
		t.Fatal("overwrote a file created during configuration test")
	}
}

// A scan can wait on the configuration lock and the web server's own
// configuration test. Consent can change during either wait.
func TestModSecRechecksBeforeChanges(t *testing.T) {
	eachModSecServer(t, func(t *testing.T, f *fakeModSecHost) {
		paused := errors.New("paused")
		inspected := false
		f.m.runner = nginxRunnerFunc(func(ctx context.Context, name string, args ...string) ([]byte, error) {
			out, err := f.Run(ctx, name, args...)
			inspected = true
			return out, err
		})
		policy := func() error {
			if inspected {
				return paused
			}
			return nil
		}
		f.m.BeforeChange = policy
		if _, err := f.m.Install(); !errors.Is(err, paused) || f.reloads != 0 || len(f.files()) != 0 {
			t.Fatalf("paused install: files %v, reloads %d, error %v", f.files(), f.reloads, err)
		}
		f.m.BeforeChange = nil
		if _, err := f.m.Install(); err != nil || f.reloads != 1 {
			t.Fatalf("install: reloads %d, error %v", f.reloads, err)
		}
		inspected = false
		f.m.BeforeChange = policy
		if err := f.m.Reload(); !errors.Is(err, paused) || f.reloads != 1 {
			t.Errorf("paused reload: reloads %d, error %v", f.reloads, err)
		}
		inspected = false
		f.active, f.moduleGone = false, true
		if _, err := f.m.Install(); !errors.Is(err, paused) || f.reloads != 1 || readModSecFile(t, f.m.Paths.Include) == "" {
			t.Errorf("paused cleanup: files %v, reloads %d, error %v", f.files(), f.reloads, err)
		}
	})
}

func TestModSecReloadFailureIsRetryable(t *testing.T) {
	f := newModSecHost(t, false)
	f.reloadErrs = []error{errors.New("temporary reload failure")}
	if _, err := f.m.Install(); err == nil || errors.Is(err, ErrModSecRefused) {
		t.Fatalf("transient error should not suppress reconciliation: %v", err)
	}
}

func TestModSecValidateMissingFile(t *testing.T) {
	f := newModSecHost(t, true)
	if _, err := f.m.Install(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.m.Paths.Include); err != nil {
		t.Fatal(err)
	}
	if err := ValidateModSecFiles(f.m.Paths); err == nil {
		t.Fatal("allowed editing unreferenced overrides")
	}
}

type modSecReloadEdit struct{ *fakeModSecHost }

func (edit modSecReloadEdit) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "systemctl" && args[0] == "reload" && edit.reloads == 0 {
		edit.reloads++
		if err := os.WriteFile(edit.m.Paths.Overrides, []byte("# operator\n"), 0600); err != nil {
			edit.t.Fatal(err)
		}
		return nil, errors.New("reload failed")
	}
	return edit.fakeModSecHost.Run(ctx, name, args...)
}

func TestModSecReloadRespectsOperatorEdit(t *testing.T) {
	f := newModSecHost(t, true)
	f.m.runner = modSecReloadEdit{f}
	if _, err := f.m.Install(); err == nil {
		t.Fatal("lost reload failure")
	}
	if got := readModSecFile(t, f.m.Paths.Overrides); got != "# operator\n" {
		t.Fatal("overwrote a concurrent edit")
	}
	if _, err := os.Stat(f.m.Paths.Include); !os.IsNotExist(err) {
		t.Fatal("kept an unverified include")
	}
}
