package webserver

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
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
		// Legal with the Lua module, but not something our parser reads.
		"server { modsecurity on; location / { content_by_lua_block { ngx.say(1) } } }": true,
		"server { location / { content_by_lua_block { ngx.say(1) } } }":                 false,
	} {
		f.m.runner = "# configuration file /etc/nginx/nginx.conf:\n" + dump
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

func TestModSecReloadFailureIsRetryable(t *testing.T) {
	f := newModSecHost(t, false)
	f.reloadErrs = []error{errors.New("temporary reload failure")}
	if _, err := f.m.Install(); err == nil || errors.Is(err, ErrModSecRefused) {
		t.Fatalf("transient error should not suppress reconciliation: %v", err)
	}
}

// Lose the output of one successful configuration test. Later tests can
// still answer, including a retry after detaching a broken include.
func loseModSecReport(f *fakeModSecHost, at int) {
	f.m.runner = nginxRunnerFunc(func(ctx context.Context, name string, args ...string) ([]byte, error) {
		out, err := f.Run(ctx, name, args...)
		if name == f.m.dump[0] && err == nil {
			at--
			if at == 0 {
				return nil, nil
			}
		}
		return out, err
	})
}

func TestModSecMissingReportLeavesWorkingIncludeAlone(t *testing.T) {
	eachModSecServer(t, func(t *testing.T, f *fakeModSecHost) {
		if _, err := f.m.Install(); err != nil {
			t.Fatal(err)
		}
		before, err := os.Stat(f.m.Paths.Include)
		if err != nil {
			t.Fatal(err)
		}
		loseModSecReport(f, 1)
		if res, err := f.m.Install(); err == nil || res.Status != "fail" || !strings.Contains(res.Message, "did not report") {
			t.Errorf("missing report: %+v, %v", res, err)
		}
		if after, err := os.Stat(f.m.Paths.Include); err != nil || !os.SameFile(before, after) || f.reloads != 1 {
			t.Fatalf("replaced a working include or reloaded on missing output: %v, reloads %d", err, f.reloads)
		}
	})
}

func TestModSecMissingReportAfterWriteIsRetryable(t *testing.T) {
	eachModSecServer(t, func(t *testing.T, f *fakeModSecHost) {
		if _, err := f.m.Install(); err != nil {
			t.Fatal(err)
		}
		old := f.serving
		f.m.Rules = append(f.m.Rules, "# updated\n"...)
		loseModSecReport(f, 2)
		if res, err := f.m.Install(); err == nil || res.Status != "fail" || errors.Is(err, ErrModSecRefused) {
			t.Errorf("missing report must not suppress the next attempt: %+v, %v", res, err)
		}
		if readModSecFile(t, f.m.Paths.Rules) != old || f.reloads != 1 {
			t.Fatal("unverified rules persisted or reloaded")
		}
		if res, err := f.m.Install(); err != nil || res.Status != "ok" || f.reloads != 2 || !strings.Contains(f.serving, "# updated") {
			t.Fatalf("retry: %+v, %v, reloads %d", res, err, f.reloads)
		}
	})
}

func TestModSecMissingReportDoesNotRestoreBrokenInclude(t *testing.T) {
	f := newModSecHost(t, true)
	if _, err := f.m.Install(); err != nil {
		t.Fatal(err)
	}
	f.active, f.moduleGone = false, true
	loseModSecReport(f, 1)
	if res, err := f.m.Install(); err == nil || res.Status != "fail" || !strings.Contains(res.Message, "did not report") {
		t.Fatalf("missing report after removing the broken include: %+v, %v", res, err)
	}
	if _, err := os.Stat(f.m.Paths.Include); !os.IsNotExist(err) {
		t.Fatal("restored the include that prevented nginx from starting")
	}
}

func TestModSecSilentTestStillReloadsRestoredRules(t *testing.T) {
	eachModSecServer(t, func(t *testing.T, f *fakeModSecHost) {
		if _, err := f.m.Install(); err != nil {
			t.Fatal(err)
		}
		old := f.serving
		reloadErr := errors.New("reload failed")
		f.reloadErrs = []error{reloadErr}
		f.m.Rules = append(f.m.Rules, "# updated\n"...)
		loseModSecReport(f, 3) // after the initial test and the candidate test
		if res, err := f.m.Install(); !errors.Is(err, reloadErr) || res.Status != "fail" {
			t.Fatalf("reload error: %+v, %v", res, err)
		}
		if f.reloads != 3 || f.serving != old || readModSecFile(t, f.m.Paths.Rules) != old {
			t.Fatalf("expected a recovery reload of the old rules, got %d reloads", f.reloads)
		}
	})
}

func TestModSecExplicitRemovalNeedsOnlySuccessfulConfigTest(t *testing.T) {
	eachModSecServer(t, func(t *testing.T, f *fakeModSecHost) {
		if _, err := f.m.Install(); err != nil {
			t.Fatal(err)
		}
		f.m.runner = nginxRunnerFunc(func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == f.m.dump[0] {
				return nil, nil
			}
			return f.Run(ctx, name, args...)
		})
		if res, err := f.m.Remove(); err != nil || res.Status != "ok" || f.reloads != 2 || len(f.files()) != 0 {
			t.Fatalf("remove: %+v, %v, reloads %d, files %v", res, err, f.reloads, f.files())
		}
	})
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

// A Lua block can stop our parser before it reaches the ModSecurity setting.
// What it did not read must not pass for ModSecurity being switched off.
func TestModSecPartialParseKeepsInstalledRules(t *testing.T) {
	const lua = "# configuration file /etc/nginx/nginx.conf:\nhttp { init_by_lua_block { x = \"a\"..\"b\" }\n"
	f := newModSecHost(t, true)
	if _, err := f.m.Install(); err != nil {
		t.Fatal(err)
	}
	before := f.files()
	f.m.runner = modSecDump(lua + "server { modsecurity on; } }\n")
	if res, err := f.m.Install(); err == nil || res.Status != "fail" || errors.Is(err, ErrModSecRefused) {
		t.Errorf("undecided state: %+v, %v", res, err)
	}
	if after := f.files(); len(before) == 0 || !slices.Equal(before, after) {
		t.Fatalf("installed files %v, want %v", after, before)
	}
	// A server that never mentions it is not using it, and needs no warning.
	f = newModSecHost(t, true)
	f.m.runner = modSecDump(lua + "server { listen 80; } }\n")
	if res, err := f.m.Status(); err != nil || res.Status != "skipped" {
		t.Errorf("no ModSecurity: %+v, %v", res, err)
	}
}
