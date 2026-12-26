package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/workerproc"
)

type forgeFakeBackend struct {
	reloadErr error
	count     int
	reloads   int
}

func (f *forgeFakeBackend) Reload() error  { f.reloads++; return f.reloadErr }
func (f *forgeFakeBackend) RuleCount() int { return f.count }

// A Forge tier that compiles alone but fails the merged reload used to stay
// on disk with a stderr line only: the live rules survived, but the next
// worker restart compiled the same directory, failed, and ran with zero
// rules until an operator deleted the file by hand. A failed merged reload
// is rolled back and alerted exactly like a rule-count collapse.
func TestSettleForgeInstallRollsBackWhenMergedReloadFails(t *testing.T) {
	rulesDir := t.TempDir()
	forgeFile := filepath.Join(rulesDir, "yara-forge-core.yar")
	if err := os.WriteFile(forgeFile, []byte("rule forge_conflict { condition: true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := New(&config.Config{}, nil, nil, "")
	backend := &forgeFakeBackend{reloadErr: errors.New("duplicate identifier forge_conflict"), count: 0}

	if ok := d.settleForgeInstall(backend, forgeFile, 5000, nil); ok {
		t.Fatal("failed merged reload reported as a settled install")
	}
	if _, err := os.Stat(forgeFile); !os.IsNotExist(err) {
		t.Fatalf("non-compiling tier left on disk: %v", err)
	}
	if backend.reloads < 2 {
		t.Fatalf("backend reloaded %d time(s); the rollback must reload after removing the file", backend.reloads)
	}
	select {
	case f := <-d.alertCh:
		if f.Check != "yara_forge_rollback" || f.Severity != alert.Critical {
			t.Fatalf("finding = %s/%s, want yara_forge_rollback/Critical", f.Check, f.Severity)
		}
	default:
		t.Fatal("no rollback finding emitted")
	}
}

// The count-collapse rollback keeps its behaviour under the shared path.
func TestSettleForgeInstallRollsBackOnCountCollapse(t *testing.T) {
	rulesDir := t.TempDir()
	forgeFile := filepath.Join(rulesDir, "yara-forge-core.yar")
	if err := os.WriteFile(forgeFile, []byte("rule x { condition: true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := New(&config.Config{}, nil, nil, "")
	backend := &forgeFakeBackend{count: 146}
	if ok := d.settleForgeInstall(backend, forgeFile, 5227, nil); ok {
		t.Fatal("count collapse reported as settled")
	}
	if _, err := os.Stat(forgeFile); !os.IsNotExist(err) {
		t.Fatalf("collapsed tier left on disk: %v", err)
	}
}

// A merged reload that fails because the compile worker could not run says
// nothing about the rules: the tier stays on disk, the version is not
// recorded so the next cycle tries again, and no rollback is reported.
func TestSettleForgeInstallKeepsTierOnWorkerFailure(t *testing.T) {
	rulesDir := t.TempDir()
	forgeFile := filepath.Join(rulesDir, "yara-forge-core.yar")
	if err := os.WriteFile(forgeFile, []byte("rule forge_ok { condition: true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := New(&config.Config{}, nil, nil, "")
	backend := &forgeFakeBackend{reloadErr: fmt.Errorf("yara compile worker: %w: systemd-run failed", workerproc.ErrSpawn)}

	if ok := d.settleForgeInstall(backend, forgeFile, 5000, nil); ok {
		t.Fatal("a reload the compile worker never ran reported a settled install")
	}
	if _, err := os.Stat(forgeFile); err != nil {
		t.Fatalf("tier removed after a compile worker failure: %v", err)
	}
	select {
	case f := <-d.alertCh:
		if f.Check == "yara_forge_rollback" {
			t.Fatalf("a compile worker failure was reported as a rollback: %s", f.Message)
		}
	default:
		t.Fatal("a compile worker failure after a Forge install raised no finding")
	}
}

// dirBackend loads whatever the rules directory holds and refuses content
// that carries the word conflict.
type dirBackend struct {
	dir    string
	loaded map[string]string
}

func (b *dirBackend) Reload() error {
	next := map[string]string{}
	paths, _ := filepath.Glob(filepath.Join(b.dir, "*.yar"))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), "conflict") {
			return errors.New("duplicate identifier")
		}
		next[filepath.Base(path)] = string(data)
	}
	b.loaded = next
	return nil
}
func (b *dirBackend) RuleCount() int { return len(b.loaded) }

// A release that cannot load must not cost the host the Forge rules it
// already ran, whether it replaced them or came with a tier change.
func TestForgeRollbackRestoresPreviousRules(t *testing.T) {
	for _, tc := range []struct {
		name, oldTier, oldRules string
		want                    map[string]string
	}{
		{"same tier", "core", "rule good {}", map[string]string{"malware.yar": "rule own {}", "yara-forge-core.yar": "rule good {}"}},
		{"tier change", "full", "rule good {}", map[string]string{"malware.yar": "rule own {}", "yara-forge-full.yar": "rule good {}"}},
		{"previous no longer loads", "core", "rule old_conflict {}", map[string]string{"malware.yar": "rule own {}"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, rules string) string {
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, []byte(rules), 0o600); err != nil {
					t.Fatal(err)
				}
				return path
			}
			write("malware.yar", "rule own {}")
			old := write("yara-forge-"+tc.oldTier+".yar", tc.oldRules)
			previous, err := readForgeTiers(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(old); err != nil {
				t.Fatal(err)
			}
			installed := write("yara-forge-core.yar", "rule new_conflict {}")

			d := New(&config.Config{}, nil, nil, "")
			backend := &dirBackend{dir: dir}
			if d.settleForgeInstall(backend, installed, 1, previous) {
				t.Fatal("a release that does not load was settled")
			}
			if !reflect.DeepEqual(backend.loaded, tc.want) {
				t.Fatalf("loaded rules = %v, want %v", backend.loaded, tc.want)
			}
			if err := backend.Reload(); err != nil || !reflect.DeepEqual(backend.loaded, tc.want) {
				t.Fatalf("the next start loads %v (%v), want %v", backend.loaded, err, tc.want)
			}
			if f := <-d.alertCh; f.Check != "yara_forge_rollback" {
				t.Fatalf("finding = %s, want yara_forge_rollback", f.Check)
			}
		})
	}
}
