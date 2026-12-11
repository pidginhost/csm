package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/safepath"
)

// A normal editor saving at the instant of replacement must win. Inspect
// the spool as crond would while both versions are still staged.
func TestLoaderExchangePreservesConcurrentSave(t *testing.T) {
	spool := shellTestDir(t)
	withShellCleanRoots(t, t.TempDir(), spool)
	path := filepath.Join(spool, "alice")
	writeShellTestFile(t, path, testLoaderMarker+"\n", 0600)
	old := exchangeLoaderFile
	t.Cleanup(func() { exchangeLoaderFile = old })
	called := false
	const edit = "MAILTO=operator\n"
	exchangeLoaderFile = func(from *safepath.Dir, name string, to *safepath.Dir, target string) error {
		called = true
		entries, err := os.ReadDir(spool)
		if err != nil {
			return err
		}
		if len(entries) != 2 {
			t.Fatalf("expected live file and private staging directory: %v", entries)
		}
		for _, entry := range entries {
			if entry.Name() != "alice" && (!strings.HasPrefix(entry.Name(), ".") || !entry.IsDir()) {
				t.Fatalf("visible staging file %q", entry.Name())
			}
		}
		tmp := filepath.Join(spool, ".saving")
		writeShellTestFile(t, tmp, edit, 0600)
		if err := os.Rename(tmp, path); err != nil {
			return err
		}
		return old(from, name, to, target)
	}
	cfg := shellCleanConfig(t)
	actions := AutoCleanShellLoaders(cfg, []alert.Finding{{Check: "suspicious_crontab", Severity: alert.Critical, FilePath: path}})
	if !called {
		t.Fatal("exchange was not reached")
	}
	assertResponseFile(t, path, []byte(edit))
	assertShellResponseUnused(t, cfg)
	for _, a := range actions {
		if a.Severity == alert.Critical {
			t.Fatalf("reported applied: %v", a)
		}
	}
}

func TestLoaderContinuedLineStartsAtProducer(t *testing.T) {
	body := []byte("# keep\n \\\n" + testLoaderMarker + "\n")
	if hits := shellLoaderLines(body); len(hits) != 0 {
		t.Fatal("a marker cannot include a preceding physical line")
	}
}

func TestLoaderAfterShellInitialization(t *testing.T) {
	prefix := "# shell initialization\ncase $- in\n *i*) ;;\n *) return;;\nesac\nif ! [[ -d \"$HOME/bin\" ]]; then\n export EDITOR=vi\nfi\n"
	body := []byte(prefix + testLoaderMarker + "\n" + testLoaderLine() + "\n")
	if got := applyRangeRemoval(body, shellLoaderRanges(shellLoaderLines(body))); string(got) != prefix {
		t.Fatal("missed appended loader after shell initialization")
	}
}

func TestLoaderCrontabOtherPatternInsideHit(t *testing.T) {
	spool := shellTestDir(t)
	withShellCleanRoots(t, t.TempDir(), spool)
	path := filepath.Join(spool, "alice")
	body := testLoaderMarker + "\n* * * * * " + testLoaderLine() + " python -c\n"
	writeShellTestFile(t, path, body, 0600)
	cfg := shellCleanConfig(t)
	findings := makeAccountCrontabCheck("alice")(t.Context(), cfg, nil)
	AutoCleanShellLoaders(cfg, findings)
	assertResponseFile(t, path, []byte(body))
	assertShellResponseUnused(t, cfg)
}

func TestLoaderRollbackPreservesSecondEdit(t *testing.T) {
	spool := shellTestDir(t)
	withShellCleanRoots(t, t.TempDir(), spool)
	path := filepath.Join(spool, "alice")
	const before = "# one\n"
	const newer = "# two\n"
	const first = "# editor save\n"
	writeShellTestFile(t, path, before+testLoaderMarker+"\n", 0600)
	old := exchangeLoaderFile
	t.Cleanup(func() { exchangeLoaderFile = old })
	exchangeLoaderFile = func(from *safepath.Dir, n string, to *safepath.Dir, target string) error {
		info, err := from.Stat(n)
		if err != nil {
			return err
		}
		tmp := filepath.Join(spool, ".saving")
		writeShellTestFile(t, tmp, first, 0600)
		if err = os.Rename(tmp, path); err != nil {
			return err
		}
		if err = old(from, n, to, target); err != nil {
			return err
		}
		writeShellTestFile(t, path, newer, 0600)
		return os.Chtimes(path, info.ModTime(), info.ModTime())
	}
	cfg := shellCleanConfig(t)
	actions := AutoCleanShellLoaders(cfg, []alert.Finding{{Check: "suspicious_crontab", Severity: alert.Critical, FilePath: path}})
	assertResponseFile(t, path, []byte(newer))
	if len(actions) != 1 || actions[0].Severity != alert.Warning {
		t.Fatalf("expected a recovery warning, got %v", actions)
	}
	entries, err := os.ReadDir(spool)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			dir := filepath.Join(spool, entry.Name())
			if !strings.Contains(actions[0].Details, dir) {
				t.Fatal("missing recovery location")
			}
			assertResponseFile(t, filepath.Join(dir, "replacement"), []byte(first))
			return
		}
	}
	t.Fatal("original concurrent save was lost")
}
