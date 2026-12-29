//go:build linux

package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

func scanResponseFiles(t *testing.T, cfg *config.Config, st *state.Store, files ...alert.Finding) (map[string]alert.Finding, int) {
	t.Helper()
	got, _ := runParallel(cfg, st, []namedCheck{{"backdoor_binaries", func(context.Context, *config.Config, *state.Store) []alert.Finding {
		return files
	}}}, "deep", false)
	reported := map[string]alert.Finding{}
	for _, f := range got {
		if f.Check == "backdoor_binary" {
			reported[f.FilePath] = f
		}
	}
	return reported, responsePauses(got)
}

func storeForConfig(t *testing.T, cfg *config.Config) *state.Store {
	t.Helper()
	st, err := state.Open(cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestScanQuarantineHonorsSuppressions(t *testing.T) {
	cfg, homes := restoreFileResponseFixture(t, "")
	st := storeForConfig(t, cfg)
	kept := responseFile(t, homes, "alice", "kept", []byte("one"))
	moved := responseFile(t, homes, "alice", "moved", []byte("two"))
	if err := st.SaveSuppressions([]state.SuppressionRule{{Check: kept.Check, PathPattern: kept.FilePath}}); err != nil {
		t.Fatal(err)
	}

	reported, pauses := scanResponseFiles(t, cfg, st, kept, moved)

	assertResponseFile(t, kept.FilePath, []byte("one"))
	if exists(moved.FilePath) {
		t.Error("the unsuppressed file was not quarantined")
	}
	if pauses != 0 {
		t.Errorf("pause notices = %d for readable rules", pauses)
	}
	// Only a real response may cover the file for later detectors.
	if f, ok := reported[kept.FilePath]; !ok || f.AutoFileResponseEvaluated || f.Context != "" {
		t.Errorf("suppressed report = %+v, present %t; want it unchanged", f, ok)
	}
	if n := fileResponseAttempts(t, cfg.StatePath); n != 1 {
		t.Errorf("attempts = %d, want 1: a suppressed file must not use capacity", n)
	}
}

func TestScanQuarantineSkipsUnreadableSuppressions(t *testing.T) {
	cfg, homes := restoreFileResponseFixture(t, "")
	st := storeForConfig(t, cfg)
	f := responseFile(t, homes, "alice", "kit", []byte("one"))
	if err := os.WriteFile(filepath.Join(cfg.StatePath, "suppressions.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}

	other := responseFile(t, homes, "bob", "kit", []byte("two"))
	reported, pauses := scanResponseFiles(t, cfg, st, f, other)
	got := reported[f.FilePath]

	assertResponseFile(t, f.FilePath, []byte("one"))
	assertResponseFile(t, other.FilePath, []byte("two"))
	if pauses != 1 {
		t.Errorf("pause notices = %d for two files, want 1", pauses)
	}
	if !strings.Contains(got.Context, "cannot read suppression rules") {
		t.Errorf("context = %q, want the reason the file was left", got.Context)
	}
	if got.Key() != f.Key() {
		t.Error("the note changed the finding's identity")
	}
	// The dispatcher can offer the same report again.
	again := []alert.Finding{got}
	if actions := AutoQuarantineFiles(cfg, again); len(actions) != 0 {
		t.Errorf("a later pass acted: %+v", actions)
	}
	if again[0].Context != got.Context {
		t.Errorf("the note was repeated: %q", again[0].Context)
	}
}
