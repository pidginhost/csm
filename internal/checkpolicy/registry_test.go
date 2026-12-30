package checkpolicy

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestCheckRegistryHasNoDuplicates(t *testing.T) {
	seen := map[string]struct{}{}
	for _, c := range checkRegistry {
		if _, dup := seen[c.Name]; dup {
			t.Errorf("duplicate check name in registry: %q", c.Name)
		}
		seen[c.Name] = struct{}{}
	}
}

func TestCheckRegistryEveryEntryHasCategory(t *testing.T) {
	validCategories := map[string]struct{}{}
	for _, c := range checkCategoryOrder {
		validCategories[c] = struct{}{}
	}
	for _, c := range checkRegistry {
		if c.Category == "" {
			t.Errorf("check %q has empty category", c.Name)
			continue
		}
		if _, ok := validCategories[c.Category]; !ok {
			t.Errorf("check %q uses unknown category %q", c.Name, c.Category)
		}
	}
}

func TestPublicCheckInfosExcludesInternal(t *testing.T) {
	for _, c := range PublicCheckInfos() {
		if c.Internal {
			t.Errorf("PublicCheckInfos should not include internal check %q", c.Name)
		}
	}
}

// mail_spam_source is report only: the reporting node never blocks or
// challenges the sender, and no producer mints admission evidence from it.
func TestMailSpamSourceHasNoResponse(t *testing.T) {
	want := CheckInfo{Name: "mail_spam_source", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide}
	if got, ok := LookupCheck("mail_spam_source"); !ok || got != want {
		t.Fatalf("registry entry = %+v (found %v), want %+v", got, ok, want)
	}
	for _, p := range ProducerTable() {
		if slices.Contains(p.Spec.Checks, "mail_spam_source") {
			t.Errorf("producer %s lists mail_spam_source", p.Spec.ID)
		}
	}
}

func TestJSKeyloggerChecksHaveExpectedRegistryVisibility(t *testing.T) {
	dataflow, ok := LookupCheck("js_keylogger_dataflow")
	if !ok {
		t.Fatal("js_keylogger_dataflow missing from check registry")
	}
	if dataflow.Category != CategoryMalware || dataflow.Internal {
		t.Fatalf("js_keylogger_dataflow registry entry = %+v, want public malware finding", dataflow)
	}

	incomplete, ok := LookupCheck("js_taint_scan_incomplete")
	if !ok {
		t.Fatal("js_taint_scan_incomplete missing from check registry")
	}
	if incomplete.Category != CategoryMalware || !incomplete.Internal {
		t.Fatalf("js_taint_scan_incomplete registry entry = %+v, want internal malware status", incomplete)
	}
}

// Trimmed build paths omit the source location. Go starts tests in the
// package directory, so retain it before a test changes working directory.
var initialTestWorkingDirectory, initialTestWorkingDirectoryErr = os.Getwd()

// repoRootFromSource locates the repository from this file's own location,
// or the initial package directory when built with -trimpath.
func repoRootFromSource(t *testing.T) string {
	t.Helper()
	_, here, _, ok := runtime.Caller(0)
	dir := initialTestWorkingDirectory
	if ok && filepath.IsAbs(here) {
		dir = filepath.Dir(here)
	} else if initialTestWorkingDirectoryErr != nil {
		t.Fatalf("initial working directory: %v", initialTestWorkingDirectoryErr)
	}
	for ; ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		if filepath.Dir(dir) == dir {
			t.Fatalf("go.mod not found above %s", here)
		}
	}
}
