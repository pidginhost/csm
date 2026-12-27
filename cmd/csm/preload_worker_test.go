package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/platform"
)

func TestPreloadWorkerCallers(t *testing.T) {
	const request = `{"known":["/k.so"]}`
	for name, tc := range map[string]struct {
		euid    int
		args    []string
		fail    error
		code    int
		out     string
		message string
	}{
		"root":           {0, []string{"preload-worker", "--config", "/etc/csm/csm.yaml"}, nil, 0, `{"status":"applied","removed":["/x.so"]}`, ""},
		"not root":       {1000, []string{"preload-worker"}, nil, 1, "", "requires root"},
		"other command":  {0, []string{"hardening-apply-worker"}, nil, 1, "", "requires root"},
		"extra argument": {0, []string{"preload-worker", "--force"}, nil, 1, "", "requires root"},
		"failure":        {0, []string{"preload-worker"}, errors.New("loading config: missing"), 1, "", "loading config"},
	} {
		t.Run(name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := preloadWorker(tc.euid, tc.args, strings.NewReader(request), &out, &errOut, func(req checks.PreloadRequest) (checks.PreloadResult, error) {
				if strings.Join(req.Known, " ") != "/k.so" {
					t.Errorf("request = %+v", req)
				}
				return checks.PreloadResult{Status: "applied", Removed: []string{"/x.so"}}, tc.fail
			})
			if code != tc.code || strings.TrimSpace(out.String()) != tc.out || !strings.Contains(errOut.String(), tc.message) {
				t.Errorf("code=%d out=%q err=%q", code, out.String(), errOut.String())
			}
		})
	}
}

// The configuration can have changed since the daemon asked.
func TestPreloadWorkerObeysTheCurrentConfiguration(t *testing.T) {
	original := os.Args
	t.Cleanup(func() { os.Args = original; platform.ResetForTest() })
	for _, settings := range []string{
		"enabled: false\n  quarantine_files: true\n  dry_run: false",
		"enabled: true\n  quarantine_files: false\n  dry_run: false",
		"enabled: true\n  quarantine_files: true\n  dry_run: true",
	} {
		path := filepath.Join(t.TempDir(), "csm.yaml")
		if err := os.WriteFile(path, []byte("auto_response:\n  "+settings+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		platform.ResetForTest()
		os.Args = []string{"csm", checks.PreloadWorkerCommand, "--config", path}
		if got, err := removePreloadWithConfig(checks.PreloadRequest{}); err == nil || !strings.Contains(err.Error(), "does not permit") {
			t.Errorf("%q: result %+v, err %v", settings, got, err)
		}
		// Entries that are off the list go back whatever the settings are.
		if got, err := removePreloadWithConfig(checks.PreloadRequest{Finish: true}); err != nil || got.Status == "" {
			t.Errorf("%q: finish: result %+v, err %v", settings, got, err)
		}
	}
}

func TestPreloadWorkerHonorsNewSuppression(t *testing.T) {
	original := os.Args
	t.Cleanup(func() { os.Args = original; platform.ResetForTest() })
	dir := t.TempDir()
	path := filepath.Join(dir, "csm.yaml")
	if err := os.WriteFile(path, []byte("state_path: "+dir+"\nauto_response:\n  enabled: true\n  quarantine_files: true\n  dry_run: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "suppressions.json"), []byte(`[{"check":"sensitive_file_modified","path_pattern":"/etc/ld.so.preload"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	platform.ResetForTest()
	os.Args = []string{"csm", checks.PreloadWorkerCommand, "--config", path}
	if _, err := preloadWorkerConfig(); err == nil || err.Error() != "preload change is suppressed" {
		t.Errorf("expected suppression, got %v", err)
	}
}

func TestPreloadFinishWhenConfigDisappears(t *testing.T) {
	original := os.Args
	t.Cleanup(func() { os.Args = original; platform.ResetForTest() })
	os.Args = []string{"csm", checks.PreloadWorkerCommand, "--config", filepath.Join(t.TempDir(), "missing.yaml")}
	if _, err := removePreloadWithConfig(checks.PreloadRequest{}); err == nil {
		t.Fatal("authorized a removal without config")
	}
	if got, err := removePreloadWithConfig(checks.PreloadRequest{Finish: true}); err != nil || got.Status == "" {
		t.Fatalf("rollback unavailable: %+v %v", got, err)
	}
}

func TestPreloadWorkerRequiresIndependentConfirmation(t *testing.T) {
	original := os.Args
	t.Cleanup(func() { os.Args = original; platform.ResetForTest() })
	dir := t.TempDir()
	path := filepath.Join(dir, "csm.yaml")
	if err := os.WriteFile(path, []byte("state_path: "+dir+"\nauto_response:\n  enabled: true\n  quarantine_files: true\n  dry_run: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	platform.ResetForTest()
	os.Args = []string{"csm", checks.PreloadWorkerCommand, "--config", path}
	if _, err := removePreloadWithConfig(checks.PreloadRequest{}); err == nil || !strings.Contains(err.Error(), "independent confirmation") {
		t.Fatalf("missing hold: got %v", err)
	}
	if err := os.Symlink(filepath.Join(dir, "missing"), filepath.Join(dir, "suppressions.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := preloadWorkerConfig(); err == nil {
		t.Error("allowed unsafe suppression file")
	}
}
