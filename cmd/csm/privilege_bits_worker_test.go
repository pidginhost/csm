package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/platform"
)

const privilegeBitsRequestBody = `{"files":[{"path":"/usr/bin/x","package":"sudo"}]}`

func TestPrivilegeBitsWorkerRefusesBeforeReading(t *testing.T) {
	for name, tc := range map[string]struct {
		euid int
		args []string
	}{
		"not root":       {1000, []string{"privilege-bits-worker"}},
		"no command":     {0, nil},
		"other command":  {0, []string{"hardening-apply-worker"}},
		"extra argument": {0, []string{"privilege-bits-worker", "--force"}},
	} {
		t.Run(name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			calls := 0
			code := privilegeBitsWorker(tc.euid, tc.args, strings.NewReader(privilegeBitsRequestBody), &out, &errOut,
				func([]checks.PrivilegeBitsFile) ([]checks.PrivilegeBitsResult, error) { calls++; return nil, nil })
			if code != 1 || calls != 0 || out.Len() != 0 || !strings.Contains(errOut.String(), "requires root") {
				t.Errorf("code=%d calls=%d out=%q err=%q", code, calls, out.String(), errOut.String())
			}
		})
	}
}

func TestPrivilegeBitsWorkerWritesResults(t *testing.T) {
	var out, errOut bytes.Buffer
	code := privilegeBitsWorker(0, []string{"privilege-bits-worker", "--config", "/etc/csm/csm.yaml"}, strings.NewReader(privilegeBitsRequestBody), &out, &errOut,
		func(files []checks.PrivilegeBitsFile) ([]checks.PrivilegeBitsResult, error) {
			return []checks.PrivilegeBitsResult{{Path: files[0].Path, Status: "applied"}}, nil
		})
	if code != 0 || strings.TrimSpace(out.String()) != `{"results":[{"path":"/usr/bin/x","status":"applied"}]}` || errOut.Len() != 0 {
		t.Errorf("code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
}

func TestPrivilegeBitsWorkerReportsFailure(t *testing.T) {
	var out, errOut bytes.Buffer
	code := privilegeBitsWorker(0, []string{"privilege-bits-worker"}, strings.NewReader(privilegeBitsRequestBody), &out, &errOut,
		func([]checks.PrivilegeBitsFile) ([]checks.PrivilegeBitsResult, error) {
			return nil, errors.New("loading config: missing")
		})
	if code != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), "loading config") {
		t.Errorf("code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
}

func TestPrivilegeBitsLogWithUnsetSecret(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf.d")
	if err := os.Mkdir(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "csm.yaml")
	t.Setenv("CSM_TEST_UNSET_VERDICT", "")
	body := "auto_response:\n  enabled: true\n  enforce_permissions: true\n  dry_run: false\n" +
		"  verdict_callback:\n    enabled: true\n    url: https://panel.example.test/verdict\n    hmac_secret_env: CSM_TEST_UNSET_VERDICT\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	fragment := "alerts:\n  audit_log:\n    file:\n      path: " + filepath.Join(dir, "audit.jsonl") + "\n"
	if err := os.WriteFile(filepath.Join(confDir, "logs.yaml"), []byte(fragment), 0o600); err != nil {
		t.Fatal(err)
	}
	original := os.Args
	platform.ResetForTest()
	t.Cleanup(func() {
		os.Args = original
		actionlog.SetSink(nil, "")
		platform.ResetForTest()
	})
	os.Args = []string{"csm", checks.PrivilegeBitsWorkerCommand, "--config", cfgPath, "--config-dir", confDir}
	if _, err := tryLoadConfigLite(); err == nil {
		t.Fatal("ordinary load should require the unset secret")
	}
	target := filepath.Join(dir, "not-packaged")
	results, err := removePrivilegeBitsWithConfig([]checks.PrivilegeBitsFile{{Path: target, Package: "sudo"}})
	if err != nil || len(results) != 1 || results[0].Status != "refused" {
		t.Fatalf("worker got %+v, %v", results, err)
	}
	want := actionlog.DefaultPath(dir)
	records, err := readActionLog(want, actionFilter{limit: 1})
	if err != nil || len(records) != 1 || records[0].Target != target || records[0].Actor != actionlog.Daemon {
		t.Fatalf("worker log got %+v, %v", records, err)
	}
	if got := actionLogFile(); got != want {
		t.Fatalf("action reader uses %q, want %q", got, want)
	}
}

func TestPrivilegeBitsWorkerRespectsCurrentPolicy(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "csm.conf")
	body := "auto_response:\n  enabled: true\n  enforce_permissions: true\n  dry_run: true\nalerts:\n  audit_log:\n    file:\n      path: " + filepath.Join(dir, "audit.jsonl") + "\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	original := os.Args
	platform.ResetForTest()
	t.Cleanup(func() {
		os.Args = original
		actionlog.SetSink(nil, "")
		platform.ResetForTest()
	})
	os.Args = []string{"csm", checks.PrivilegeBitsWorkerCommand, "--config", cfgPath, "--config-dir", dir}
	if results, err := removePrivilegeBitsWithConfig([]checks.PrivilegeBitsFile{{Path: filepath.Join(dir, "not-packaged"), Package: "sudo"}}); err == nil || !strings.Contains(err.Error(), "current configuration") || len(results) != 0 {
		t.Fatalf("worker ran under dry run: %+v, %v", results, err)
	}
}
