package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func withVirtualPatchCLISeams(t *testing.T) {
	t.Helper()
	oldLoad := virtualPatchLoadConfig
	oldEUID := virtualPatchEUID
	oldTimeout := virtualPatchTimeout
	oldScan := virtualPatchScan
	oldApply := virtualPatchApply
	t.Cleanup(func() {
		virtualPatchLoadConfig = oldLoad
		virtualPatchEUID = oldEUID
		virtualPatchTimeout = oldTimeout
		virtualPatchScan = oldScan
		virtualPatchApply = oldApply
	})
	virtualPatchLoadConfig = func() *config.Config {
		cfg := &config.Config{}
		cfg.AutoResponse.VirtualPatchExposedFiles = config.VirtualPatchManual
		return cfg
	}
	virtualPatchEUID = func() int { return 0 }
}

func TestRunVirtualPatchCommandRequiresRootBeforeScan(t *testing.T) {
	for _, args := range [][]string{nil, {"--apply"}} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			withVirtualPatchCLISeams(t)
			virtualPatchEUID = func() int { return 1000 }
			scanned := false
			virtualPatchScan = func(context.Context, *config.Config) ([]alert.Finding, []string) {
				scanned = true
				return nil, nil
			}
			var stderr bytes.Buffer
			if code := runVirtualPatchCommand(args, &stderr); code != 1 {
				t.Fatalf("exit code = %d, want 1", code)
			}
			if scanned {
				t.Fatal("non-root command should fail before the expensive scan")
			}
			if !strings.Contains(stderr.String(), "must run as root") {
				t.Fatalf("missing root error: %s", stderr.String())
			}
		})
	}
}

func TestRunVirtualPatchCommandProcessesConfirmedPartialResults(t *testing.T) {
	withVirtualPatchCLISeams(t)
	virtualPatchTimeout = time.Millisecond
	want := alert.Finding{Check: "web_exposed_config_leak", FilePath: filepath.Join(t.TempDir(), ".env")}
	virtualPatchScan = func(ctx context.Context, _ *config.Config) ([]alert.Finding, []string) {
		<-ctx.Done()
		return []alert.Finding{want}, nil
	}
	applied := false
	virtualPatchApply = func(_ *config.Config, findings []alert.Finding, apply bool) []alert.Finding {
		if apply && len(findings) == 1 && findings[0].FilePath == want.FilePath {
			applied = true
		}
		return []alert.Finding{{Message: "VIRTUAL-PATCH: denied HTTP access to " + want.FilePath}}
	}
	var stderr bytes.Buffer
	if code := runVirtualPatchCommand([]string{"--apply"}, &stderr); code != 1 {
		t.Fatalf("timed-out scan exit code = %d, want 1", code)
	}
	if !applied {
		t.Fatal("confirmed results returned before timeout were not applied")
	}
	if !strings.Contains(stderr.String(), "Scan incomplete") {
		t.Fatalf("timeout was not reported: %s", stderr.String())
	}
}

// Confirmed files are still handled, but a scan that left something out must
// not look finished. Accounts choose the names, so they are printed quoted.
func TestRunVirtualPatchCommandNamesWhatTheScanLeftOut(t *testing.T) {
	withVirtualPatchCLISeams(t)
	left := []string{"/home/a/public_html", "/home/b/public_html/x\nScan complete\x1b[2J.sql"}
	virtualPatchScan = func(context.Context, *config.Config) ([]alert.Finding, []string) {
		return []alert.Finding{{Check: "web_exposed_config_leak", FilePath: "/home/c/.env"}}, left
	}
	applied := 0
	virtualPatchApply = func(_ *config.Config, findings []alert.Finding, apply bool) []alert.Finding {
		if apply {
			applied += len(findings)
		}
		return nil
	}
	var stderr bytes.Buffer
	if code := runVirtualPatchCommand([]string{"--apply"}, &stderr); code != 1 || applied != 1 {
		t.Errorf("exit code = %d with %d findings applied, want 1 with 1", code, applied)
	}
	out := stderr.String()
	for _, want := range []string{"Scan incomplete", `"/home/a/public_html"`, `x\nScan complete\x1b[2J.sql`} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	left = nil
	stderr.Reset()
	if code := runVirtualPatchCommand([]string{"--apply"}, &stderr); code != 0 || strings.Contains(stderr.String(), "incomplete") {
		t.Errorf("complete scan: exit code = %d, output:\n%s", code, stderr.String())
	}
}

func TestRunVirtualPatchCommandReturnsFailureWhenAnActionFails(t *testing.T) {
	withVirtualPatchCLISeams(t)
	virtualPatchScan = func(context.Context, *config.Config) ([]alert.Finding, []string) {
		return []alert.Finding{{Check: "web_exposed_config_leak", FilePath: "/home/a/.env"}}, nil
	}
	virtualPatchApply = func(*config.Config, []alert.Finding, bool) []alert.Finding {
		return []alert.Finding{{Message: "VIRTUAL-PATCH failed: /home/a/.env"}}
	}
	var stderr bytes.Buffer
	if code := runVirtualPatchCommand([]string{"--apply"}, &stderr); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if strings.Contains(stderr.String(), "Rollback records saved") {
		t.Fatalf("failure incorrectly claimed a rollback backup: %s", stderr.String())
	}
}

func TestRunVirtualPatchCommandPrintsPreviewsAndFailsAnUnrenderableOne(t *testing.T) {
	withVirtualPatchCLISeams(t)
	virtualPatchScan = func(context.Context, *config.Config) ([]alert.Finding, []string) {
		return []alert.Finding{{Check: "web_exposed_config_leak", FilePath: "/home/a/.env"}}, nil
	}
	virtualPatchApply = func(_ *config.Config, _ []alert.Finding, apply bool) []alert.Finding {
		if apply {
			t.Fatal("a preview must not apply")
		}
		return []alert.Finding{
			{Message: "VIRTUAL-PATCH (preview): would deny HTTP access to /home/a/.env", Details: "+++ /home/a/.htaccess\n+Require all denied\x1b[2J\n"},
			{Message: "VIRTUAL-PATCH preview failed: /home/b/.env", Details: "binary content"},
		}
	}
	var stderr bytes.Buffer
	if code := runVirtualPatchCommand(nil, &stderr); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	out := stderr.String()
	for _, want := range []string{"+Require all denied\\x1b[2J", "binary content"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.ContainsRune(out, '\x1b') {
		t.Errorf("output carries a raw escape: %q", out)
	}
}

func TestVirtualPatchPreviewReportsOutputFailure(t *testing.T) {
	withVirtualPatchCLISeams(t)
	virtualPatchScan = func(context.Context, *config.Config) ([]alert.Finding, []string) { return nil, nil }
	virtualPatchApply = func(*config.Config, []alert.Finding, bool) []alert.Finding {
		return []alert.Finding{{Message: "VIRTUAL-PATCH (preview)", Details: "diff"}}
	}
	if code := runVirtualPatchCommand(nil, failedPreviewWriter{}); code == 0 {
		t.Fatal("reported success without delivering preview")
	}
}
