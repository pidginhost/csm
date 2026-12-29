package checks

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/integration/webserver"
	"github.com/pidginhost/csm/internal/platform"
)

type fakeManagedModSec struct {
	status    string
	err       error
	digest    string
	installs  int
	reloads   int
	reloadErr error
}

func (f *fakeManagedModSec) Install() (webserver.Result, error) {
	f.installs++
	return webserver.Result{Status: f.status}, f.err
}
func (f *fakeManagedModSec) Reload() error { f.reloads++; return f.reloadErr }
func (f *fakeManagedModSec) Digest() (string, error) {
	return f.digest, nil
}

func withManagedModSec(t *testing.T, f *fakeManagedModSec) {
	t.Helper()
	old, oldNow := newManagedModSec, modsecRetryNow
	newManagedModSec = func(got platform.Info, _ []byte, _ func() error) (managedModSec, error) {
		if got.IsCPanel() {
			return nil, webserver.ErrModSecUnsupported
		}
		return f, nil
	}
	t.Cleanup(func() { newManagedModSec, modsecRetryNow = old, oldNow })
	fs := &mockOS{readFile: func(string) ([]byte, error) { return []byte("SecRule A B \"id:9900115\"\n"), nil }}
	withMockOS(t, fs)
}

var plainNginx = platform.Info{OS: platform.OSDebian, WebServer: platform.WSNginx}

func TestManagedModSecReloadsOnlyWhatIsNotActive(t *testing.T) {
	withReconcileStore(t)
	f := &fakeManagedModSec{status: "ok", digest: "one"}
	withManagedModSec(t, f)
	r := &ModSecReloadReconciler{}
	run := func(r *ModSecReloadReconciler) {
		t.Helper()
		if err := r.ReconcileManaged(plainNginx, ""); err != nil {
			t.Fatal(err)
		}
	}
	run(r)
	f.status = "no-op"
	run(r)
	if f.reloads != 0 {
		t.Fatalf("reloaded %d times although Install already did", f.reloads)
	}
	// A crash after the files were written leaves them current on disk and
	// unread by the web server.
	f.digest = "two"
	run(&ModSecReloadReconciler{})
	run(&ModSecReloadReconciler{})
	if f.reloads != 1 {
		t.Fatalf("reloads = %d, want one for the rules that were never read", f.reloads)
	}
}

func TestManagedModSecDoesNotRetryRefusedRulesEveryScan(t *testing.T) {
	withReconcileStore(t)
	f := &fakeManagedModSec{status: "fail", err: fmt.Errorf("%w: syntax", webserver.ErrModSecRefused)}
	withManagedModSec(t, f)
	now := time.Now()
	modsecRetryNow = func() time.Time { return now }
	r := &ModSecReloadReconciler{}
	for range 3 {
		if err := r.ReconcileManaged(plainNginx, ""); !errors.Is(err, webserver.ErrModSecRefused) {
			t.Fatalf("err = %v, want the refusal reported on every scan", err)
		}
	}
	if f.installs != 1 {
		t.Fatalf("installs = %d, want one attempt", f.installs)
	}
	now = now.Add(25 * time.Hour)
	_ = r.ReconcileManaged(plainNginx, "")
	if f.installs != 2 {
		t.Fatalf("installs = %d, want a new attempt the next day", f.installs)
	}
	// Anything CSM did not write is retried at once.
	f.err = errors.New("configuration test failed before any change")
	r = &ModSecReloadReconciler{}
	_ = r.ReconcileManaged(plainNginx, "")
	_ = r.ReconcileManaged(plainNginx, "")
	if f.installs != 4 {
		t.Fatalf("installs = %d, want 4", f.installs)
	}
}

func TestManagedModSecLeavesOperatorManagedRulesAlone(t *testing.T) {
	withReconcileStore(t)
	f := &fakeManagedModSec{status: "ok", digest: "one"}
	withManagedModSec(t, f)
	r := &ModSecReloadReconciler{}
	if err := r.ReconcileManaged(plainNginx, "/etc/nginx/modsec/own.conf"); err != nil || f.installs != 0 {
		t.Fatalf("installs = %d, %v, want none beside modsec.rules_file", f.installs, err)
	}
	if err := r.ReconcileManaged(plainNginx, "/etc/nginx/conf.d/csm-modsecurity.rules"); err != nil || f.installs != 1 {
		t.Fatalf("installs = %d, %v, want one for CSM's own path", f.installs, err)
	}
	if err := r.ReconcileManaged(platform.Info{OS: platform.OSAlma, Panel: platform.PanelCPanel, WebServer: platform.WSApache}, ""); err != nil || f.installs != 1 {
		t.Fatalf("installs = %d, %v, want cPanel left to its own section", f.installs, err)
	}
}

func TestCheckWAFStatusManagesPlainHosts(t *testing.T) {
	withReconcileStore(t)
	f := &fakeManagedModSec{status: "fail", err: errors.New("reload refused")}
	withManagedModSec(t, f)
	platform.ResetForTest()
	server := platform.WSNginx
	platform.SetOverrides(platform.Overrides{WebServer: &server})
	t.Cleanup(platform.ResetForTest)
	ctx := WithModSecReload(context.Background(), &ModSecReloadReconciler{})

	reported := false
	for _, finding := range CheckWAFStatus(ctx, &config.Config{}, nil) {
		reported = reported || finding.Check == "waf_status" && strings.Contains(finding.Details, "reload refused")
	}
	if f.installs != 1 || !reported {
		t.Fatalf("installs = %d, reported = %v", f.installs, reported)
	}
	CheckWAFStatus(ctx, &config.Config{Mode: "observe"}, nil)
	CheckWAFStatus(context.Background(), &config.Config{}, nil)
	if f.installs != 1 {
		t.Fatalf("installs = %d, want none in observe mode or from the command line", f.installs)
	}
}
