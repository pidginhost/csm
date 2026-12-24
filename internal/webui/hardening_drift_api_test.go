package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
)

const hardeningDriftKey = "_hardening_drift"

// The page and the daily audit change the same settings, report and history.
func TestHardeningActionsRefuseWhileDailyAuditRuns(t *testing.T) {
	s := newTestServer(t, "tok")
	s.hardeningApply = func(context.Context, *config.Config, checks.HardeningApplyRequest) ([]checks.HardeningFixResult, error) {
		t.Error("applied during the daily audit")
		return nil, nil
	}
	s.hardeningUndo = func(context.Context, *config.Config, string) (checks.HardeningFixResult, error) {
		t.Error("undid during the daily audit")
		return checks.HardeningFixResult{}, nil
	}
	unlock, ok := checks.LockHardening()
	if !ok {
		t.Fatal("could not take the hardening lock")
	}
	run := httptest.NewRecorder()
	s.apiHardeningRun(run, httptest.NewRequest(http.MethodPost, "/api/v1/hardening/run", nil))
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"run":   run,
		"apply": postHardeningApply(t, s, `{"category":"ssh"}`),
		"undo":  postHardeningUndo(t, s, `{"name":"ssh_use_dns"}`),
	} {
		if rec.Code != http.StatusConflict {
			t.Errorf("%s: status %d, want 409", name, rec.Code)
		}
	}
	unlock()
	if !s.acquireScan() {
		t.Fatal("a refused request kept the scan slot")
	}
	s.releaseScan()
}

func TestHardeningActionsReleaseTheDailyAudit(t *testing.T) {
	s := newTestServer(t, "tok")
	s.hardeningApply = func(context.Context, *config.Config, checks.HardeningApplyRequest) ([]checks.HardeningFixResult, error) {
		return nil, nil
	}
	postHardeningApply(t, s, `{"category":"ssh"}`)
	unlock, ok := checks.LockHardening()
	if !ok {
		t.Fatal("the page kept the lock")
	}
	unlock()
}

// The daily audit must not apply again what the operator undid. A refused or
// failed undo leaves the fix in place, and with it the history.
func TestHardeningUndoDropsDriftHistory(t *testing.T) {
	for status, kept := range map[string]bool{"undone": false, "refused": true, "failed": true} {
		t.Run(status, func(t *testing.T) {
			s := newTestServer(t, "tok")
			withUndoActionSink(t)
			saveUndoTestReport(t)
			if err := s.store.SetRawAndSave(hardeningDriftKey, `{"ssh_use_dns":{"value":"UseDNS no"},"ssh_port":{"value":"2222"}}`); err != nil {
				t.Fatal(err)
			}
			s.hardeningUndo = func(context.Context, *config.Config, string) (checks.HardeningFixResult, error) {
				return checks.HardeningFixResult{Name: "ssh_use_dns", Status: status}, nil
			}
			if rec := postHardeningUndo(t, s, `{"name":"ssh_use_dns"}`); rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
			}
			raw, _ := s.store.GetRaw(hardeningDriftKey)
			if strings.Contains(raw, "ssh_use_dns") != kept || !strings.Contains(raw, "ssh_port") {
				t.Fatalf("history after %s = %s", status, raw)
			}
		})
	}
}

func TestHardeningApplyStartsDriftHistory(t *testing.T) {
	s := newTestServer(t, "tok")
	saveUndoTestReport(t)
	var passing string
	for _, r := range checks.RunHardeningAudit(s.liveCfg()).Results {
		if r.Status == "pass" && !r.NotChecked {
			passing = r.Name
			break
		}
	}
	if passing == "" {
		t.Skip("no check passes on this host")
	}
	s.hardeningApply = func(context.Context, *config.Config, checks.HardeningApplyRequest) ([]checks.HardeningFixResult, error) {
		return []checks.HardeningFixResult{{Name: passing, Status: "applied"}}, nil
	}
	if rec := postHardeningApply(t, s, `{"category":"ssh"}`); rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if raw, _ := s.store.GetRaw(hardeningDriftKey); !strings.Contains(raw, `"`+passing+`"`) {
		t.Fatalf("history = %s, want %s", raw, passing)
	}
}
