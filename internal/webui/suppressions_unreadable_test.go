package webui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/state"
)

// Unreadable rules must not look like an empty rule list, neither on the
// Rules page nor in an export. Findings are listed without the filter.
func TestUnreadableSuppressionsAreReported(t *testing.T) {
	s := newTestServer(t, "tok")
	dir := t.TempDir()
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	s.store = st
	s.store.SetLatestFindings([]alert.Finding{{Check: "webshell", Severity: alert.Critical, Message: "test", FilePath: "/home/alice/public_html/x.php"}})
	if err = os.WriteFile(filepath.Join(dir, "suppressions.json"), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	for path, handler := range map[string]http.HandlerFunc{
		"/api/v1/suppressions": s.apiSuppressions,
		"/api/v1/export":       s.apiExport,
	} {
		w := httptest.NewRecorder()
		handler(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "suppression rules") {
			t.Errorf("GET %s: %d %s, want a 500 that names the rules", path, w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	s.apiFindingsEnriched(w, httptest.NewRequest(http.MethodGet, "/api/v1/findings/enriched", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "/home/alice/public_html/x.php") {
		t.Errorf("findings: %d %s, want the finding listed", w.Code, w.Body.String())
	}
}
