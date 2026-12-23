//go:build linux

package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
)

// A fix that CSM refuses is not a server error: 422 says the target was not
// eligible and nothing changed. A fix that broke stays a 500. The quarantine
// may take any file below /tmp, so its refusals are tested in checks.
func TestRefusedFixInFoundSiteIsNotAServerError(t *testing.T) {
	fix := func(check string) func(*Server, http.ResponseWriter, alert.Finding) {
		return func(s *Server, w http.ResponseWriter, f alert.Finding) {
			body, _ := json.Marshal(map[string]string{"check": check, "message": f.Message, "file_path": f.FilePath, "key": f.Key()})
			s.apiFix(w, jsonPost("/api/v1/fix", string(body)))
		}
	}
	perf := func(call func(*Server, http.ResponseWriter, *http.Request)) func(*Server, http.ResponseWriter, alert.Finding) {
		return func(s *Server, w http.ResponseWriter, f alert.Finding) {
			body, _ := json.Marshal(map[string]string{"path": f.FilePath, "key": f.Key()})
			call(s, w, jsonPost("/", string(body)))
		}
	}
	message := func(prefix string) func(string) alert.Finding {
		return func(p string) alert.Finding { return alert.Finding{Message: prefix + p} }
	}
	for _, tc := range []struct {
		name, check, file, body string
		finding                 func(path string) alert.Finding
		call                    func(*Server, http.ResponseWriter, alert.Finding)
	}{
		{"permissions", "world_writable_php", "x.php", "<?php\n", message("World-writable PHP file: "), fix("world_writable_php")},
		{"htaccess injection", "htaccess_injection", ".htaccess", "AddHandler cgi-script .alfa\n", message("Injection: "), fix("htaccess_injection")},
		{"htaccess clean", "htaccess_handler_abuse", ".htaccess", "AddHandler cgi-script .alfa\n", message("Handler: "), fix("htaccess_handler_abuse")},
		{"error log", "perf_error_logs", "error_log", "noise\n", message("Bloated error_log: "), perf((*Server).apiPerfFixErrorLog)},
		{"display errors", "perf_wp_config", ".user.ini", "display_errors = On\n", func(p string) alert.Finding {
			return alert.Finding{Message: "display_errors enabled in production for a", Details: "File: " + p + ", Value: On"}
		}, perf((*Server).apiPerfFixDisplayErrors)},
	} {
		for _, state := range []struct {
			name string
			// change makes the site differ from the recorded one.
			change func(t *testing.T, root, site string, f *alert.Finding)
			code   int
			want   string
		}{
			{"replaced", func(t *testing.T, _, site string, f *alert.Finding) {
				if err := os.Rename(site, site+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.CopyFS(site, os.DirFS(site+".old")); err != nil {
					t.Fatal(err)
				}
			}, http.StatusUnprocessableEntity, "was replaced, moved or changed owner. Nothing was changed."},
			{"no longer served", func(t *testing.T, root, _ string, _ *alert.Finding) {
				if err := os.WriteFile(filepath.Join(root, "nginx.conf"), []byte("http {\n server {\n  root "+root+"/srv/b;\n }\n}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}, http.StatusUnprocessableEntity, "site discovery no longer finds a site in "},
			{"in no site", func(t *testing.T, root, _ string, f *alert.Finding) {
				if err := os.WriteFile(filepath.Join(root, "nginx.conf"), []byte("http {\n server {\n  root "+root+"/srv/b;\n }\n}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				f.Site = nil
			}, http.StatusUnprocessableEntity, "outside the allowed remediation roots"},
			{"file gone", func(t *testing.T, _, _ string, f *alert.Finding) {
				if err := os.Remove(f.FilePath); err != nil {
					t.Fatal(err)
				}
			}, http.StatusInternalServerError, ""},
		} {
			if tc.check == "htaccess_handler_abuse" && state.code == http.StatusInternalServerError {
				continue // This clean always called a missing file a refusal.
			}
			t.Run(tc.name+", "+state.name, func(t *testing.T) {
				root := plainHostSites(t)
				site := filepath.Join(root, "srv/a")
				path := filepath.Join(site, tc.file)
				t.Cleanup(checks.SetHtaccessBackupDirForTest(filepath.Join(t.TempDir(), "pre_clean")))
				if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0o666); err != nil {
					t.Fatal(err)
				}
				f := tc.finding(path)
				f.Check, f.Severity, f.FilePath, f.Site = tc.check, alert.Critical, path, siteBindingOf(t, site)
				state.change(t, root, site, &f)
				s := newTestServer(t, "tok")
				s.store.SetLatestFindings([]alert.Finding{f})
				w := httptest.NewRecorder()
				tc.call(s, w, f)
				if w.Code != state.code || !strings.Contains(w.Body.String(), state.want) {
					t.Errorf("answer %d %s, want %d with %q", w.Code, w.Body, state.code, state.want)
				}
				if state.code == http.StatusUnprocessableEntity {
					if data, err := os.ReadFile(path); err != nil || string(data) != tc.body {
						t.Errorf("file holds %q, %v", data, err)
					}
				}
			})
		}
	}
}
