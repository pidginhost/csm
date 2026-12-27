//go:build linux

package daemon

import (
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/signatures"
)

func useShippedRules(t *testing.T) {
	t.Helper()
	previous := signatures.SetGlobal(signatures.NewScanner(filepath.Join("..", "..", "configs")))
	t.Cleanup(func() { signatures.SetGlobal(previous) })
}

// analyzedChecks writes body below a watched web root and returns what the
// analysis of that write reports.
func analyzedChecks(t *testing.T, name, body string) map[string]alert.Severity {
	t.Helper()
	root := eventFilterDir(t)
	fm := newDropperWiringTestMonitor(root, time.Minute)
	ch := make(chan alert.Finding, 32)
	fm.alertCh = ch
	fm.docRootPatterns = newWebRootSet([]string{root})
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	event, _ := fm.classifyEvent(path, openRawFd(t, path))
	fm.analyzeFile(event)
	return drainChecks(ch)
}

func TestCGIHeuristicDoesNotSkipSignatures(t *testing.T) {
	useShippedRules(t)
	const (
		shell      = "#!/usr/bin/perl\nuse Socket;\nsocket(S,PF_INET,SOCK_STREAM,0);\nconnect(S,$a);\nexec(\"/bin/sh\");\n"
		indicators = "# system( param( content_length base64_decode\n"
	)
	for _, tc := range []struct {
		name, body string
		want       map[string]alert.Severity
	}{
		{"cgi-bin/a.pl", shell, map[string]alert.Severity{"signature_match_realtime": alert.Critical}},
		{"images/a.pl", shell, map[string]alert.Severity{"signature_match_realtime": alert.Critical, "cgi_suspicious_location_realtime": alert.High}},
		{"cgi-bin/a.pl", shell + indicators, map[string]alert.Severity{"signature_match_realtime": alert.Critical, "cgi_backdoor_realtime": alert.Critical}},
		{"images/a.pl", shell + indicators, map[string]alert.Severity{"signature_match_realtime": alert.Critical, "cgi_backdoor_realtime": alert.Critical}},
		{"images/a.pl", "#!/usr/bin/perl\nprint \"ok\\n\";\n", map[string]alert.Severity{"cgi_suspicious_location_realtime": alert.High}},
	} {
		if got := analyzedChecks(t, tc.name, tc.body); !maps.Equal(got, tc.want) {
			t.Errorf("%s %.40q: findings %v, want %v", tc.name, tc.body, got, tc.want)
		}
	}
}

func TestCGISignatureInTemporaryDocumentRoot(t *testing.T) {
	useShippedRules(t)
	t.Setenv("TMPDIR", "/tmp")
	root := t.TempDir()
	path := filepath.Join(root, "images", "a.pl")
	if err := os.Mkdir(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	const body = "#!/usr/bin/perl\nuse Socket;\nsocket(S,PF_INET,SOCK_STREAM,0);\nconnect(S,$a);\nexec(\"/bin/sh\");\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	fm := newDropperWiringTestMonitor(root, time.Minute)
	ch := make(chan alert.Finding, 8)
	fm.alertCh = ch
	fm.docRootPatterns = newWebRootSet([]string{root})
	ev, admitted := fm.classifyEvent(path, openRawFd(t, path))
	if !admitted {
		t.Fatal("hosted script was filtered as a private temporary file")
	}
	fm.analyzeFile(ev)
	want := map[string]alert.Severity{"signature_match_realtime": alert.Critical, "cgi_suspicious_location_realtime": alert.High}
	if got := drainChecks(ch); !maps.Equal(got, want) {
		t.Fatalf("findings %v, want %v", got, want)
	}
}
