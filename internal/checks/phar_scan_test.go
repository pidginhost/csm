package checks

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phar/phartest"
	"github.com/pidginhost/csm/internal/yara"
)

// pharYARABackend has one rule: a proxy needs both of its halves.
type pharYARABackend struct{ deepYARATestBackend }

func (*pharYARABackend) ScanBytesChecked(data []byte) ([]yara.Match, error) {
	if bytes.Contains(data, []byte("socket_create")) && bytes.Contains(data, []byte("socket_connect")) {
		return []yara.Match{{RuleName: "proxy", Meta: map[string]string{"severity": "critical"}}}, nil
	}
	return nil, nil
}

func (b *pharYARABackend) ScanPharChecked(data []byte, whole bool) ([]yara.Match, error) {
	return yara.ScanPhar(data, whole, b.ScanBytesChecked)
}

func usePharBackend(t *testing.T) {
	t.Helper()
	yara.SetActive(&pharYARABackend{})
	t.Cleanup(func() { yara.SetActive(nil) })
}

const (
	pharProxy    = phartest.ProxyHead + phartest.ProxyTail
	pharProxyRow = "\nMatched inside the PHP archive: member \"lib/proxy.php\""
)

func pharWithProxy() string {
	return string(phartest.Archive{Members: []phartest.Member{{Name: "a.php", Data: "<?php\n"}, {Name: "lib/proxy.php", Data: pharProxy, Gzip: true}}}.Bytes())
}

func checkPharFindings(t *testing.T, findings []alert.Finding, bad string) {
	t.Helper()
	var hits []alert.Finding
	for _, f := range findings {
		if f.Check == "yara_match_scheduled" {
			hits = append(hits, f)
		}
	}
	if len(hits) != 1 || hits[0].FilePath != bad || hits[0].ContentSHA256 != FileContentSHA256(bad) || !strings.Contains(hits[0].Details, pharProxyRow) {
		t.Fatalf("findings = %+v, want one that names %s and its member", hits, bad)
	}
}

func TestDeepScanJudgesPharMembersAlone(t *testing.T) {
	root := t.TempDir()
	writeYARADeepFile(t, root, "vendor/bin/tool.phar", string(phartest.Vendored(false)))
	bad := writeYARADeepFile(t, root, "uploads/x.phar", pharWithProxy())
	usePharBackend(t)
	checkPharFindings(t, CheckYARADeep(context.Background(), &config.Config{AccountRoots: []string{root}}, nil), bad)
}

func TestAccountScanJudgesPharMembersAlone(t *testing.T) {
	root := filepath.Join(t.TempDir(), "home")
	withAccountHomeRoots(t, root)
	writeYARADeepFile(t, root, "alice/public_html/vendor/bin/tool.phar", string(phartest.Vendored(false)))
	bad := writeYARADeepFile(t, root, "alice/public_html/uploads/x.phar", pharWithProxy())
	usePharBackend(t)
	cfg := &config.Config{StatePath: t.TempDir()}
	checkPharFindings(t, RunAccountScanWithOptions(context.Background(), cfg, nil, "alice", FullScanOptions(cfg, false)), bad)
}

// Findings raised while an archive was one piece clear on the next re-check,
// and one on a real proxy stays.
func TestReverifyJudgesPharMembersAlone(t *testing.T) {
	root := t.TempDir()
	withQuarantineAllowedRoots(t, root)
	usePharBackend(t)
	for name, tc := range map[string]struct {
		content string
		clears  bool
	}{
		"tool.phar":  {string(phartest.Vendored(false)), true},
		"proxy.phar": {pharWithProxy(), false},
		"plain.php":  {pharProxy, false},
	} {
		path := writeYARADeepFile(t, root, name, tc.content)
		got := reverifyContentFinding(VerifyInput{Check: "yara_match_scheduled", Path: path, ContentSHA256: FileContentSHA256(path)})
		if !got.Checked || got.Resolved != tc.clears {
			t.Errorf("%s: %+v, want resolved=%v", name, got, tc.clears)
		}
	}
}
