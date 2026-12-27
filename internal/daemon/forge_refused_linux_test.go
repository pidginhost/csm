package daemon

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/remotedata"
	"github.com/pidginhost/csm/internal/yara"
)

// A mirror that offers a signed but older Forge release cannot change the
// rules, and the operator hears about it.
func TestForgeUpdateReportsAnOlderRelease(t *testing.T) {
	const older = "/*\n * Creation Date: 2026-12-13\n */\nrule offered { condition: true }\n"
	const current = "/*\n * Creation Date: 2026-12-20\n */\nrule installed { condition: true }\n"
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	w, err := zw.Create("packages/core/yara-rules-core.yar")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(w, older); err != nil {
		t.Fatal(err)
	}
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	replies := map[string][]byte{
		"/latest":            []byte("20261227\n"),
		"/20261227/core.zip": archive.Bytes(),
	}
	replies["/20261227/core.zip.sig"] = ed25519.Sign(priv, archive.Bytes())
	transport := http.DefaultTransport
	http.DefaultTransport = botBudgetTransport(func(req *http.Request) (*http.Response, error) {
		body, ok := replies[req.URL.Path]
		if !ok {
			t.Errorf("unexpected request for %s", req.URL.Path)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: req}, nil
	})
	t.Cleanup(func() { http.DefaultTransport = transport })
	remotedata.SetReader(remotedata.InProcess{})
	t.Cleanup(func() { remotedata.SetReader(nil) })
	yara.SetActive(matchingFanotifyYARABackend{})
	t.Cleanup(func() { yara.SetActive(nil) })

	cfg := &config.Config{}
	cfg.Signatures.RulesDir = t.TempDir()
	cfg.Signatures.SigningKey = hex.EncodeToString(pub)
	cfg.Signatures.YaraForge.Tier = "core"
	cfg.Signatures.YaraForge.DownloadURL = "https://mirror.example/{version}/{tier}.zip"
	tier := filepath.Join(cfg.Signatures.RulesDir, "yara-forge-core.yar")
	if err = os.WriteFile(tier, []byte(current), 0o600); err != nil {
		t.Fatal(err)
	}
	d := New(cfg, nil, nil, "")
	d.doForgeUpdate()

	if got, err := os.ReadFile(tier); err != nil || string(got) != current {
		t.Errorf("installed tier = %q, %v; want it unchanged", got, err)
	}
	select {
	case f := <-d.alertCh:
		if f.Check != "signature_update_rollback" || f.Severity != alert.Critical || !strings.Contains(f.Message, "2026-12-13") {
			t.Errorf("finding = %+v", f)
		}
	default:
		t.Error("the refused release was only logged")
	}
}
