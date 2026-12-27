package daemon

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
)

func TestEximAuditWriterLazyWhenFreezeDisabled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	cfg := &config.Config{}
	cfg.AutoResponse.PHPRelay.Freeze = nil // default; PHPRelayFreezeEnabled => false

	w := eximAuditWriterAt(cfg, path)
	if _, ok := w.(*lazyEximAuditWriter); !ok {
		t.Fatalf("freeze disabled must return lazy writer, got %T", w)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("freeze disabled must not create audit file at startup at %q (err=%v)", path, err)
	}

	a := newStructuredAuditor(w)
	a.Write(auditEntry{Ts: time.Unix(1, 0), MsgID: "11abcdefghij1234", Action: "thaw"})

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("lazy audit writer must create file on first real audit entry: %v", err)
	}
	if !strings.Contains(string(data), `"action":"thaw"`) {
		t.Fatalf("audit file missing thaw entry: %s", data)
	}
}

func TestEximAuditWriterOpensFileWhenFreezeEnabled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	cfg := &config.Config{}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.PHPRelay.Freeze = boolPtr(true)

	w := eximAuditWriterAt(cfg, path)
	if w == io.Discard {
		t.Fatal("freeze enabled must not return io.Discard")
	}
	if closer, ok := w.(io.Closer); ok {
		t.Cleanup(func() { _ = closer.Close() })
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("freeze enabled must open audit file at %q (err=%v)", path, err)
	}
}

func TestPHPRelayThawAuditsWhenFreezeDisabled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	cfg := &config.Config{}
	cfg.AutoResponse.PHPRelay.Freeze = nil

	c := &PHPRelayController{
		runner:  &fakeRunner{onRun: func() {}},
		eximBin: "/usr/sbin/exim",
		auditor: newStructuredAuditor(eximAuditWriterAt(cfg, path)),
	}

	_, err := c.Thaw(context.Background(), control.PHPRelayThawRequest{MsgID: "11abcdefghij1234"})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("manual thaw must create audit log even when freeze is disabled: %v", err)
	}
	out := string(data)
	if !strings.Contains(out, `"action":"thaw"`) || !strings.Contains(out, `"msg_id":"11abcdefghij1234"`) {
		t.Fatalf("manual thaw audit entry missing fields: %s", out)
	}
}

// A crash or a full disk can cut the last audit line short, before the start
// or while the daemon holds the log open. The next record must start its own
// line, or both are lost.
func TestEximAuditSurvivesATornLine(t *testing.T) {
	for _, freeze := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		tear := func() {
			t.Helper()
			f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteString(`{"action":"cu`); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
		}
		tear()
		cfg := &config.Config{}
		cfg.AutoResponse.Enabled = freeze
		cfg.AutoResponse.PHPRelay.Freeze = boolPtr(freeze)
		a := newStructuredAuditor(eximAuditWriterAt(cfg, path))
		a.Write(auditEntry{MsgID: "one", Action: "freeze"})
		a.Write(auditEntry{MsgID: "two", Action: "freeze"})
		tear()
		a.Write(auditEntry{MsgID: "three", Action: "thaw"})
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
		if len(lines) != 5 {
			t.Fatalf("freeze %v: lines = %q, want 2 fragments and 3 records", freeze, lines)
		}
		for i, msg := range map[int]string{1: "one", 2: "two", 4: "three"} {
			if !json.Valid([]byte(lines[i])) || !strings.Contains(lines[i], `"msg_id":"`+msg+`"`) {
				t.Errorf("freeze %v: line %d = %q, want the record %s", freeze, i, lines[i], msg)
			}
		}
	}
}
