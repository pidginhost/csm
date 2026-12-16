package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/maillog"
)

func TestDoctorAccessLogTailBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	for _, body := range []string{"prefix\ncontent\n", strings.Repeat("x", 20)} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := fileTail(path, 8); err != nil || got != body[len(body)-8:] {
			t.Errorf("tail = %q, %v", got, err)
		}
	}
}

func TestHAProxyDroppedEntriesExactUnit(t *testing.T) {
	now := time.Now()
	for _, unit := range []string{"other-haproxy.service", "/system.slice/other-haproxy.service"} {
		line := maillog.Line{Transport: "driver", Message: "Suppressed 1 messages from " + unit, Position: maillog.Position{ObservedAt: now}}
		if haproxyEntriesDropped([]maillog.Line{line}, now) {
			t.Errorf("wrong service %q", unit)
		}
	}
}

func TestDoctorHAProxyTrustedRequests(t *testing.T) {
	line := maillog.JournalLine(map[string]string{"MESSAGE": `192.0.2.1:123 [time] web "GET / HTTP/1.1"`, "SYSLOG_IDENTIFIER": "edge", "_PID": "10", "_UID": "0", "_SYSTEMD_UNIT": "haproxy.service", "_TRANSPORT": "stdout"}, maillog.Position{ObservedAt: time.Now()})
	view := haproxyView{host: checks.HAProxyHost{Running: true}, journal: true}
	_, senders := checks.HAProxyJournal()
	view.readEntries([]maillog.Line{line}, senders())
	if len(view.lines) != 0 {
		t.Fatal("accepted stdout")
	}
	if got := haproxyDoctorChecks(view); len(got) != 1 || got[0].Status != "warn" {
		t.Errorf("untrusted request: %+v", got)
	}
	line.Transport = "syslog"
	view.readEntries([]maillog.Line{line}, senders())
	if len(view.lines) != 1 || view.host.Rewrite == "" {
		t.Fatal("unknown worker did not warn")
	}
}
