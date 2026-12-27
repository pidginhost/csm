package alert

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
)

func TestDatagramSyslogShortensOversizedEvents(t *testing.T) {
	for _, tc := range []struct{ network, address string }{
		{"udp", "127.0.0.1:0"},
		{"unixgram", filepath.Join(t.TempDir(), "s")},
	} {
		t.Run(tc.network, func(t *testing.T) {
			listener, err := net.ListenPacket(tc.network, tc.address)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = listener.Close() }()
			isolateAuditManager(t)
			cfg := &config.Config{Hostname: "h.example"}
			cfg.Alerts.AuditLog.Syslog.Enabled = true
			cfg.Alerts.AuditLog.Syslog.Network = tc.network
			cfg.Alerts.AuditLog.Syslog.Address = listener.LocalAddr().String()

			// A Unix socket holds a large datagram against the sender until it is
			// read, so receive while the batch is sent.
			datagrams := make(chan []byte, 3)
			go func() {
				defer close(datagrams)
				buf := make([]byte, 1<<20)
				for range 2 {
					// Preparing the big event takes seconds with race detection
					// and coverage on, and that time counts here.
					_ = listener.SetReadDeadline(time.Now().Add(time.Minute))
					n, _, readErr := listener.ReadFrom(buf)
					if readErr != nil {
						return
					}
					datagrams <- bytes.Clone(buf[:n])
				}
			}()

			big := Finding{Severity: Critical, Check: "suspicious_crontab", Message: "big", Details: "first line\n" + strings.Repeat("* * * * * \u00e9\n", 60000), Timestamp: time.Now()}
			stderr := captureStderrText(t, func() {
				emitAudit(cfg, []Finding{big, {Severity: Critical, Check: "webshell", Message: "one", Timestamp: time.Now()}})
			})

			var got []AuditEvent
			for datagram := range datagrams {
				var ev AuditEvent
				if jsonErr := json.Unmarshal(datagram[bytes.IndexByte(datagram, '{'):], &ev); jsonErr != nil {
					t.Fatalf("event is not JSON: %v", jsonErr)
				}
				got = append(got, ev)
			}
			if len(got) != 2 {
				t.Fatalf("received %d of 2 events (stderr %q)", len(got), stderr)
			}
			if got[0].Check != "suspicious_crontab" || got[1].Check != "webshell" {
				t.Fatalf("events = %q, %q", got[0].Check, got[1].Check)
			}
			if !strings.HasPrefix(got[0].Details, "first line\n") || !strings.HasSuffix(got[0].Details, "[truncated]") || strings.Count(got[0].Details, "[truncated]") != 1 {
				t.Errorf("details = %.30q ... %q", got[0].Details, got[0].Details[max(0, len(got[0].Details)-40):])
			}
			if got[0].FindingID != FindingID(big) {
				t.Errorf("finding_id changed to %q", got[0].FindingID)
			}
			if got[1].Details != "" || stderr != "" {
				t.Errorf("small event changed or sink failed: details=%q stderr=%q", got[1].Details, stderr)
			}
		})
	}
}

// An event no shortening can fit is lost alone: the destination still works.
func TestAuditKeepsSinkAfterUnsendableEvent(t *testing.T) {
	isolateAuditManager(t)
	sink := &managedTestSink{name: "syslog", emitErr: map[string]error{"big": fmt.Errorf("write: %w", syscall.EMSGSIZE)}}
	openSyslogAuditSink = func(SyslogConfig) (AuditSink, error) {
		if sink.closed.Load() {
			return nil, errors.New("reopened")
		}
		return sink, nil
	}
	cfg := &config.Config{Hostname: "h.example"}
	cfg.Alerts.AuditLog.Syslog.Enabled = true
	before := auditEventsDropped.With("syslog").Value()
	stderr := captureStderrText(t, func() {
		emitAudit(cfg, []Finding{{Check: "big", Timestamp: time.Now()}, {Check: "small", Timestamp: time.Now()}})
	})
	if sink.closed.Load() || len(sink.checks) != 1 || sink.checks[0] != "small" {
		t.Errorf("closed=%v delivered=%q, want the open sink to take the next event", sink.closed.Load(), sink.checks)
	}
	if got := auditEventsDropped.With("syslog").Value() - before; got != 1 {
		t.Errorf("dropped = %v, want 1", got)
	}
	if !strings.Contains(stderr, "big") {
		t.Errorf("stderr %q does not name the lost event", stderr)
	}
}
