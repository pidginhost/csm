//go:build linux && bpf

package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/queuehealth"
)

func TestConnectionBPFDrainsOnCancel(t *testing.T) {
	resetProcessCtxForTest()
	t.Cleanup(resetProcessCtxForTest)
	cfg := &config.Config{}
	cfg.Detection.DirectSMTPEgress.Enabled = true
	cfg.Detection.DirectSMTPEgress.Ports = []int{587}
	var lookups atomic.Int32
	installDirectSMTPRDNSCacheForTest(t, checks.NewRDNSCache(checks.RDNSCacheConfig{
		TTL: time.Minute,
		Resolve: func(net.IP) (string, error) {
			lookups.Add(1)
			return "mail.example", nil
		},
	}))
	prev := config.Active()
	config.SetActive(cfg)
	t.Cleanup(func() { config.SetActive(prev) })
	passwd := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwd, []byte("service:x:998:998::/:/bin/false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(checks.SwapUIDCacheForTest(passwd))

	const count = 32
	events := queuehealth.NewChannel[ConnectionEvent](count+1, time.Minute)
	want := make(map[string]bool)
	for i := range count {
		ip := fmt.Sprintf("192.0.2.%d", i+1)
		ev := ConnectionEvent{UID: 998, Family: 2, DstPort: 8192, DstIP: net.ParseIP(ip)}
		if !events.TrySend(ev) {
			t.Fatal("event queue full")
		}
		want["Non-root user connecting to unusual destination: "+ip+":8192"] = true
	}
	if !events.TrySend(ConnectionEvent{UID: 1001, Family: 2, DstPort: 587, DstIP: net.ParseIP("203.0.113.1")}) {
		t.Fatal("SMTP event refused")
	}
	events.Close()
	errs := make(chan error, 1)
	errs <- errors.New("reader stopped")
	close(errs)
	findings := make(chan alert.Finding, count+2)
	c := &connectionBPF{cfg: cfg, alertCh: findings, enricher: newVerdictEnricher(verdictEnricherOpts{})}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	stopped := false
	c.consume(ctx, events.Items(), errs, func() { stopped = true })
	if !stopped || c.EventCount() != count+1 || len(findings) != count+2 {
		t.Fatalf("stopped=%v events=%d findings=%d", stopped, c.EventCount(), len(findings))
	}
	if s := events.Snapshot(time.Now()); s.Depth != 0 || s.InFlight != 0 || s.DroppedTotal != 0 {
		t.Errorf("queue after shutdown: %+v", s)
	}
	close(findings)
	readerErrors, smtp := 0, 0
	for f := range findings {
		switch f.Check {
		case "bpf_ringbuf_error":
			readerErrors++
		case "direct_smtp_egress":
			smtp++
		case "user_outbound_connection":
			if !want[f.Message] || f.Timestamp.IsZero() {
				t.Errorf("unexpected or repeated finding %+v", f)
			}
			delete(want, f.Message)
		default:
			t.Errorf("unexpected finding %+v", f)
		}
	}
	if readerErrors != 1 || len(want) != 0 {
		t.Errorf("reader errors=%d missing=%v", readerErrors, want)
	}
	if smtp != 1 || lookups.Load() != 0 {
		t.Errorf("got %d SMTP findings and %d optional lookups during shutdown", smtp, lookups.Load())
	}
}
