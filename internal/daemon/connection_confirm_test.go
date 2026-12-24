package daemon

import (
	"sync"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

func TestOutboundConfirmReportsOnlyWhatStaysUnexplained(t *testing.T) {
	var c outboundConfirmer
	var mu sync.Mutex
	got := map[string]int{}
	emit := func(f alert.Finding) {
		mu.Lock()
		defer mu.Unlock()
		got[f.Message]++
	}
	outbound := func(message string) alert.Finding {
		return alert.Finding{Check: "user_outbound_connection", Message: message}
	}
	unreported := func() bool { return false }
	c.report(outbound("backend"), 109, unreported, emit)
	c.report(outbound("unknown"), 109, func() bool { return true }, emit)
	// A hosting account is never a proxy, and other findings are final.
	c.report(outbound("account"), 1001, unreported, emit)
	c.report(alert.Finding{Check: "direct_smtp_egress", Message: "smtp"}, 109, unreported, emit)
	c.wait()
	if len(got) != 3 || got["unknown"] != 1 || got["account"] != 1 || got["smtp"] != 1 {
		t.Fatalf("reported %v", got)
	}
}

func TestOutboundConfirmReportsUnverifiedWhenFull(t *testing.T) {
	var c outboundConfirmer
	release := make(chan struct{})
	reported := make(chan string, 1)
	emit := func(f alert.Finding) { reported <- f.Message }
	f := alert.Finding{Check: "user_outbound_connection", Message: "waiting"}
	for range outboundConfirmMax {
		c.report(f, 109, func() bool { <-release; return false }, emit)
	}
	f.Message = "one too many"
	c.report(f, 109, func() bool { return false }, emit)
	select {
	case m := <-reported:
		if m != "one too many" {
			t.Errorf("reported %q", m)
		}
	default:
		t.Error("the event was dropped or the consumer blocked")
	}
	close(release)
	c.wait()
}
