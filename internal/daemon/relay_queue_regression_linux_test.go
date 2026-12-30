//go:build linux

package daemon

import (
	"encoding/json"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

func TestRelayFirstBatchRespectsThaw(t *testing.T) {
	q := newRelayQueue(t)
	thawed := q.send("usera", relayScript, relayClient)
	q.write(thawed, "usera", relayScript, relayClient, "-manual_thaw\n")
	for range 29 {
		q.send("usera", relayScript, relayClient)
	}
	q.requireFrozen(false, thawed)
	if len(q.frozen) != 29 || q.calls != 29 {
		t.Fatalf("froze %d in %d calls, want only the 29 active messages", len(q.frozen), q.calls)
	}
}

func TestRelayFirstBatchUsesNewestMail(t *testing.T) {
	q := newRelayQueue(t)
	q.cfg.AutoResponse.PHPRelay.MaxActionsPerMinute = 1
	var last string
	for range 30 {
		last = q.send("usera", relayScript, relayClient)
		q.now = q.now.Add(time.Second)
	}
	q.requireFrozen(true, last)
	if q.calls != 1 {
		t.Fatalf("%d freezes, want 1", q.calls)
	}
}

func TestRelayRetryWaitsForMinuteAcrossFindings(t *testing.T) {
	q := newRelayQueue(t)
	q.af.rateLim.available(60)
	q.now = q.now.Add(50 * time.Second)
	id := q.sendLocked("usera", relayScript, relayClient)
	f := alert.Finding{Check: "email_php_relay_abuse", Path: "volume", ScriptKey: "site-a.example:/form.php", CPUser: "usera", Timestamp: q.now}
	q.af.Apply(noRelayExemptions, []alert.Finding{f})
	f.Path = "header"
	q.af.Apply(noRelayExemptions, []alert.Finding{f})
	if q.tries[id] != 1 {
		t.Fatalf("same message tried %d times without waiting", q.tries[id])
	}
}

func localSMTPHeader() string {
	return "-host_address [" + net.IPv6loopback.String() + "]:25\n"
}

func TestRelayLocalSMTPHasItsOwnWindow(t *testing.T) {
	q := newRelayQueue(t)
	for i := range 3 {
		q.send("usera", fmt.Sprintf("site-a.example/%d.php", i), relayClient)
	}
	if len(q.found) != 1 || q.found[0].Path != "fanout" {
		t.Fatalf("expected a hosted fanout, got %+v", q.found)
	}
	q.found = nil
	smtp := func(n int, script string) {
		id := fmt.Sprintf("1bcdea-%06d-XX", 100+n)
		q.write(id, "mailnull", script, relayClient, localSMTPHeader())
		q.p.onFileAt(q.path(id), q.now)
	}
	smtp(0, "site-a.example/0.php")
	if len(q.found) != 0 {
		t.Errorf("a single SMTP message inherited hosted fanout: %+v", q.found)
	}
	q.found = nil
	smtp(1, "site-a.example/1.php")
	smtp(2, "site-a.example/2.php")
	if len(q.found) != 1 || q.found[0].Path != "fanout" || len(q.found[0].RelayBreakdown) != 3 {
		t.Fatalf("want one independent SMTP fanout, got %+v", q.found)
	}
	for _, hit := range q.found[0].RelayBreakdown {
		if hit.Hits != 1 {
			t.Errorf("SMTP breakdown included a hosted message: %+v", hit)
		}
	}
}

func TestRelayLocalSMTPNeverHoldsLocalSubmissions(t *testing.T) {
	q := newRelayQueue(t)
	id := q.send("mailnull", relayScript, relayClient)
	for i := range 30 {
		msg := fmt.Sprintf("1bcdea-%06d-XX", i+2)
		q.write(msg, "mailnull", relayScript, relayClient, localSMTPHeader())
		q.p.onFileAt(q.path(msg), q.now)
	}
	q.tick(time.Second)
	q.requireFrozen(false, id)
	if len(q.found) != 1 || q.found[0].CPUser != "mailnull" || q.found[0].RelayTotal != 30 || len(q.af.holds) != 0 {
		t.Fatalf("want an advisory for the SMTP messages only, got %+v, %d holds", q.found, len(q.af.holds))
	}
	// Dispatch can resume from a stored batch after restart.
	data, err := json.Marshal(q.found)
	if err != nil {
		t.Fatal(err)
	}
	var replay []alert.Finding
	if err := json.Unmarshal(data, &replay); err != nil {
		t.Fatal(err)
	}
	q.af.Apply(noRelayExemptions, replay)
	if !replay[0].RelayFromNetwork || q.calls != 0 || len(q.af.holds) != 0 {
		t.Fatal("stored SMTP advisory lost its provenance")
	}
}

func TestRelayLocalSMTPDoesNotUseAccountDomains(t *testing.T) {
	q := newRelayQueue(t)
	hosted, _ := fanoutPipeline(t, "a")
	q.p.domains = hosted.domains
	q.cfg.EmailProtection.PHPRelay.IPRecipientSpread = 2
	q.cfg.EmailProtection.PHPRelay.IPRecipientWindowHours = 1
	for i := range 3 {
		id := fmt.Sprintf("1bcdea-%06d-XX", i)
		q.write(id, "usera", relayScript, relayClient, localSMTPHeader())
		q.p.onFileAt(q.path(id), q.now)
	}
	if len(q.found) != 0 {
		t.Fatalf("SMTP mail counted toward form relay: %+v", q.found)
	}
}

func TestRelayPendingSweepRechecksAttempt(t *testing.T) {
	q := newRelayQueue(t)
	q.af.rateLim.available(60)
	q.now = q.now.Add(50 * time.Second)
	id := q.sendLocked("usera", relayScript, relayClient)
	f := alert.Finding{Check: "email_php_relay_abuse", Path: "volume", ScriptKey: "site-a.example:/form.php", CPUser: "usera", Timestamp: q.now}
	s := q.eng.scripts.load(f.ScriptKey, f.CPUser)
	msgs, _ := s.activeMessages()
	// The sweep took its snapshot just before dispatch handled a new finding.
	q.af.Apply(noRelayExemptions, []alert.Finding{f})
	owner := scriptOwner{script: f.ScriptKey, user: f.CPUser}
	if more, err := q.af.freezeHeld(t.Context(), heldMsg{activeMsg: msgs[0], owner: owner, s: s, f: &f}, 60, q.now, noRelayExemptions); !more || err != nil {
		t.Fatalf("stale snapshot stopped the sweep: %v", err)
	}
	if q.tries[id] != 1 {
		t.Fatalf("stale snapshot caused %d attempts", q.tries[id])
	}
}

func TestRelayFirstBatchSharesRate(t *testing.T) {
	q := newRelayQueue(t)
	q.cfg.AutoResponse.PHPRelay.MaxActionsPerMinute = 2
	q.p.alerter = func(f alert.Finding) { q.found = append(q.found, f) }
	var newest []string
	for _, user := range []string{"usera", "userb"} {
		var last string
		for range 30 {
			last = q.send(user, relayScript, relayClient)
			q.now = q.now.Add(time.Second)
		}
		newest = append(newest, last)
	}
	q.af.Apply(noRelayExemptions, q.found)
	q.requireFrozen(true, newest...)
	if q.calls != 2 {
		t.Fatalf("got %d calls for two accounts, want 2", q.calls)
	}
}

func TestRelayFirstBatchDoesNotSpendRefill(t *testing.T) {
	q := newRelayQueue(t)
	q.cfg.AutoResponse.PHPRelay.MaxActionsPerMinute = 1
	q.af.runner = &fakeRunner{onRun: func() {
		q.calls++
		q.now = q.now.Add(time.Minute)
	}}
	for range 30 {
		q.send("usera", relayScript, relayClient)
	}
	if q.calls != 1 {
		t.Fatalf("slow dispatch spent %d actions, want only its starting budget of 1", q.calls)
	}
}

func TestRelayReloadReachesOlderMailBehindRefusals(t *testing.T) {
	q := newRelayQueue(t)
	q.cfg.AutoResponse.PHPRelay.MaxActionsPerMinute = 1
	s := q.eng.scripts.getOrCreate("site-a.example:/form.php", "usera")
	s.maxActiveMsgs = 1
	var last string
	for range 29 {
		last = q.send("usera", relayScript, relayClient)
		q.now = q.now.Add(time.Second)
	}
	locked := q.sendLocked("usera", relayScript, relayClient)
	if q.tries[locked] != 1 {
		t.Fatalf("newest message tried %d times, want one refusal", q.tries[locked])
	}
	q.tick(time.Minute)
	q.tick(time.Second)
	q.requireFrozen(true, last)
}

func TestRelayReloadReachesClientBehindOtherVisitors(t *testing.T) {
	q := newRelayQueue(t)
	s := q.eng.scripts.getOrCreate("site-a.example:/form.php", "usera")
	s.maxActiveMsgs = 1
	for _, page := range []string{"b", "c"} {
		q.send("usera", "site-a.example/"+page+".php", relayClient)
	}
	first := q.send("usera", relayScript, relayClient)
	q.requireFrozen(true, first)
	second := q.send("usera", relayScript, relayClient)
	q.now = q.now.Add(time.Second)
	visitor := q.send("usera", relayScript, "198.51.100.20")
	q.tick(time.Second)
	q.tick(time.Second)
	q.requireFrozen(true, second)
	q.requireFrozen(false, visitor)
}
