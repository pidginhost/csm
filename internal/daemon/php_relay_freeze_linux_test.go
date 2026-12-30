//go:build linux

package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// relayQueue is an Exim queue under the freezer, on a clock the test moves.
// It answers exim -Mf the way Exim does: a frozen or missing message is refused,
// with nothing on stderr.
type relayQueue struct {
	t       *testing.T
	root    string
	cfg     *config.Config
	eng     *evaluator
	p       *spoolPipeline
	af      *autoFreezer
	now     time.Time
	sent    int
	frozen  map[string]bool
	locked  map[string]bool // being delivered: -Mf fails
	calls   int
	tries   map[string]int
	refused int
	found   []alert.Finding // detections
	outcome []alert.Finding // what Apply reported
	exempt  func(alert.Finding) bool
}

func newRelayQueue(t *testing.T) *relayQueue {
	t.Helper()
	q := &relayQueue{
		t: t, root: t.TempDir(), cfg: defaultPHPRelayCfg(), now: time.Now(),
		frozen: map[string]bool{}, locked: map[string]bool{}, tries: map[string]int{},
		exempt: func(alert.Finding) bool { return false },
	}
	if err := os.Mkdir(filepath.Join(q.root, "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	q.cfg.AutoResponse.Enabled = true
	q.cfg.AutoResponse.PHPRelay.Freeze = boolPtr(true)
	q.cfg.AutoResponse.PHPRelay.MaxActionsPerMinute = 60
	psw := newPerScriptWindow()
	q.eng = newEvaluator(psw, newPerIPWindow(64), newPerAccountWindow(5000), q.cfg, nil)
	q.af = newAutoFreezer(psw, q.cfg, q.root, "/usr/sbin/exim", q, &fakeAuditor{}, nil, neverDryRun)
	q.af.rateLim.now = func() time.Time { return q.now }
	q.p = newSpoolPipeline(q.eng, newUserDomainsResolverWithRoot(t.TempDir(), time.Hour), newTestPolicies(t),
		newMsgIDIndex(nil, 0), newIgnoreList(), func(f alert.Finding) {
			q.found = append(q.found, f)
			q.outcome = append(q.outcome, q.af.Apply(noRelayExemptions, []alert.Finding{f})...)
		})
	return q
}

func (q *relayQueue) path(id string) string { return filepath.Join(q.root, id[5:6], id+"-H") }

func (q *relayQueue) write(id, user, script, ip, options string) {
	q.t.Helper()
	body := fmt.Sprintf("%s-H\n%s 1 1\n<%s@host.example.test>\n%d 0\n%s-local\n1\nr%s@example.net\n\n%s", id, user, user,
		q.now.Unix(), options, id, eximHdrLine(' ', "X-PHP-Script: "+script+" for "+ip))
	if err := os.WriteFile(q.path(id), []byte(body), 0o600); err != nil {
		q.t.Fatal(err)
	}
}

// sendLocked is send for a message Exim is delivering from the start.
func (q *relayQueue) sendLocked(user, script, ip string) string {
	q.t.Helper()
	q.locked[fmt.Sprintf("1bcdea-%06d-XX", q.sent+1)] = true
	return q.send(user, script, ip)
}

// send accepts one message and returns its ID.
func (q *relayQueue) send(user, script, ip string) string {
	q.t.Helper()
	q.sent++
	id := fmt.Sprintf("1bcdea-%06d-XX", q.sent)
	q.write(id, user, script, ip, "")
	q.p.onFileAt(q.path(id), q.now)
	return id
}

func (q *relayQueue) Run(_ context.Context, _ string, args []string) (string, error) {
	q.calls++
	id := args[1]
	q.tries[id]++
	body, err := os.ReadFile(q.path(id))
	if err != nil || q.frozen[id] || q.locked[id] {
		q.refused++
		return "", errors.New("exit status 1")
	}
	q.frozen[id] = true
	if err := os.WriteFile(q.path(id), []byte(strings.Replace(string(body), "-local\n", "-frozen 1777409000\n-local\n", 1)), 0o600); err != nil {
		q.t.Fatal(err)
	}
	return "", nil
}

func (q *relayQueue) tick(d time.Duration) {
	q.now = q.now.Add(d)
	if err := q.af.sweep(context.Background(), q.eng, func() (func(alert.Finding) bool, error) {
		return q.exempt, nil
	}, q.now); err != nil {
		q.t.Fatal(err)
	}
}

func (q *relayQueue) requireFrozen(want bool, ids ...string) {
	q.t.Helper()
	for _, id := range ids {
		if q.frozen[id] != want {
			q.t.Errorf("message %s frozen=%t, want %t", id, q.frozen[id], want)
		}
	}
}

const (
	relayScript = "site-a.example/form.php"
	relayClient = "203.0.113.7"
)

func TestRelayFreezeContinuesWithoutNewAlerts(t *testing.T) {
	q := newRelayQueue(t)
	const minutes = 29
	for range minutes * 60 {
		q.send("usera", relayScript, relayClient)
		q.tick(time.Second)
	}
	// The script goes over its limit in the first minute.
	if got, want := len(q.frozen), (minutes-1)*60; got < want {
		t.Errorf("froze %d of %d messages, want at least %d", got, q.sent, want)
	}
	if got, most := q.calls, minutes*60; got > most {
		t.Errorf("%d exim calls in %d minutes, want at most %d", got, minutes, most)
	}
	if q.refused != 0 {
		t.Errorf("%d messages were frozen twice", q.refused)
	}
	if len(q.found) != 1 || len(q.outcome) != 0 {
		t.Errorf("findings = %+v, outcomes = %+v, want one finding", q.found, q.outcome)
	}

	// The script stops. What the rate deferred is still frozen.
	for range 2 {
		q.tick(time.Minute)
	}
	if len(q.frozen) != q.sent {
		t.Errorf("froze %d of %d messages after the flood", len(q.frozen), q.sent)
	}
	q.tick(time.Hour)
	id := q.send("usera", relayScript, relayClient)
	q.tick(time.Second)
	q.requireFrozen(false, id)
	if len(q.af.holds) != 0 {
		t.Errorf("a script below its limit is still held: %v", q.af.holds)
	}
}

func TestRelayFreezeDefersPastTheRate(t *testing.T) {
	q := newRelayQueue(t)
	q.cfg.AutoResponse.PHPRelay.MaxActionsPerMinute = 10
	for range 30 {
		q.send("usera", relayScript, relayClient)
	}
	if len(q.frozen) != 10 {
		t.Fatalf("first batch froze %d messages, want 10", len(q.frozen))
	}
	reported := len(q.outcome)
	q.tick(time.Second)
	if len(q.frozen) != 10 {
		t.Fatalf("froze %d messages inside one minute, want 10", len(q.frozen))
	}
	q.tick(time.Minute)
	q.tick(time.Minute)
	if len(q.frozen) != 30 {
		t.Errorf("froze %d of 30 messages after two more minutes", len(q.frozen))
	}
	if len(q.outcome) != reported {
		t.Errorf("the later freezes raised %+v", q.outcome[reported:])
	}
}

// Dropping below the limit ends the freeze. Crossing it again before the
// alert cooldown is over must start it again.
func TestRelayFreezeFollowsTheLimit(t *testing.T) {
	q := newRelayQueue(t)
	q.cfg.EmailProtection.PHPRelay.AbsoluteVolumePerHour = 1000
	header := func(n int) (ids []string) {
		for range n {
			q.sent++
			id := fmt.Sprintf("1bcdea-%06d-XX", q.sent)
			q.write(id, "usera", relayScript, relayClient, "")
			s := q.eng.scripts.getOrCreate("site-a.example:/form.php", "usera")
			s.append(scriptEvent{At: q.now, MsgID: id, FromMismatch: true, AdditionalSignal: true})
			s.recordActive(id, q.now, relayClient)
			for _, f := range q.eng.evaluatePaths("site-a.example:/form.php", relayClient, "usera", q.now) {
				q.p.alerter(f)
			}
			ids = append(ids, id)
		}
		return ids
	}
	q.requireFrozen(true, header(5)...)
	q.tick(6 * time.Minute)
	quiet := header(4)
	q.tick(time.Second)
	q.requireFrozen(false, quiet...)
	again := header(1)
	q.tick(time.Second)
	q.requireFrozen(true, append(quiet, again...)...)
	if len(q.found) != 1 {
		t.Errorf("%d findings, want 1", len(q.found))
	}
}

// Any local user can name another account's script in the header.
func TestRelayFreezeLeavesOtherAccounts(t *testing.T) {
	q := newRelayQueue(t)
	for range 40 {
		q.send("usera", relayScript, relayClient)
	}
	other := q.send("userb", relayScript, relayClient)
	forged := q.send("usera", relayScript, relayClient)
	q.tick(time.Minute)
	q.requireFrozen(true, forged)
	q.requireFrozen(false, other)
	if len(q.found) != 1 || q.found[0].CPUser != "usera" {
		t.Errorf("findings = %+v, want one for usera", q.found)
	}
}

// Exim names its own user as the submitter of mail it received over a
// connection, so nothing says which account sent it. Mail from other servers
// says nothing about this host either. Mail this host sent to itself is
// reported, but may be anyone's, so it is never frozen.
func TestRelayMailFromTheNetwork(t *testing.T) {
	for host, fromHere := range map[string]bool{"198.51.100.7": false, "127.0.0.1": true, "::1": true} {
		q := newRelayQueue(t)
		n := 0
		send := func(script string) {
			n++
			id := fmt.Sprintf("1bcdea-%06d-XX", n)
			q.write(id, "mailnull", script, relayClient, "--host_address ["+host+"]:4000\n-received_protocol esmtps\n")
			q.p.onFileAt(q.path(id), q.now)
		}
		for i := range 5 {
			send(fmt.Sprintf("remote%d.example/wp-cron.php", i)) // one client, many scripts
		}
		for range 40 {
			send(relayScript)
		}
		q.tick(time.Second)
		paths := map[string]bool{}
		for _, f := range q.found {
			paths[f.Path] = true
			if f.CPUser != "mailnull" || f.TenantID != "" {
				t.Errorf("mail from %s names account %q, tenant %q", host, f.CPUser, f.TenantID)
			}
			if f.Path == "fanout" && len(f.RelayBreakdown) < 3 {
				t.Errorf("mail from %s: fanout lists %+v, want every script", host, f.RelayBreakdown)
			}
		}
		if paths["volume"] != fromHere || paths["fanout"] != fromHere {
			t.Errorf("mail from %s raised %v, want volume and fanout: %t", host, paths, fromHere)
		}
		if ids := spoolScanMatchingScript(q.root, "site-a.example:/form.php", "mailnull"); len(ids) != 0 || q.calls != 0 {
			t.Errorf("mail from %s: %d freezes, freezable %v", host, q.calls, ids)
		}

		// It does not count toward a hosted script or its visitors either.
		q.sent, q.found = 1000, nil
		site := q.send("usera", relayScript, relayClient)
		q.tick(time.Second)
		q.requireFrozen(false, site)
		if len(q.found) != 0 {
			t.Errorf("mail from %s raised %+v for usera", host, q.found)
		}
	}
}

// The client address is in a header any local user can write, so another
// account's mail must not keep this account's mail for that client frozen.
func TestRelayFreezeIgnoresForgedClients(t *testing.T) {
	q := newRelayQueue(t)
	forge := func(user string) {
		for _, script := range []string{"x", "y", "z"} {
			q.send(user, "site-b.example/"+script+".php", relayClient)
		}
	}
	forge("userb")
	forge("userc")
	q.send("usera", relayScript, relayClient)
	if f := q.found[len(q.found)-1]; f.Path != "fanout" || f.CPUser != "usera" {
		t.Fatalf("finding = %+v, want fanout for usera", f)
	}
	for range 20 {
		forge("userb")
		forge("userc")
		shop := q.send("usera", relayScript, relayClient)
		q.tick(time.Minute)
		q.requireFrozen(false, shop)
	}

	// Own evidence still counts, and forged mail cannot push it out of the
	// client's window.
	q.send("usera", "site-a.example/2.php", relayClient)
	own := q.send("usera", "site-a.example/3.php", relayClient)
	for i := range 100 {
		q.send("userb", fmt.Sprintf("site-b.example/%d.php", i), relayClient)
	}
	last := q.send("usera", relayScript, relayClient)
	q.cfg.AutoResponse.PHPRelay.MaxActionsPerMinute = 1000
	q.tick(time.Minute)
	q.requireFrozen(true, own, last)
}

// Notices to a few owners are not a relay, whatever recipients another account
// adds under the same client address.
func TestRelayFreezeIgnoresForgedRecipients(t *testing.T) {
	p, _ := fanoutPipeline(t, "a", "b")
	now := time.Now()
	for i, script := range []string{"/1.php", "/2.php", "/3.php"} {
		feedScriptMail(t, p, fmt.Sprintf("a%d", i), "a", script, relayClient, now, "owner@example.net")
		feedScriptMail(t, p, fmt.Sprintf("b%d", i), "b", script, relayClient, now, fmt.Sprintf("r%d@example.net", i), fmt.Sprintf("s%d@example.net", i))
	}
	s := p.eng.scripts.getOrCreate("site-a.example:/1.php", "usera")
	for user, want := range map[string]bool{"": true, "usera": false, "userb": true} {
		if _, _, over := p.eng.relayLimit(p.eng.config(), s, "fanout", relayClient, user, now); over != want {
			t.Errorf("over the fanout limit for %q = %t, want %t", user, over, want)
		}
	}
}

// One client over the fanout limit does not hold the script's other visitors.
func TestRelayFreezeLeavesOtherVisitors(t *testing.T) {
	q := newRelayQueue(t)
	send := func(ip string) string { return q.send("usera", relayScript, ip) }
	for _, page := range []string{"b", "c"} {
		for range 3 {
			q.send("usera", "site-a.example/"+page+".php", relayClient)
		}
	}
	send(relayClient)
	if len(q.found) == 0 || q.found[len(q.found)-1].Path != "fanout" {
		t.Fatalf("findings = %+v, want fanout", q.found)
	}
	visitor, client := send("198.51.100.20"), send(relayClient)
	q.tick(time.Second)
	q.requireFrozen(true, client)
	q.requireFrozen(false, visitor)
}

// An administrator's thaw stays, and mail that left or was frozen by someone
// else costs none of the rate.
func TestRelayFreezeSkipsSettledMail(t *testing.T) {
	q := newRelayQueue(t)
	q.cfg.AutoResponse.PHPRelay.MaxActionsPerMinute = 30
	for range 30 {
		q.send("usera", relayScript, relayClient)
	}
	thawed, frozen, gone, last := q.send("usera", relayScript, relayClient), q.send("usera", relayScript, relayClient),
		q.send("usera", relayScript, relayClient), q.send("usera", relayScript, relayClient)
	q.write(thawed, "usera", relayScript, relayClient, "-manual_thaw\n")
	q.write(frozen, "usera", relayScript, relayClient, "-frozen 1777409000\n")
	if err := os.Remove(q.path(gone)); err != nil {
		t.Fatal(err)
	}
	calls := q.calls
	q.tick(time.Minute)
	q.requireFrozen(true, last)
	if q.calls != calls+1 {
		t.Errorf("%d exim calls, want 1", q.calls-calls)
	}
}

// The queue read at startup holds mail that needs no freeze: it must not use up
// the first batch, raise a failure or undo an administrator's thaw.
func TestRelayFreezeSkipsSettledMailAtStartup(t *testing.T) {
	q := newRelayQueue(t)
	q.cfg.AutoResponse.PHPRelay.MaxActionsPerMinute = 5
	put := func(options string) string {
		q.sent++
		id := fmt.Sprintf("1bcdea-%06d-XX", q.sent)
		q.write(id, "usera", relayScript, relayClient, options)
		return id
	}
	var thawed []string
	for range 12 {
		q.frozen[put("-frozen 1777409000\n")] = true
		thawed = append(thawed, put("-manual_thaw\n"))
	}
	runStartupSpoolWalker(q.root, q.p)
	var fresh []string
	for range 5 {
		fresh = append(fresh, put(""))
	}
	for _, id := range fresh {
		q.p.onFileAt(q.path(id), q.now)
	}
	q.af.Apply(noRelayExemptions, []alert.Finding{{Check: "email_php_relay_abuse", Path: "volume", ScriptKey: "site-a.example:/form.php", CPUser: "usera", Timestamp: q.now}})
	q.requireFrozen(true, fresh...)
	q.requireFrozen(false, thawed...)
	if q.refused != 0 {
		t.Errorf("%d frozen messages were frozen again", q.refused)
	}
	for _, f := range q.outcome {
		t.Errorf("unexpected report: %+v", f)
	}
	// They still count toward the limit.
	if n := q.eng.scripts.getOrCreate("site-a.example:/form.php", "usera").volumeCount(q.now.Add(-time.Hour)); n != 29 {
		t.Errorf("%d messages counted, want 29", n)
	}
}

// Exim answers a freeze of a settled message with an error, and explains it on
// stdout only. The queue file says whether the message still needs one.
func TestRelayFreezeRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		settle func(q *relayQueue, id string)
		failed bool
	}{
		"frozen by someone else": {func(q *relayQueue, id string) {
			q.write(id, "usera", relayScript, relayClient, "-frozen 1777409000\n")
			q.frozen[id] = true
		}, false},
		"delivered":       {func(q *relayQueue, id string) { _ = os.Remove(q.path(id)) }, false},
		"being delivered": {func(q *relayQueue, id string) { q.locked[id] = true }, true},
	} {
		t.Run(name, func(t *testing.T) {
			q := newRelayQueue(t)
			id := q.send("usera", relayScript, relayClient)
			tc.settle(q, id)
			f := alert.Finding{Check: "email_php_relay_abuse", Path: "volume", ScriptKey: "site-a.example:/form.php", CPUser: "usera", Timestamp: q.now}
			out := q.af.Apply(noRelayExemptions, []alert.Finding{f})
			if q.refused != 1 {
				t.Fatalf("%d refusals, want 1", q.refused)
			}
			if got := len(out) == 1 && out[0].Check == "email_php_relay_action_failed"; got != tc.failed || len(out) > 1 {
				t.Errorf("reports = %+v, want a failure: %t", out, tc.failed)
			}
			if active := q.eng.scripts.getOrCreate(f.ScriptKey, f.CPUser).isActive(id); active != tc.failed {
				t.Errorf("still waiting = %t, want %t", active, tc.failed)
			}
		})
	}
}

// Mail the bounded set had no room for is read back from the queue.
func TestRelayFreezeCannotBeEvicted(t *testing.T) {
	q := newRelayQueue(t)
	q.eng.scripts.getOrCreate("site-a.example:/form.php", "usera").maxActiveMsgs = 5
	for range 100 {
		q.send("usera", relayScript, relayClient)
	}
	thawed := q.send("usera", relayScript, relayClient)
	q.write(thawed, "usera", relayScript, relayClient, "-manual_thaw\n")
	if n := len(q.eng.scripts.getOrCreate("site-a.example:/form.php", "usera").activeMsgs); n > 5 {
		t.Fatalf("%d messages pending, want at most 5", n)
	}
	for range 40 {
		q.tick(time.Minute)
	}
	if len(q.frozen) != 100 || q.frozen[thawed] || q.refused != 0 {
		t.Errorf("froze %d of 100 messages, thawed one frozen=%t, %d frozen twice", len(q.frozen), q.frozen[thawed], q.refused)
	}
}

// Messages Exim is delivering refuse the freeze. They must not use up the
// rate of the script's other mail, nor of another script.
func TestRelayFreezeRetriesDoNotStarve(t *testing.T) {
	q := newRelayQueue(t)
	q.cfg.AutoResponse.PHPRelay.MaxActionsPerMinute = 40
	for range 29 {
		q.sendLocked("usera", relayScript, relayClient)
	}
	q.send("usera", relayScript, relayClient)
	for range 30 {
		q.sendLocked("userb", "site-b.example/form.php", relayClient)
	}
	q.tick(time.Minute)
	var fresh []string
	for range 2 {
		fresh = append(fresh, q.send("usera", relayScript, relayClient), q.send("userb", "site-b.example/form.php", relayClient))
	}
	q.tick(time.Minute)
	q.requireFrozen(true, fresh...)

	q.cfg.AutoResponse.PHPRelay.MaxActionsPerMinute = 200
	q.now = q.now.Add(time.Minute)
	clear(q.tries)
	for range 60 {
		q.tick(time.Second)
	}
	for id := range q.locked {
		if n := q.tries[id]; n != 1 {
			t.Errorf("refused message %s was tried %d times in the next minute, want 1", id, n)
		}
	}
}

// Scripts whose mail only waits to be retried must not delay another script's
// new mail, however many of them one account names.
func TestRelayFreezeServesNewMailFirst(t *testing.T) {
	q := newRelayQueue(t)
	for i := range 10 {
		for range 30 {
			q.sendLocked("userb", fmt.Sprintf("site-b.example/%d.php", i), relayClient)
		}
	}
	for range 30 {
		q.send("usera", relayScript, relayClient)
	}
	for range 6 * 60 { // first tries, at 60 a minute
		q.tick(time.Second)
	}
	for i := range 5 * 30 {
		id := q.send("usera", relayScript, relayClient)
		q.tick(2 * time.Second)
		if !q.frozen[id] {
			t.Fatalf("new message %d waited behind retries", i)
		}
	}
	calls := q.calls
	for range 60 {
		q.tick(time.Second)
	}
	if got := q.calls - calls; got < 50 || got > 61 {
		t.Errorf("%d retries in a quiet minute, want the whole rate", got)
	}
}

// An alert repeats after its cooldown. That must not try refused mail again
// ahead of new mail either.
func TestRelayFreezeAlertsDoNotRetryFirst(t *testing.T) {
	q := newRelayQueue(t)
	q.cfg.EmailProtection.PHPRelay.AbsoluteVolumePerHour = 60
	for range 60 {
		q.sendLocked("userb", "site-b.example/form.php", relayClient)
	}
	q.tick(time.Minute)
	refused := q.calls
	q.now = q.now.Add(time.Minute)
	f := q.found[0]
	f.Timestamp = q.now
	q.af.Apply(noRelayExemptions, []alert.Finding{f})
	if q.calls != refused {
		t.Errorf("a repeated alert retried %d refused messages at the start of the minute", q.calls-refused)
	}
}

// One account flooding through many script names gets one account's share.
func TestRelayFreezeSharesTheRateBetweenAccounts(t *testing.T) {
	q := newRelayQueue(t)
	q.cfg.EmailProtection.PHPRelay.AbsoluteVolumePerHour = 2
	flood := func() {
		for i := range 40 {
			q.send("userb", fmt.Sprintf("site-b.example/%d.php", i), relayClient)
		}
	}
	flood()
	flood()
	q.send("usera", relayScript, relayClient)
	q.send("usera", relayScript, relayClient)
	flood()
	flood()
	var own []string
	for range 25 {
		own = append(own, q.send("usera", relayScript, relayClient))
	}
	q.tick(time.Minute)
	q.requireFrozen(true, own...)
}

// Within one account a flood through one script leaves the others their share.
func TestRelayFreezeSharesTheRateBetweenScripts(t *testing.T) {
	q := newRelayQueue(t)
	q.cfg.EmailProtection.PHPRelay.AbsoluteVolumePerHour = 2
	flood := func(n int) {
		for range n {
			q.send("usera", "site-a.example/flood.php", relayClient)
		}
	}
	flood(80)
	var other []string
	for range 25 {
		other = append(other, q.send("usera", relayScript, relayClient))
	}
	q.now = q.now.Add(time.Second)
	flood(80)
	q.tick(time.Minute)
	q.requireFrozen(true, other...)
}

// A script over two limits is held twice. A refused message still costs one
// call.
func TestRelayFreezeTriesAMessageOnce(t *testing.T) {
	q := newRelayQueue(t)
	id := ""
	for range 31 {
		id = q.sendLocked("usera", relayScript, relayClient)
	}
	f := q.found[0]
	f.Path = "header"
	q.af.holds[freezeHold{scriptOwner{script: f.ScriptKey, user: f.CPUser}, f.Path}] = f
	s := q.eng.scripts.getOrCreate(f.ScriptKey, f.CPUser)
	for range 5 {
		s.append(scriptEvent{At: q.now, FromMismatch: true, AdditionalSignal: true})
	}
	calls := q.calls
	q.tick(time.Second)
	if q.calls != calls+1 {
		t.Errorf("message %s was tried %d times in one turn", id, q.calls-calls)
	}
}

func TestRelayFreezeStopsOnRequest(t *testing.T) {
	for name, stop := range map[string]func(*relayQueue){
		"exempt":      func(q *relayQueue) { q.exempt = func(alert.Finding) bool { return true } },
		"freeze off":  func(q *relayQueue) { q.cfg.AutoResponse.PHPRelay.Freeze = nil },
		"actions off": func(q *relayQueue) { q.cfg.AutoResponse.Enabled = false },
		"relay off":   func(q *relayQueue) { q.cfg.EmailProtection.PHPRelay.Enabled = false },
		"dry run":     func(q *relayQueue) { q.af.dryRunFn = alwaysDryRun },
	} {
		t.Run(name, func(t *testing.T) {
			q := newRelayQueue(t)
			for range 31 {
				q.send("usera", relayScript, relayClient)
			}
			stop(q)
			calls := q.calls
			q.tick(time.Minute)
			if q.calls != calls {
				t.Errorf("%d messages were frozen", q.calls-calls)
			}
		})
	}
}

// Two scripts reaching the same count raise the same text. The batch drops
// one alert, but both scripts must be frozen.
func TestRelayFreezeAnswersEveryScriptInABatch(t *testing.T) {
	cfg, _, _ := suppressionResponseSetup(t)
	cfg.AutoResponse.PHPRelay.Freeze = boolPtr(true)
	cfg.AutoResponse.PHPRelay.MaxActionsPerMinute = 60
	d := suppressionTestDaemon(t, cfg, nil)
	psw := newPerScriptWindow()
	var batch []alert.Finding
	for i, script := range []string{"site-a.example:/a.php", "site-b.example:/b.php"} {
		psw.getOrCreate(script, "u").recordActive(fmt.Sprintf("1bcdea-%06d-XX", i), time.Now(), "")
		batch = append(batch, alert.Finding{
			Check: "email_php_relay_abuse", Path: "volume", ScriptKey: script, CPUser: "u",
			Severity: alert.Critical, Message: "Path 2: 30 outbound mails from one script in last 60 min",
		})
	}
	var args [][]string
	freezer := newAutoFreezer(psw, cfg, t.TempDir(), "/usr/sbin/exim",
		&fakeRunner{onRun: func() {}, recordArgs: &args}, &fakeAuditor{}, nil, neverDryRun)
	d.autoFreezer.Store(freezer)
	d.dispatchBatch(batch)
	if len(args) != 2 || len(freezer.holds) != 2 {
		t.Errorf("froze %v and held %d scripts, want 2 of each", args, len(freezer.holds))
	}
}

// The dispatcher and the control socket already run when the relay starts.
func TestRelayStartupDuringDispatch(t *testing.T) {
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)
	d, paths, stop := phpRelayStartupQueueFixture(t)
	if err := os.Mkdir(paths.spool, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	defer stop()
	d.store = st
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = d.controlListener.handlePHPRelayIgnoreList(nil)
		d.dispatchBatch([]alert.Finding{{Check: "email_php_relay_abuse", Severity: alert.Critical, Message: "Startup report"}})
	}()
	startPHPRelayLinuxAt(d, paths)
	<-done
	if _, err := d.controlListener.handlePHPRelayIgnoreList(nil); err != nil {
		t.Fatal(err)
	}
	if freezer := d.autoFreezer.Load(); freezer == nil || freezer.ignores != d.controlListener.phprelay.Load().ignores {
		t.Fatal("dispatcher and controller do not share the script exemptions")
	}
}

// The running guard keeps freezing by itself, and stops for an ignored script.
func TestPHPRelayStartupRunsTheFreezer(t *testing.T) {
	path2bTestHost(t)
	d, paths, stop := phpRelayStartupQueueFixture(t)
	if err := os.Mkdir(paths.spool, 0o700); err != nil {
		t.Fatal(err)
	}
	relay := &d.cfg.EmailProtection.PHPRelay
	relay.Enabled, relay.RateWindowMin, relay.HeaderScoreVolumeMin, relay.AbsoluteVolumePerHour = true, 5, 1000, 1
	d.cfg.AutoResponse.Enabled = true
	d.cfg.AutoResponse.PHPRelay.Freeze, d.cfg.AutoResponse.PHPRelay.DryRun = boolPtr(true), boolPtr(false)
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	d.store = st
	frozen := make(chan string, 16)
	oldLook, oldCommand, oldExim := defaultRunnerLookPath, defaultRunnerCommand, eximBinary
	t.Cleanup(func() {
		stop()
		defaultRunnerLookPath, defaultRunnerCommand, eximBinary = oldLook, oldCommand, oldExim
	})
	defaultRunnerLookPath = func(string) (string, error) { return "", os.ErrNotExist }
	defaultRunnerCommand = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		frozen <- args[len(args)-1]
		return nil, nil
	}
	eximBinary = "/usr/sbin/exim"
	startPHPRelayLinuxAt(d, paths)

	const ignored, active = "site-a.example:/form.php", "site-b.example:/form.php"
	for _, script := range []string{ignored, active} {
		PHPRelayEvaluator().scripts.getOrCreate(script, "u").append(scriptEvent{At: time.Now()})
		d.autoFreezer.Load().Apply(d.relayFreezeExemptions(d.controlListener.phprelay.Load().ignores), []alert.Finding{{
			Check: "email_php_relay_abuse", Path: "volume", ScriptKey: script, CPUser: "u", Timestamp: time.Now(),
		}})
	}
	d.controlListener.phprelay.Load().ignores.Add(ignored, time.Now().Add(time.Hour), "test", "")
	send := func(script, id string) {
		if err := os.WriteFile(filepath.Join(paths.spool, id+"-H"), []byte(eximPreamble(id)), 0o600); err != nil {
			t.Fatal(err)
		}
		PHPRelayEvaluator().scripts.getOrCreate(script, "u").recordActive(id, time.Now(), "")
	}
	send(ignored, "1bcdea-000000-XX")
	for _, want := range []string{"1bcdea-000001-XX", "1bcdea-000002-XX"} {
		send(active, want)
		select {
		case id := <-frozen:
			if id != want {
				t.Fatalf("froze %q, want %q", id, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("a message sent after the finding was never frozen")
		}
	}
}
