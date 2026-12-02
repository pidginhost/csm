//go:build linux

package daemon

import (
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/attackcorpus"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/maillog"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/queuehealth"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

func TestAttackCorpusEvents(t *testing.T) {
	attackcorpus.Drive(t, attackcorpus.Events, runEventSample)
}

// eventHost is the replay's host: cPanel on a RHEL-family system, whose
// syslog and mail log are files.
var eventHost = platform.Info{OS: platform.OSCloudLinux, Panel: platform.PanelCPanel}

// The replay host's hosting account, the domain it owns and that domain's
// mailboxes.
const eventAccount, eventDomain = "example", "example.com"

var eventMailboxes = []string{"info", "sales"}

// eventLogPaths is where a cPanel host writes each log source. The driver
// finds the daemon's watch spec by this path, so a registry change fails the
// replay instead of feeding a stale handler.
var eventLogPaths = map[attackcorpus.Source]string{
	attackcorpus.SecureLog:        "/var/log/secure",
	attackcorpus.MessagesLog:      "/var/log/messages",
	attackcorpus.CpanelSessionLog: "/usr/local/cpanel/logs/session_log",
	attackcorpus.CpanelAccessLog:  "/usr/local/cpanel/logs/access_log",
	attackcorpus.EximMainlog:      "/var/log/exim_mainlog",
	attackcorpus.MailLog:          "/var/log/maillog",
}

// runEventSample replays one event sample in its own bubble, whose clock
// follows the recorded times.
func runEventSample(t *testing.T, s attackcorpus.Sample) attackcorpus.Outcome {
	steps, err := s.Steps()
	if err != nil {
		return attackcorpus.Outcome{Err: err}
	}
	o := attackcorpus.Outcome{Err: errors.New("replay did not finish")}
	synctest.Test(t, func(t *testing.T) { o = replayEvents(t, steps) })
	return o
}

// eventReplay is one sample's daemon and the temporary logs it reads.
type eventReplay struct {
	d        *Daemon
	watchers map[attackcorpus.Source]*LogWatcher
	logs     map[attackcorpus.Source]string
	findings []attackcorpus.Observed
}

// replayEvents feeds each step to the daemon's production reader at the
// step's time and returns every finding the daemon queued, in order.
func replayEvents(t *testing.T, steps []attackcorpus.Step) attackcorpus.Outcome {
	fail := func(err error) attackcorpus.Outcome { return attackcorpus.Outcome{Err: err} }
	// The bubble can only advance, and its timers use signed Unix nanoseconds.
	const settle = staleSession401Hold + logWatcherPollInterval
	if len(steps) > 0 && (steps[0].At.Before(time.Now()) || steps[len(steps)-1].At.After(time.Unix(0, math.MaxInt64).Add(-settle))) {
		return fail(errors.New("event time outside the replay clock range"))
	}
	r, err := newEventReplay(t, steps)
	if err != nil {
		return fail(err)
	}
	for _, step := range steps {
		if wait := time.Until(step.At); wait > 0 {
			time.Sleep(wait)
			r.d.emitDueStaleSession401(time.Now())
			// A full flush must not block a synchronous reader's next send.
			r.drain()
		}
		if err := r.feed(step); err != nil {
			return fail(err)
		}
		r.drain()
	}
	// Past the longest hold, every held finding is released or explained.
	time.Sleep(settle)
	r.d.emitDueStaleSession401(time.Now())
	r.drain()
	if lost := r.d.alertQueue.Snapshot(time.Now()).DroppedTotal; lost != 0 {
		return fail(fmt.Errorf("finding queue dropped %d", lost))
	}
	return attackcorpus.Outcome{Findings: r.findings}
}

func newEventReplay(t *testing.T, steps []attackcorpus.Step) (*eventReplay, error) {
	base := t.TempDir()
	stateDir, logDir := filepath.Join(base, "state"), filepath.Join(base, "log")
	for _, dir := range []string{stateDir, logDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return nil, err
		}
	}
	cfg, err := attackcorpus.Config(stateDir)
	if err != nil {
		return nil, err
	}
	db, err := store.Open(stateDir)
	if err != nil {
		return nil, err
	}
	previousDB, previousCfg := store.Global(), config.Active()
	store.SetGlobal(db)
	config.SetActive(cfg)
	t.Cleanup(func() {
		store.SetGlobal(previousDB)
		config.SetActive(previousCfg)
		_ = db.Close()
	})
	previousBackendProbe := hostHasMailBackend
	hostHasMailBackend = eventHost.IsCPanel
	t.Cleanup(func() { hostHasMailBackend = previousBackendProbe })
	// The replay host has one hosting account, which owns the sample domain,
	// so ownership never comes from the machine running the test.
	t.Cleanup(checks.SetAccountOwnerLookupForTest(func(domain string) (string, bool) {
		if strings.EqualFold(domain, eventDomain) {
			return eventAccount, true
		}
		return "", false
	}))
	t.Cleanup(checks.SetHostingAccountLookupForTest(func(name string) string {
		if name == eventAccount {
			return name
		}
		return ""
	}))
	resetEventState(t)
	previousRelay, previousExtractor := PHPRelayEvaluator(), defaultAccountExtractor.Load()
	SetPHPRelayEvaluator(nil)
	t.Cleanup(func() {
		SetPHPRelayEvaluator(previousRelay)
		SetAccountExtractor(previousExtractor)
	})
	if err := installAccountExtractorFromConfig(cfg); err != nil {
		return nil, err
	}

	// New installs both bindings for the process.
	previousSelfWriteStore := checks.SetSelfWriteStore(nil)
	previousStanding := mailboxResponseStanding.Load()
	t.Cleanup(func() {
		checks.SetSelfWriteStore(previousSelfWriteStore)
		mailboxResponseStanding.Store(previousStanding)
	})
	d := New(cfg, nil, nil, "")
	d.alertQueue = queuehealth.New(cap(d.alertCh), time.Minute)
	t.Cleanup(alert.RegisterQueue(d.alertCh, d.alertQueue))
	// Run and startLogWatchers set these before any log is read.
	d.hijackDetector = NewPasswordHijackDetector(cfg, d.alertCh, d.stopCh)
	d.staleSession401 = newStaleSession401s()
	// The host's mailboxes come from a fixed inventory, not this machine.
	d.mailboxes = newCPanelMailboxResolver(&fakeMailboxSource{
		snapshot: checks.HostingSnapshot{Accounts: []string{eventAccount}, Domains: map[string]string{eventDomain: eventAccount}},
		lists:    map[string]map[string][]string{eventAccount: {eventDomain: eventMailboxes}},
	}, time.Now)
	d.smtpAuthFromExim = shouldWatchEximMainlog(eventHost, nil)
	t.Cleanup(func() { close(d.stopCh) })

	r := &eventReplay{d: d, watchers: map[attackcorpus.Source]*LogWatcher{}, logs: map[attackcorpus.Source]string{}}
	specs := d.fixedLogSpecs(eventHost, d.handleEximLine, d.smtpAuthFromExim)
	for _, step := range steps {
		src := step.Source
		if src == attackcorpus.EximSpool || r.logs[src] != "" {
			continue
		}
		path := filepath.Join(logDir, string(src))
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			return nil, err
		}
		r.logs[src] = path
		if src == attackcorpus.MailLog {
			if eventHost.MailLogPath() != eventLogPaths[src] {
				return nil, fmt.Errorf("the mail log reader follows %s, not %s", eventHost.MailLogPath(), eventLogPaths[src])
			}
			continue
		}
		spec, ok := findLogSpec(specs, eventLogPaths[src])
		if !ok {
			return nil, fmt.Errorf("no log watch spec for %s at %s", src, eventLogPaths[src])
		}
		spec.path = path
		w, err := newObservedLogWatcher(spec, cfg, d.alertCh)
		if err != nil {
			return nil, err
		}
		t.Cleanup(w.Stop)
		r.watchers[src] = w
	}
	return r, nil
}

func findLogSpec(specs []logWatchSpec, path string) (logWatchSpec, bool) {
	for _, spec := range specs {
		if spec.path == path {
			return spec, true
		}
	}
	return logWatchSpec{}, false
}

// feed writes one step where the host would and has its reader take it.
func (r *eventReplay) feed(step attackcorpus.Step) error {
	if step.Source == attackcorpus.EximSpool {
		return r.spool(step)
	}
	offset, dev, ino, err := appendLogLine(r.logs[step.Source], step.Line)
	if err != nil {
		return err
	}
	if step.Source != attackcorpus.MailLog {
		w := r.watchers[step.Source]
		w.readNewLines()
		if w.offset != offset+int64(len(step.Line))+1 {
			return fmt.Errorf("%s watcher did not consume the appended record", step.Source)
		}
		return nil
	}
	if len(step.Line)+1 > maillog.MaxFileLineBytes {
		return nil
	}
	// The mail log file reader delivers each line with its newline and the
	// position it read it at.
	message := step.Line + "\n"
	line := maillog.Line{Source: "file", Message: message, Position: maillog.FilePosition(dev, ino, offset, message)}
	if !r.d.dispatchMailLogLine(line, r.d.handleMailLine) {
		return errors.New("mail log dispatch stopped")
	}
	return nil
}

// appendLogLine appends line to the log at path and returns where it starts
// and the file's identity.
func appendLogLine(path, line string) (offset int64, dev, ino uint64, err error) {
	// #nosec G304 -- a log file this replay created under its temp dir.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return 0, 0, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, 0, 0, err
	}
	if _, err = f.WriteString(line + "\n"); err != nil {
		return 0, 0, 0, err
	}
	st := info.Sys().(*syscall.Stat_t)
	return info.Size(), uint64(st.Dev), st.Ino, nil // #nosec G115 -- device IDs are non-negative.
}

// spool is a message Exim queues. Its consumers, email AV and the PHP relay,
// ship disabled, so under the shipped config no reader sees the spool.
func (r *eventReplay) spool(attackcorpus.Step) error {
	if cfg := r.d.currentCfg(); cfg.EmailAV.Enabled || cfg.EmailProtection.PHPRelay.Enabled {
		return errors.New("the config reads the Exim spool, which this replay does not drive")
	}
	return nil
}

// drain takes every finding the daemon queued, in queue order.
func (r *eventReplay) drain() {
	batch := r.d.drainAlertChannel(nil)
	alert.FillTimestamps(batch, time.Now())
	for _, f := range batch {
		r.findings = append(r.findings, attackcorpus.ObservedFrom(f, ""))
	}
	alert.FinishQueued(batch)
}

// resetEventState gives a sample the package state a freshly started daemon
// has, and empties it again after the sample.
func resetEventState(t *testing.T) {
	t.Helper()
	reset := func() {
		resetPurgeTrackerState()
		resetEmailRateState()
		resetEximFrozenDedup()
		resetCloudRelayState()
		resetSenderProfileState()
		resetReputationState()
		resetBulkRecipientState()
		resetMailboxCapNotices()
		unverifiedGeoAlerts.mu.Lock()
		clear(unverifiedGeoAlerts.at)
		unverifiedGeoAlerts.mu.Unlock()
	}
	reset()
	t.Cleanup(reset)
}

func TestAttackCorpusEventsMailRecordBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		at := time.Now().Add(time.Hour)
		const prefix = "Jan  1 01:00:00 host dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<info@example.com>, method=PLAIN, rip=203.0.113.90, lip=192.0.2.10, TLS, session=<AbCd3fGh1JkL> "
		exact := prefix + strings.Repeat("x", maillog.MaxFileLineBytes-len(prefix)-1)
		var steps []attackcorpus.Step
		for i, line := range []string{exact + "x", exact, exact, exact, exact, exact} {
			steps = append(steps, attackcorpus.Step{Source: attackcorpus.MailLog, At: at.Add(time.Duration(i) * time.Second), Line: line})
		}
		o := replayEvents(t, steps)
		if o.Err != nil || len(o.Findings) == 0 {
			t.Fatalf("mail replay returned %d findings, err %v", len(o.Findings), o.Err)
		}
		if f := o.Findings[0]; f.Check != "mail_bruteforce" || !f.Timestamp.Equal(steps[5].At) {
			t.Errorf("first finding = %s at %s, want mail_bruteforce at %s", f.Check, f.Timestamp, steps[5].At)
		}
	})
}

func TestAttackCorpusEventsClockRange(t *testing.T) {
	for _, year := range []int{1999, 2500} {
		synctest.Test(t, func(t *testing.T) {
			o := replayEvents(t, []attackcorpus.Step{{Source: attackcorpus.EximSpool, At: time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC)}})
			if o.Err == nil {
				t.Errorf("replay accepted an unreachable clock time in %d", year)
			}
		})
	}
}

func TestAttackCorpusEventsHeldQueueLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const line = `203.0.113.92 - - [11/30/2026:07:00:05 +0000] "GET /cpsess0123456789/execute/Themes/list HTTP/1.1" 401 0 "-" "curl/8.0" "-" "-" 2083`
		at := time.Date(2026, 11, 30, 7, 0, 5, 0, time.UTC)
		steps := slices.Repeat([]attackcorpus.Step{{Source: attackcorpus.CpanelAccessLog, At: at, Line: line}}, 501)
		o := replayEvents(t, steps)
		if o.Err == nil || o.Err.Error() != "finding queue dropped 1" {
			t.Errorf("loss of a held finding: got %v", o.Err)
		}
	})
}

func TestAttackCorpusEventsRestoresHooks(t *testing.T) {
	st := new(state.Store)
	previousStore := checks.SetSelfWriteStore(st)
	t.Cleanup(func() { checks.SetSelfWriteStore(previousStore) })

	originalExtractor, originalRelay := defaultAccountExtractor.Load(), PHPRelayEvaluator()
	t.Cleanup(func() {
		SetAccountExtractor(originalExtractor)
		SetPHPRelayEvaluator(originalRelay)
	})
	extractor, err := NewAccountExtractor("builtin:postfix-sasl")
	if err != nil {
		t.Fatal(err)
	}
	relay := &evaluator{}
	SetAccountExtractor(extractor)
	SetPHPRelayEvaluator(relay)
	previousProbe := hostHasMailBackend
	hostHasMailBackend = func() bool { return false }
	t.Cleanup(func() { hostHasMailBackend = previousProbe })
	for range 2 {
		synctest.Test(t, func(t *testing.T) {
			if _, err := newEventReplay(t, nil); err != nil {
				t.Fatal(err)
			}
			if currentAccountExtractor() == extractor || PHPRelayEvaluator() != nil || !hostHasMailBackend() {
				t.Fatal("sample inherited the outer mail hooks")
			}
		})
		if defaultAccountExtractor.Load() != extractor || PHPRelayEvaluator() != relay {
			t.Error("replay cleared the outer mail hooks")
		}
		if hostHasMailBackend() {
			t.Error("replay replaced the outer mail backend probe")
		}
	}
	if got := checks.SetSelfWriteStore(previousStore); got != st {
		t.Error("replay disconnected the outer self-write store")
	}
}

func TestAttackCorpusEventsUnreadStep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		step := attackcorpus.Step{Source: attackcorpus.SecureLog, At: time.Now(), Line: "Jan  1 00:00:00 host sshd[42]: Connection closed"}
		r, err := newEventReplay(t, []attackcorpus.Step{step})
		if err != nil {
			t.Fatal(err)
		}
		// The production reader reopens a failed descriptor on this poll
		// and defers reading the new record until the next one.
		if err := r.watchers[step.Source].file.Close(); err != nil {
			t.Fatal(err)
		}
		if err := r.feed(step); err == nil {
			t.Error("driver accepted a step the watcher did not consume")
		}
	})
}

// Every log source resolves to the reader a cPanel host runs for it.
func TestAttackCorpusEventsResolveEveryLogSource(t *testing.T) {
	d := &Daemon{webPeer: newWebPeerLog()}
	specs := d.fixedLogSpecs(eventHost, d.handleEximLine, shouldWatchEximMainlog(eventHost, nil))
	for _, src := range attackcorpus.Sources {
		path, ok := eventLogPaths[src]
		switch {
		case src == attackcorpus.EximSpool:
		case !ok:
			t.Errorf("no log path for %s", src)
		case src == attackcorpus.MailLog:
			if eventHost.MailLogPath() != path {
				t.Errorf("mail log reader follows %s, want %s", eventHost.MailLogPath(), path)
			}
		default:
			if _, found := findLogSpec(specs, path); !found {
				t.Errorf("no watch spec for %s at %s", src, path)
			}
		}
	}
}

// The driver must work before any corpus relies on it: findings carry their
// recorded times, a replay starts from empty state, and a held cPanel 401
// nothing explains is released before the outcome.
func TestAttackCorpusEventsDriver(t *testing.T) {
	attackcorpus.Offline(t)
	imap := func(clock, ip string) string {
		return "Nov 30 " + clock + " host dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<info@example.com>, method=PLAIN, rip=" + ip + ", lip=192.0.2.10, TLS, session=<AbCd3fGh1JkL>"
	}
	guesses := func(ip string, n int) string {
		var lines []string
		for i := range n {
			lines = append(lines, imap(fmt.Sprintf("07:00:%02d", 2*i), ip))
		}
		return strings.Join(lines, "\n") + "\n"
	}
	dir := t.TempDir()
	maillogEvents := `"events": [{"source": "maillog", "b64": "maillog.b64", "year": 2026}]`
	for _, s := range []struct{ name, kind, text, expect string }{
		{"a_guesses", "malicious", guesses("203.0.113.90", 5), `{"findings": [{"check": "mail_bruteforce", "min_severity": "critical"}], "incident": {"kind": "mailbox_bruteforce", "min_severity": "critical"}}`},
		{"b_same_guesses", "malicious", guesses("203.0.113.90", 5), `{"findings": [{"check": "mail_bruteforce", "min_severity": "critical"}], "incident": {"kind": "mailbox_bruteforce", "min_severity": "critical"}}`},
		{"c_four_failures", "control", guesses("203.0.113.91", 4), `{}`},
		{"d_same_four_failures", "control", guesses("203.0.113.91", 4), `{}`},
	} {
		writeEventCorpusSample(t, dir, "mail_bruteforce", s.name, fmt.Sprintf(`{
			"name": %q, "category": "mail_bruteforce", "kind": %q, "source": "synthetic",
			"description": "driver test", "provenance": "driver test", %s,
			"expect": {"events": %s}}`, s.name, s.kind, maillogEvents, s.expect),
			map[string]string{"maillog.b64": s.text})
	}
	writeEventCorpusSample(t, dir, "cpanel_bruteforce", "e_session_url_guess", `{
		"name": "e_session_url_guess", "category": "cpanel_bruteforce", "kind": "malicious", "source": "synthetic",
		"description": "driver test", "provenance": "driver test",
		"events": [{"source": "cpanel_access_log", "b64": "access.b64"}],
		"expect": {"events": {"findings": [{"check": "api_auth_failure_realtime", "min_severity": "high"}], "incident_gap": "one failure"}}}`,
		map[string]string{"access.b64": `203.0.113.92 - - [11/30/2026:07:00:05 +0000] "GET /cpsess0123456789/execute/Themes/list HTTP/1.1" 401 0 "-" "curl/8.0" "-" "-" 2083` + "\n"})
	// Package state: the outbound rate windows outlive any one daemon.
	var sends []string
	for i := range 30 {
		sends = append(sends, fmt.Sprintf("2026-11-30 10:%02d:00 1wQc%02d-0005Ef-2M <= info@example.com H=(laptop) [198.51.100.93]:%d P=esmtpsa X=TLS1.3:TLS_AES_256_GCM_SHA384:256 CV=no A=dovecot_login:info@example.com S=1840 id=%d@example.com T=\"Notes\" for r%d@example.net", i/6, i, 54000+i, i, i%3))
	}
	for _, name := range []string{"f_sends", "g_same_sends"} {
		writeEventCorpusSample(t, dir, "outbound_spam", name, fmt.Sprintf(`{
			"name": %q, "category": "outbound_spam", "kind": "control", "source": "synthetic",
			"description": "driver test", "provenance": "driver test",
			"events": [{"source": "exim_mainlog", "b64": "exim.b64"}], "expect": {"events": {}}}`, name),
			map[string]string{"exim.b64": strings.Join(sends, "\n") + "\n"})
	}
	samples, err := attackcorpus.Load(dir, "private")
	if err != nil || len(samples) != 7 {
		t.Fatalf("Load = %d samples, %v; want 7", len(samples), err)
	}
	slices.SortFunc(samples, func(a, b attackcorpus.Sample) int { return strings.Compare(a.Name, b.Name) })

	var checks [][]string
	for _, s := range samples {
		o := runEventSample(t, s)
		if o.Err != nil {
			t.Fatalf("%s: driver error: %s", s.Name, attackcorpus.DriverErrorText(o.Err))
		}
		if r := attackcorpus.Judge(s, attackcorpus.Events, o); !r.Pass {
			t.Errorf("%s: judge: %v", s.Name, r.Failures)
		}
		var names []string
		for _, f := range o.Findings {
			names = append(names, f.Check)
		}
		checks = append(checks, names)
		if s.Name == "a_guesses" {
			// The fifth failure trips the tracker at its recorded time.
			want := time.Date(2026, 11, 30, 7, 0, 8, 0, time.Local)
			if len(o.Findings) == 0 || !o.Findings[0].Timestamp.Equal(want) {
				t.Errorf("first finding is not stamped %s: %+v", want, o.Findings)
			}
		}
	}
	// A replay that inherited the previous sample's tracker would suppress
	// the repeat, or count the second four failures as eight.
	if !slices.Equal(checks[0], checks[1]) {
		t.Errorf("repeated sample gave %v, then %v", checks[0], checks[1])
	}
}

func writeEventCorpusSample(t *testing.T, corpus, category, name, manifest string, files map[string]string) {
	t.Helper()
	dir := filepath.Join(corpus, category, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	files["sample.json"] = manifest
	for file, text := range files {
		if file != "sample.json" {
			text = base64.StdEncoding.EncodeToString([]byte(text))
		}
		if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
