package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/maillog"
	"github.com/pidginhost/csm/internal/state"
)

func TestResumePositionLinks(t *testing.T) {
	for _, kind := range []string{"directory", "symlink", "hardlink", "directory swapped"} {
		t.Run(kind, func(t *testing.T) {
			h := newLogHost(t)
			dir := filepath.Join(h.state, logPositionDir)
			h.write("log", "unrelated")
			h.write("other", "keep")
			if kind == "directory" {
				h.must(os.Symlink(h.dir, dir))
			} else {
				h.must(os.Mkdir(dir, 0700))
			}
			p := openLogPositions(h.state)
			switch kind {
			case "directory swapped":
				h.must(os.Rename(dir, dir+".old"))
				h.must(os.Symlink(h.dir, dir))
			case "symlink":
				h.must(os.Symlink(h.path("log"), filepath.Join(dir, "log")))
			case "hardlink":
				h.must(os.Link(h.path("log"), filepath.Join(dir, "log")))
			}
			p.source("log").saveFile(1, 2, "x\n", time.Now())
			p.dropUnused()
			p.close()
			for name, want := range map[string]string{"log": "unrelated\n", "other": "keep\n"} {
				data, err := os.ReadFile(h.path(name))
				if err != nil || string(data) != want {
					t.Errorf("changed %s outside state (%v)", name, err)
				}
			}
		})
	}
}

func TestResumeRotationBoundaries(t *testing.T) {
	for _, kind := range []string{"short copy", "equal mtimes", "same second", "regrown with common suffix", "same prefix new inode", "duplicate link"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newLogHost(t)
				old := "x"
				if kind == "regrown with common suffix" {
					old = stamped(time.Now(), "old") + strings.Repeat("x", 300)
				}
				if kind == "same prefix new inode" {
					old = strings.Repeat("same", 30)
				}
				h.write("log", old)
				h.watch(false, nil, "log")
				at := time.Now()
				if kind == "same second" {
					at = at.Add(-2 * logWatcherPollInterval)
				}
				one, two := stamped(at, "one"), stamped(at, "two")
				want := []string{one, two}
				switch kind {
				case "short copy":
					h.write("log.1", old, one)
					h.must(os.Truncate(h.path("log"), 0))
				case "equal mtimes", "duplicate link":
					h.write("log", one)
					h.must(os.Rename(h.path("log"), h.path("log.2")))
					if kind == "duplicate link" {
						h.must(os.Link(h.path("log.2"), h.path("log.1")))
					} else {
						middle := stamped(at, "middle")
						h.write("log.1", middle)
						want = []string{one, middle, two}
					}
					for _, n := range []string{"log.1", "log.2"} {
						h.must(os.Chtimes(h.path(n), at, at))
					}
				case "same second":
					h.must(os.Truncate(h.path("log"), 0))
					h.write("log", one)
				case "regrown with common suffix":
					h.must(os.Truncate(h.path("log"), 0))
					one += strings.Repeat("x", 300)
					want[0] = one
					h.write("log", one)
				case "same prefix new inode":
					h.write("log", one)
					h.must(os.Rename(h.path("log"), h.path("log.1")))
					h.write("log", old)
					want = []string{one, old, two}
				}
				h.write("log", two)
				h.watch(false, nil, "log")
				h.want("after rotation", want...)
				h.watch(false, nil, "log")
				h.want("next restart")
			})
		})
	}
}

func TestResumeUsesSnapshotEnd(t *testing.T) {
	h := newLogHost(t)
	h.write("log")
	d := New(&config.Config{}, nil, nil, "")
	d.logPositions = openLogPositions(h.state)
	w, err := newObservedLogWatcher(h.spec("log"), d.cfg, d.alertCh)
	h.must(err)
	defer w.Stop()
	w.pos = d.logPositions.source(w.path)
	w.savePosition()
	d.logPositions.close()
	d.logPositions = openLogPositions(h.state)
	first, second := stamped(time.Now(), "old"), stamped(time.Now(), "append")
	h.write("log", first)
	defer d.logPositions.close()
	d.resumeWatcher(w, w.path, "log")
	h.write("log", second)
	w.replayBacklog(func(time.Time) bool { return true })
	h.want("snapshot", first)
	w.readNewLines()
	h.want("live", second)
}

func TestResumeWebCounters(t *testing.T) {
	for _, kind := range []string{"undated", "future", "late old", "stale then recent", "recent then live"} {
		t.Run(kind, func(t *testing.T) {
			resetAccessLogTrackers(t)
			synctest.Test(t, func(t *testing.T) {
				h := newLogHost(t)
				start := func(d *Daemon) {
					d.startLogWatch(logWatchSpec{path: h.path("log"), handler: parseAccessLogBruteForce, producer: checkpolicy.ProducerAccessLog})
				}
				h.write("log")
				h.run(false, nil, start)
				now := time.Now()
				line := func(at time.Time) string { return webLoginLine(at, "203.0.113.7") }
				first := line(now)
				other := first
				n := accessLogWPLoginThreshold - 1
				want := 0
				switch kind {
				case "undated":
					other = strings.Replace(first, now.Format("02/Jan/2006:15:04:05 -0700"), "invalid", 1)
				case "future":
					other = line(now.Add(time.Hour))
				case "late old":
					other = line(now.Add(-4 * time.Hour))
				case "stale then recent":
					first = line(now.Add(-4 * time.Hour))
					n = accessLogWPLoginThreshold
					want = 2
				case "recent then live":
					n = accessLogWPLoginThreshold
					want = 1
				}
				count := 1
				if kind == "stale then recent" {
					count = n
				}
				for range count {
					h.write("log", first)
				}
				for range n {
					h.write("log", other)
				}
				d := h.run(false, func() {
					if kind == "recent then live" {
						h.write("log", first)
					}
				}, start)
				if len(d.alertCh) != want {
					t.Fatalf("got %d alerts, want %d", len(d.alertCh), want)
				}
				if want == 2 {
					old, fresh := <-d.alertCh, <-d.alertCh
					if !old.Timestamp.Before(now.Add(-admission.RootFreshness)) || !fresh.Timestamp.Equal(now) {
						t.Errorf("times %v, %v", old.Timestamp, fresh.Timestamp)
					}
				}
			})
		})
	}
}

func TestResumeDates(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 1, 0, 0, time.UTC)
	for _, tc := range []struct {
		p    admission.ProducerID
		line string
		want time.Time
	}{
		{checkpolicy.ProducerMailLog, "Dec 31 23:59:59 mail", now.Add(-61 * time.Second)},
		{checkpolicy.ProducerMailLog, "Feb 29 00:01:00 mail", time.Time{}},
		{checkpolicy.ProducerMailLog, "Jan  1 00:01:00junk", time.Time{}},
		{checkpolicy.ProducerEximLog, "Jan  1 00:01:00 message", time.Time{}},
		{checkpolicy.ProducerEximLog, "[2026-01-01 00:01:00] message", time.Time{}},
		{checkpolicy.ProducerEximLog, "2026-01-01 01:00:00 +0100 message", now.Add(-time.Minute)},
		{checkpolicy.ProducerEximLog, "2026-01-01 00:01:00.1 message", time.Time{}},
		{checkpolicy.ProducerMailLog, "2026-01-01T00:01:00+24:00 mail", time.Time{}},
	} {
		at, ok := backlogTime(tc.p, tc.line, now)
		if ok == tc.want.IsZero() || !at.Equal(tc.want) {
			t.Errorf("%s %q: %v (%v), want %v", tc.p, tc.line, at, ok, tc.want)
		}
	}
}

func TestResumeMailResponseExpiresInQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := New(&config.Config{}, nil, nil, "")
		now := time.Now()
		var calls int
		respond := func(*config.Config, []alert.Finding) []alert.Finding { calls++; return nil }
		f := alert.Finding{Check: "mail_account_compromised", Timestamp: now, Observation: alert.Observation{Producer: string(checkpolicy.ProducerEximLog), ObservedAt: now}}
		replayClock.Store(&now)
		setReplayIdentity(&f, checkpolicy.ProducerEximLog, now)
		replayClock.Store(nil)
		time.Sleep(admission.RootFreshness)
		d.respondToMailEvidence(d.cfg, []alert.Finding{f}, respond)
		if calls != 0 {
			t.Fatal("expired mail evidence reached response")
		}
	})
}

func TestResumeJournalClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newLogHost(t)
		var j fakeJournal
		j.install(t)
		var got []string
		start := func(d *Daemon) {
			d.resumeJournal("mail", nil, nil, func() []maillog.SenderRule { return nil }, func(l maillog.Line) bool {
				got = append(got, fmt.Sprint(logNow().Equal(l.Position.ObservedAt)))
				return true
			})
		}
		j.add(time.Now(), "before")
		h.run(false, nil, start)
		j.add(time.Now().Add(time.Hour), "future")
		j.add(time.Now().Add(-time.Hour), "old")
		j.add(time.Now(), "now")
		h.run(false, nil, start)
		if fmt.Sprint(got) != "[true true]" {
			t.Errorf("valid journal times %v", got)
		}
	})
}

func TestResumeStaleSMTPDoesNotPrimeLiveCounters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Thresholds.SMTPBruteForceThreshold = 2
		cfg.Thresholds.SMTPBruteForceWindowMin = 240
		d := New(cfg, nil, nil, "")
		d.logReplay = newLogReplay()
		defer replayClock.Store(nil)
		now := time.Now()
		for _, at := range []time.Time{now.Add(-3 * time.Hour), now} {
			replayClock.Store(&at)
			line := at.Format(time.DateTime) + makeEximDovecotFailLine("192.0.2.9", "user@example.com")[len(time.DateTime):]
			d.handleEximLine(line, alert.Observation{Producer: string(checkpolicy.ProducerEximLog), ObservedAt: at}, cfg)
		}
		if calls, _ := d.smtpAuthTracker.Stats(); calls != 1 {
			t.Errorf("%d attempts reached live counters, want one", calls)
		}
	})
}

func TestResumeInvalidMailTimeCannotSuspend(t *testing.T) {
	db := withMailboxStore(t)
	for _, delta := range []time.Duration{-3 * time.Hour, time.Hour} {
		at := time.Now().Add(delta)
		replayClock.Store(&at)
		func() {
			defer replayClock.Store(nil)
			observeMailboxSignal(&config.Config{}, "user@example.com", mailboxSignal{kind: signalBruteCrack, at: at})
		}()
	}
	e, err := db.GetMailboxEvidence("user@example.com")
	if err != nil || len(e.Signals) != 0 {
		t.Errorf("mail evidence after stale/future log: %d signals, %v", len(e.Signals), err)
	}
}

func TestResumeLocalClockChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		prev := time.Local
		defer func() { time.Local = prev }()
		time.Local = time.FixedZone("before", 3*3600)
		h := newLogHost(t)
		h.write("log")
		h.watch(false, nil, "log")
		time.Sleep(time.Minute)
		h.write("log", stamped(time.Now(), "local"), time.Now().Format(time.DateTime+" -0700")+" explicit")
		time.Sleep(3 * time.Hour)
		time.Local = time.UTC
		h.watch(false, nil, "log")
		if len(h.lines) != 2 || h.lines[0].obs.Stream != "" || h.lines[1].obs.Stream == "" || time.Since(h.lines[1].clock) < 3*time.Hour {
			t.Errorf("log times after local zone changed: %+v", h.lines)
		}
	})
}

func TestResumeParkedFindingKeepsExpiry(t *testing.T) {
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	at := time.Now().Add(-3 * time.Hour)
	f := alert.Finding{Check: "mail_account_compromised", Timestamp: at}
	replayClock.Store(&at)
	setReplayIdentity(&f, checkpolicy.ProducerEximLog, at)
	replayClock.Store(nil)
	if err = st.AppendPendingFindings([]alert.Finding{f}); err != nil {
		t.Fatal(err)
	}
	parked, err := st.TakePendingFindings()
	if err != nil || len(parked) != 1 || !expiredLogFinding(parked[0]) {
		t.Fatalf("parked evidence lost its expiry: %v", err)
	}
}

func TestResumeEmptyJournal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newLogHost(t)
		var j fakeJournal
		j.install(t)
		var seen int
		start := func(d *Daemon) {
			d.resumeJournal("mail", nil, nil, func() []maillog.SenderRule { return nil }, func(l maillog.Line) bool {
				seen++
				return true
			})
		}
		h.run(false, nil, start)
		j.add(time.Now(), "first")
		h.run(false, nil, start)
		if seen != 1 {
			t.Errorf("first entry delivered %d times", seen)
		}
		h.run(false, nil, start)
		if seen != 1 {
			t.Errorf("after restart first entry delivered %d times", seen)
		}
	})
}

func TestResumeLiveRotationDrainsOriginal(t *testing.T) {
	h := newLogHost(t)
	h.write("log", "before")
	positions := openLogPositions(h.state)
	defer positions.close()
	w, err := newObservedLogWatcher(h.spec("log"), &config.Config{}, make(chan alert.Finding, 2))
	h.must(err)
	defer w.Stop()
	w.pos = positions.source(w.path)
	w.savePosition()
	h.write("log", "tail")
	h.must(os.Rename(w.path, w.path+".1"))
	h.write("log", "replacement")
	w.reopen()
	w.readNewLines()
	h.want("handoff", "tail", "replacement")
	w.readNewLines()
	h.want("next poll")
}

func TestResumeDelayedNoticeKeepsClock(t *testing.T) {
	now := time.Now()
	replayClock.Store(&now)
	defer replayClock.Store(nil)
	old := now.Add(-3 * time.Hour)
	var at time.Time
	w := LogWatcher{
		backlog:       &logBacklog{},
		modsecPending: []modsecNativeNotice{{received: old}},
		handler:       func(string, *config.Config) []alert.Finding { at = logNow(); return nil },
	}
	w.releaseModSecNotice()
	if !at.Equal(old) || !logNow().Equal(now) {
		t.Errorf("notice counted at %v, want %v, next line clock %v", at, old, logNow())
	}
}

func TestResumePositionSyncUsesElapsedTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := openLogPositions(t.TempDir())
		defer p.close()
		f := p.source("log")
		first := time.Now().Add(-24 * time.Hour)
		replayClock.Store(&first)
		defer replayClock.Store(nil)
		for i := range 24 {
			f.saveFile(1, int64(2*(i+1)), "x\n", first.Add(time.Duration(i)*time.Hour))
		}
		if !f.synced.Equal(first) {
			t.Fatal("log stamps forced repeated syncs")
		}
		time.Sleep(logPositionLag)
		f.saveFile(1, 50, "x\n", time.Now())
		if !f.synced.Equal(time.Now()) {
			t.Fatal("position not synced after interval")
		}
	})
}

func TestResumePositionRecoversFromWriteError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		state := t.TempDir()
		p := openLogPositions(state)
		f := p.source("log")
		f.saveFile(1, 2, "x\n", time.Now())
		if err := f.f.Close(); err != nil {
			t.Fatal(err)
		}
		f.saveFile(1, 4, "x\n", time.Now())
		time.Sleep(logPositionLag)
		f.saveFile(1, 6, "x\n", time.Now())
		p.close()
		next := openLogPositions(state)
		defer next.close()
		if got, ok := next.source("log").take(); !ok || got.Offset != 6 {
			t.Errorf("position after recovery %d, valid %v", got.Offset, ok)
		}
	})
}

func TestResumeRejectsAmbiguousTimes(t *testing.T) {
	now := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	web := webLoginLine(now, "192.0.2.1")
	for _, line := range []string{
		strings.Replace(web, "+0000", "+0060", 1),
		strings.Replace(web, "+0000", "+2400", 1),
		strings.Replace(web, `"POST`, `"client" [31/Dec/2025:13:00:00 +0000] "POST`, 1),
	} {
		if _, ok := backlogTime(checkpolicy.ProducerAccessLog, line, now); ok {
			t.Error("accepted ambiguous access time")
		}
	}
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	for _, stamp := range []string{"2026-03-08 02:15:00", "2026-11-01 01:15:00"} {
		b := logBacklog{started: time.Date(2026, 12, 1, 0, 0, 0, 0, loc)}
		if _, dated, _ := b.date(checkpolicy.ProducerEximLog, stamp+" mail"); dated {
			t.Errorf("accepted ambiguous or nonexistent time %s", stamp)
		}
	}
	b := logBacklog{started: now, zoneChanged: true}
	if _, dated, _ := b.date(checkpolicy.ProducerEximLog, "2026-01-01 01:00:00 [client] +0000"); dated {
		t.Error("used client text as server offset")
	}
}

func TestResumeStoppedBeforeFirstRead(t *testing.T) {
	stop := make(chan struct{})
	close(stop)
	replayInOrder([]backlogSource{{name: "log", read: func(func(time.Time) bool) { t.Error("read backlog after shutdown") }}}, stop)
}

func TestResumeCopyOfConsumedPrefix(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newLogHost(t)
		h.write("log", "short")
		h.watch(false, nil, "log")
		h.must(os.Rename(h.path("log"), h.path("unrelated")))
		h.write("log", "short", "new")
		h.watch(false, nil, "log")
		h.want("restored copy", "new")
	})
}

func TestResumeExpiredCannotHideEligibleAlert(t *testing.T) {
	now := time.Now()
	replayClock.Store(&now)
	defer replayClock.Store(nil)
	var batch []alert.Finding
	for _, age := range []time.Duration{3 * time.Hour, 90 * time.Minute} {
		f := alert.Finding{Check: "test", SourceIP: "192.0.2.1", Timestamp: now.Add(-age)}
		setReplayIdentity(&f, checkpolicy.ProducerEximLog, f.Timestamp)
		batch = append(batch, f)
	}
	if got := alert.Deduplicate(batch); len(got) != 2 || got[1].AutoIPResponseEvaluated {
		t.Fatalf("expired finding hid eligible evidence, %d findings", len(got))
	}
}

func TestResumeExpiredDispatchOnlyReports(t *testing.T) {
	withMailboxStore(t)
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	d := New(&config.Config{}, st, nil, "")
	previous := alert.CentralHook
	var calls []string
	alert.SetCentralHook(func(f alert.Finding) { calls = append(calls, f.SourceIP) })
	t.Cleanup(func() { alert.SetCentralHook(previous) })
	now := time.Now()
	old := now.Add(-3 * time.Hour)
	d.dispatchBatch([]alert.Finding{
		{Check: "smtp_bruteforce", Severity: alert.Warning, SourceIP: "192.0.2.1", Message: "old", TenantID: "old", Timestamp: old, LogReplayAt: old},
		{Check: "smtp_bruteforce", Severity: alert.Warning, SourceIP: "192.0.2.2", Message: "new", TenantID: "new", Timestamp: now},
	})
	if _, count := st.ReadHistory(10, 0); count != 2 {
		t.Errorf("history contains %d alerts, want both", count)
	}
	if len(calls) != 1 || calls[0] != "192.0.2.2" {
		t.Errorf("central enforcement received %v", calls)
	}
	if n := len(IncidentCorrelator().Snapshot()); n != 1 {
		t.Errorf("%d active incidents, want one", n)
	}
}

func TestResumeEmptyBeforeCopyTruncate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newLogHost(t)
		h.write("log")
		h.write("log.2", "previous rotation")
		before := time.Now().Add(-time.Hour)
		h.must(os.Chtimes(h.path("log.2"), before, before))
		h.watch(false, nil, "log")
		time.Sleep(time.Minute)
		one := stamped(time.Now(), "first")
		h.write("log.1", one)
		h.must(os.Chtimes(h.path("log.1"), time.Now(), time.Now()))
		h.must(os.Truncate(h.path("log"), 0))
		time.Sleep(time.Minute)
		h.watch(false, nil, "log")
		h.want("first rotation", one)
		h.watch(false, nil, "log")
		h.want("still empty")
	})
}

func TestResumeMailRegrownDuringHandoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newLogHost(t)
		prev := config.Active()
		config.SetActive(nil)
		defer config.SetActive(prev)
		h.write("mail", "old")
		h.run(false, nil, func(d *Daemon) {
			d.cfg.MailLogs = config.MailLogsConfig{Source: "file", File: h.path("mail")}
			d.startMailLogReader("", func(line string, _ alert.Observation, _ *config.Config) []alert.Finding {
				h.lines = append(h.lines, handledLine{text: line})
				return nil
			})
			h.must(os.Truncate(h.path("mail"), 0))
			h.write("mail", "new generation")
		})
		h.want("mail handoff", "new generation\n")
	})
}

// A replayed alert waits for room in the queue, and its quiet time counts
// from the line. One the shutdown refused starts none.
func TestResumeAlertCooldownCountsFromTheLine(t *testing.T) {
	db := withMailboxStore(t)
	at := time.Now().Add(-3 * time.Hour).Truncate(time.Second)
	replayClock.Store(&at)
	defer replayClock.Store(nil)
	line := stamped(at, "DKIM: signing failed for example.org: key not found")
	stop := make(chan struct{})
	ch := make(chan alert.Finding, 1)
	w := &LogWatcher{alertCh: ch, producer: checkpolicy.ProducerEximLog, backlog: &logBacklog{stop: stop}}
	emit := func() {
		w.emitLineFindings(parseEximLogLine(line, &config.Config{}), line, alert.Observation{}, at)
	}
	ch <- alert.Finding{Check: "earlier"}

	stopped := make(chan struct{})
	go func() { defer close(stopped); emit() }()
	close(stop)
	<-stopped
	if got := db.GetMetaString("dkim_fail:example.org"); got != "" {
		t.Fatalf("a refused alert started a quiet time at %s", got)
	}

	w.backlog.stop = make(chan struct{})
	delivered := make(chan struct{})
	go func() { defer close(delivered); emit() }()
	if f := <-ch; f.Check != "earlier" {
		t.Fatalf("got %s first", f.Check)
	}
	select {
	case f := <-ch:
		if f.Check != "email_dkim_failure" || !f.LogReplayAt.Equal(at) {
			t.Fatalf("got %s dated %s", f.Check, f.LogReplayAt)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the full queue dropped the replayed alert")
	}
	<-delivered
	if got, err := time.Parse(time.RFC3339, db.GetMetaString("dkim_fail:example.org")); err != nil || !got.Equal(at) {
		t.Fatalf("quiet time counts from %s (%v), want %s", got, err, at)
	}
	if emit(); len(ch) != 0 {
		t.Fatal("the same failure alerted twice")
	}
}
