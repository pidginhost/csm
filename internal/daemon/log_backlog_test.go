package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/antispam"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/maillog"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/store"
)

// handledLine is one line a test handler received.
type handledLine struct {
	text  string
	clock time.Time
	obs   alert.Observation
}

// logHost is a host whose daemon can be started and stopped around writes to
// its logs.
type logHost struct {
	t     *testing.T
	state string
	dir   string
	lines []handledLine
}

func newLogHost(t *testing.T) *logHost {
	return &logHost{t: t, state: t.TempDir(), dir: t.TempDir()}
}

func (h *logHost) path(name string) string { return filepath.Join(h.dir, name) }

func (h *logHost) write(name string, lines ...string) {
	h.t.Helper()
	f, err := os.OpenFile(h.path(name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		h.t.Fatal(err)
	}
	defer f.Close()
	for _, line := range lines {
		if _, err := f.WriteString(line + "\n"); err != nil {
			h.t.Fatal(err)
		}
	}
}

// spec watches name and records every line its handler gets.
func (h *logHost) spec(name string) logWatchSpec {
	return logWatchSpec{path: h.path(name), producer: checkpolicy.ProducerEximLog,
		observed: func(line string, obs alert.Observation, _ *config.Config) []alert.Finding {
			h.lines = append(h.lines, handledLine{line, logNow(), obs})
			return []alert.Finding{{Check: "test", Message: line}}
		}}
}

// run runs a daemon over the logs, calls during once they are live, and stops
// it: as systemd does, or as a kill does, without a last word.
func (h *logHost) run(killed bool, during func(), start func(d *Daemon)) *Daemon {
	h.t.Helper()
	d := New(&config.Config{StatePath: h.state}, nil, nil, "")
	d.logPositions = openLogPositions(h.state)
	d.logReplay = newLogReplay()
	start(d)
	d.logPositions.dropUnused()
	d.runLogReplay()
	d.allowLogReplay()
	synctest.Wait()
	if during != nil {
		during()
	}
	time.Sleep(2 * logWatcherPollInterval)
	synctest.Wait()
	close(d.stopCh)
	d.wg.Wait()
	if !killed {
		d.logPositions.close()
	}
	return d
}

func (h *logHost) watch(killed bool, during func(), names ...string) *Daemon {
	h.t.Helper()
	return h.run(killed, during, func(d *Daemon) {
		for _, name := range names {
			d.startLogWatch(h.spec(name))
		}
	})
}

// takeTexts returns the lines handled since the last call.
func (h *logHost) takeTexts() []string {
	var out []string
	for _, l := range h.lines {
		out = append(out, l.text)
	}
	h.lines = nil
	return out
}

func (h *logHost) want(when string, want ...string) {
	h.t.Helper()
	if got := h.takeTexts(); !slices.Equal(got, want) {
		h.t.Fatalf("%s:\n got %q\nwant %q", when, got, want)
	}
}

func stamped(at time.Time, text string) string { return at.Format(time.DateTime) + " " + text }

// A log is read from its end the first time, and from where it was left ever
// after, each line once and at the time it was written.
func TestLogLinesWrittenWhileDownAreReadOnce(t *testing.T) {
	for _, killed := range []bool{false, true} {
		t.Run(fmt.Sprintf("killed=%v", killed), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newLogHost(t)
				h.write("log", stamped(time.Now(), "before the first start"))
				live := stamped(time.Now(), "while running")
				h.watch(killed, func() { h.write("log", live) }, "log")
				h.want("first run", live)

				time.Sleep(time.Minute)
				wrote := time.Now().Truncate(time.Second)
				missed := stamped(wrote, "while down")
				h.write("log", missed)
				time.Sleep(3 * time.Hour)
				d := h.watch(killed, nil, "log")
				if len(h.lines) != 1 || !h.lines[0].clock.Equal(wrote) || !h.lines[0].obs.ObservedAt.Equal(wrote) {
					t.Fatalf("second run handled %+v, want one line at %v", h.lines, wrote)
				}
				h.want("second run", missed)
				if f := <-d.alertCh; !f.Timestamp.Equal(wrote) || !f.Observation.ObservedAt.Equal(wrote) {
					t.Fatalf("finding stamped %v, observed %v, want %v", f.Timestamp, f.Observation.ObservedAt, wrote)
				}
				h.watch(killed, nil, "log")
				h.want("third run")
				if logReplaying() {
					t.Fatal("the replay clock is still set")
				}
			})
		})
	}
}

// Rotation while the daemon was down hides neither the rest of the old file
// nor the new one, and never repeats a line.
func TestLogBacklogAcrossRotation(t *testing.T) {
	const handled = "handled before the stop and long enough to recognise"
	for _, tc := range []struct {
		name   string
		rotate func(h *logHost)
		want   []string
	}{
		{"renamed", func(h *logHost) {
			h.write("log", stamped(time.Now(), "old rest"))
			h.must(os.Rename(h.path("log"), h.path("log.1")))
			h.write("log", stamped(time.Now(), "new"))
		}, []string{"old rest", "new"}},
		{"renamed with a date", func(h *logHost) {
			h.write("log", stamped(time.Now(), "old rest"))
			h.must(os.Rename(h.path("log"), h.path("log-20261223")))
			h.write("log", stamped(time.Now(), "new"))
		}, []string{"old rest", "new"}},
		{"renamed twice", func(h *logHost) {
			h.write("log", stamped(time.Now(), "old rest"))
			h.must(os.Rename(h.path("log"), h.path("log.2")))
			h.must(os.Chtimes(h.path("log.2"), time.Now(), time.Now()))
			time.Sleep(time.Hour)
			h.write("log.1", stamped(time.Now(), "between"))
			h.must(os.Chtimes(h.path("log.1"), time.Now(), time.Now()))
			h.write("log", stamped(time.Now(), "new"))
		}, []string{"old rest", "between", "new"}},
		{"copied and truncated", func(h *logHost) {
			h.write("log", stamped(time.Now(), "old rest"))
			data, err := os.ReadFile(h.path("log"))
			h.must(err)
			h.must(os.WriteFile(h.path("log.1"), data, 0o600))
			h.must(os.Truncate(h.path("log"), 0))
			h.write("log", stamped(time.Now(), "new"))
		}, []string{"old rest", "new"}},
		{"truncated and grown past the old position", func(h *logHost) {
			h.must(os.Truncate(h.path("log"), 0))
			h.write("log", stamped(time.Now(), "new"), stamped(time.Now(), strings.Repeat("x", 500)))
		}, []string{"new", strings.Repeat("x", 500)}},
		{"compressed", func(h *logHost) {
			h.write("log", stamped(time.Now(), "old rest"))
			h.must(os.Rename(h.path("log"), h.path("log.1.gz")))
			h.must(os.WriteFile(h.path("log.1.gz"), []byte("compressed"), 0o600))
			h.write("log", stamped(time.Now(), "new"))
		}, []string{"new"}},
		{"restored from a copy that lost its end", func(h *logHost) {
			// The old line is still in it and must not be handled again.
			h.must(os.Remove(h.path("log")))
			h.write("log", stamped(time.Now().Add(-2*time.Hour-time.Minute), handled), stamped(time.Now(), "new"))
		}, []string{"new"}},
		{"replaced by a link to another log", func(h *logHost) {
			h.write("log", stamped(time.Now(), "old rest"))
			h.must(os.Rename(h.path("log"), h.path("elsewhere")))
			h.must(os.Symlink(h.path("elsewhere"), h.path("log.1")))
			h.write("log", stamped(time.Now(), "new"))
		}, []string{"new"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newLogHost(t)
				h.write("log")
				h.watch(true, func() { h.write("log", stamped(time.Now(), handled)) }, "log")
				h.takeTexts()
				time.Sleep(2 * time.Hour)
				tc.rotate(h)
				time.Sleep(time.Second)
				h.watch(true, nil, "log")
				var got []string
				for _, text := range h.takeTexts() {
					got = append(got, text[len(time.DateTime)+1:])
				}
				if !slices.Equal(got, tc.want) {
					t.Fatalf("got %q, want %q", got, tc.want)
				}
				h.watch(true, nil, "log")
				h.want("the start after it")
			})
		})
	}
}

func (h *logHost) must(err error) {
	h.t.Helper()
	if err != nil {
		h.t.Fatal(err)
	}
}

// The newest lines survive the cap, whole, across a rotated file and the
// current one, and the skipped bytes are counted.
func TestLogBacklogIsCapped(t *testing.T) {
	old := logBacklogMaxBytes
	t.Cleanup(func() { logBacklogMaxBytes = old })
	for _, rotated := range []bool{false, true} {
		t.Run(fmt.Sprintf("rotated=%v", rotated), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newLogHost(t)
				h.write("log")
				h.watch(true, func() { h.write("log", stamped(time.Now(), "handled, and long enough to recognise")) }, "log")
				h.takeTexts()
				var lines []string
				for i := range 10 {
					lines = append(lines, stamped(time.Now(), fmt.Sprintf("line %d", i)))
				}
				h.write("log", lines[:9]...)
				if rotated {
					h.must(os.Rename(h.path("log"), h.path("log.1")))
				}
				h.write("log", lines[9])
				size := int64(len(lines[0]) + 1)
				logBacklogMaxBytes = 3*size + 5
				skipLogBytes("test", 0, "registers the counter")
				before := logSkippedBytes.Value()
				h.watch(true, nil, "log")
				h.want("capped", lines[7:]...)
				if got := logSkippedBytes.Value() - before; got != float64(7*size-5) {
					t.Fatalf("%v bytes reported as skipped, want %v", got, 7*size-5)
				}
			})
		})
	}
}

// A line that takes the daemon down is not read again: it would take every
// later start down too.
func TestLogLineThatStopsTheDaemonIsNotReadAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newLogHost(t)
		h.write("log")
		h.watch(true, nil, "log")
		first, second := stamped(time.Now(), "fatal"), stamped(time.Now(), "after it")
		h.write("log", first, second)

		d := New(&config.Config{StatePath: h.state}, nil, nil, "")
		d.logPositions = openLogPositions(h.state)
		w, err := NewLogWatcher(h.path("log"), d.cfg, func(string, *config.Config) []alert.Finding { panic("fatal") }, d.alertCh)
		h.must(err)
		d.resumeWatcher(w, h.path("log"), "log")
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("the handler was not reached")
				}
			}()
			w.replayBacklog(func(time.Time) bool { return true })
		}()

		h.watch(true, nil, "log")
		h.want("next start", second)
	})
}

// A stop in the middle of a backlog leaves the rest for the next start.
func TestStoppedLogBacklogContinues(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newLogHost(t)
		h.write("log")
		h.watch(true, nil, "log")
		time.Sleep(time.Minute)
		lines := []string{stamped(time.Now(), "one"), stamped(time.Now(), "two"), stamped(time.Now(), "three")}
		h.write("log", lines...)
		d := New(&config.Config{StatePath: h.state}, nil, nil, "")
		d.logPositions = openLogPositions(h.state)
		w, err := newObservedLogWatcher(h.spec("log"), d.cfg, d.alertCh)
		h.must(err)
		d.resumeWatcher(w, h.path("log"), "log")
		turns := 0
		w.replayBacklog(func(time.Time) bool { turns++; return turns < 2 })
		w.Stop()
		h.want("stopped", lines[0])
		h.watch(true, nil, "log")
		h.want("next start", lines[1:]...)
	})
}

// A line that carries no time, or one that has not come yet, proves nothing
// recent: it names no position, so nothing is blocked on it.
func TestUndatedBacklogLineIsNotFresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newLogHost(t)
		h.write("log")
		h.watch(true, nil, "log")
		time.Sleep(time.Minute)
		wrote := time.Now().Truncate(time.Second)
		h.write("log", stamped(wrote, "dated"), "undated", stamped(wrote.AddDate(1, 0, 0), "future"))
		time.Sleep(3 * time.Hour)
		d := h.watch(true, nil, "log")
		if len(h.lines) != 3 {
			t.Fatalf("handled %+v", h.lines)
		}
		for i, l := range h.lines {
			if !l.clock.Equal(wrote) {
				t.Errorf("%q counted at %v, want %v", l.text, l.clock, wrote)
			}
			if f := <-d.alertCh; !f.Timestamp.Equal(wrote) || i > 0 && f.Observation != (alert.Observation{}) {
				t.Errorf("%q: finding at %v observed as %+v", l.text, f.Timestamp, f.Observation)
			}
		}
	})
}

// Detectors join lines of several logs, so the backlogs are read together in
// the order they were written.
func TestLogBacklogsAreReadInTheOrderWritten(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newLogHost(t)
		h.write("a")
		h.write("b")
		h.watch(true, nil, "a", "b")
		time.Sleep(time.Minute)
		at := time.Now().Truncate(time.Second)
		h.write("a", stamped(at, "a1"), stamped(at.Add(4*time.Second), "a2"), stamped(at.Add(6*time.Second), "a3"))
		h.write("b", stamped(at.Add(time.Second), "b1"), stamped(at.Add(5*time.Second), "b2"))
		time.Sleep(time.Hour)
		h.watch(true, nil, "a", "b")
		var got []string
		for _, l := range h.lines {
			got = append(got, l.text[len(time.DateTime)+1:])
			if stamp := l.clock.Format(time.DateTime); !strings.HasPrefix(l.text, stamp) {
				t.Errorf("%q counted at %s", l.text, stamp)
			}
		}
		if want := []string{"a1", "b1", "a2", "b2", "a3"}; !slices.Equal(got, want) {
			t.Fatalf("order %q, want %q", got, want)
		}
	})
}

// The last positions can be lost when the host crashes. Killing a container
// leaves the host's pending writes intact.
func TestLogBacklogAfterAHostCrash(t *testing.T) {
	boot := filepath.Join(t.TempDir(), "boot_id")
	old := bootIDPath
	bootIDPath = boot
	t.Cleanup(func() { bootIDPath = old })
	for _, tc := range []struct {
		name   string
		killed bool
		boot   string
		want   []string
	}{
		{"crash", true, "two", []string{"later"}},
		{"clean reboot", false, "two", []string{"at once", "later"}},
		{"container killed", true, "one", []string{"at once", "later"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newLogHost(t)
				h.must(os.WriteFile(boot, []byte("one\n"), 0o600))
				h.write("log")
				h.watch(tc.killed, nil, "log")
				h.write("log", stamped(time.Now(), "at once"))
				time.Sleep(2 * time.Minute)
				h.write("log", stamped(time.Now(), "later"))
				h.must(os.WriteFile(boot, []byte(tc.boot+"\n"), 0o600))
				h.watch(true, nil, "log")
				var got []string
				for _, l := range h.lines {
					got = append(got, l.text[len(time.DateTime)+1:])
				}
				if !slices.Equal(got, tc.want) {
					t.Fatalf("got %q, want %q", got, tc.want)
				}
			})
		})
	}
}

// A log a run does not read loses its position: a later run would otherwise
// replay whatever the log held since.
func TestUnreadLogLosesItsPosition(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newLogHost(t)
		h.write("log")
		h.write("other")
		h.watch(true, nil, "log")
		h.write("log", stamped(time.Now(), "while nothing reads it"))
		h.watch(true, nil, "other")
		h.watch(true, nil, "log")
		h.want("read again")
	})
}

func webLoginLine(at time.Time, ip string) string {
	return fmt.Sprintf(`%s - - [%s] "POST /wp-login.php HTTP/1.1" 200 1 "-" "-"`, ip, at.Format("02/Jan/2006:15:04:05 -0700"))
}

func resetAccessLogTrackers(t *testing.T) {
	reset := func() {
		accessLogTrackers.Range(func(k, v any) bool {
			deleteAccessLogTrackerLocked(k.(string), v.(*accessLogTracker))
			return true
		})
	}
	reset()
	t.Cleanup(reset)
}

// Counting windows use the time a line was written: attempts spread over
// hours are no burst, a burst that is over cannot block, and one that goes on
// after the restart is reported again so that it can.
func TestWebLoginBacklogIsCountedInItsOwnTime(t *testing.T) {
	spec := func(h *logHost) logWatchSpec {
		return logWatchSpec{path: h.path("log"), handler: parseAccessLogBruteForce, producer: checkpolicy.ProducerAccessLog}
	}
	drain := func(d *Daemon) (out []alert.Finding) {
		for {
			select {
			case f := <-d.alertCh:
				out = append(out, f)
			default:
				return out
			}
		}
	}
	t.Run("spread out", func(t *testing.T) {
		resetAccessLogTrackers(t)
		synctest.Test(t, func(t *testing.T) {
			h := newLogHost(t)
			h.write("log")
			start := func(d *Daemon) { d.startLogWatch(spec(h)) }
			h.run(true, nil, start)
			for range 4 * accessLogWPLoginThreshold {
				time.Sleep(accessLogWindow / 2)
				h.write("log", webLoginLine(time.Now(), "203.0.113.7"))
			}
			if got := drain(h.run(true, nil, start)); len(got) != 0 {
				t.Fatalf("attempts minutes apart were reported: %+v", got)
			}
		})
	})
	t.Run("burst", func(t *testing.T) {
		resetAccessLogTrackers(t)
		synctest.Test(t, func(t *testing.T) {
			h := newLogHost(t)
			h.write("log")
			start := func(d *Daemon) { d.startLogWatch(spec(h)) }
			h.run(true, nil, start)
			burst := func() {
				for range accessLogWPLoginThreshold {
					h.write("log", webLoginLine(time.Now(), "203.0.113.7"))
				}
			}
			time.Sleep(time.Minute)
			burst()
			wrote := time.Now().Truncate(time.Second)
			time.Sleep(3 * time.Hour)
			got := alert.Deduplicate(drain(h.run(true, burst, start)))
			if len(got) != 2 {
				t.Fatalf("findings %+v, want the old burst and the live one", got)
			}
			if !got[0].Timestamp.Equal(wrote) || !got[0].Observation.ObservedAt.Equal(wrote) {
				t.Errorf("old burst at %v observed at %v, want %v", got[0].Timestamp, got[0].Observation.ObservedAt, wrote)
			}
			if age := time.Since(got[1].Observation.ObservedAt); age > time.Minute {
				t.Errorf("live burst observed %v ago", age)
			}
		})
	})
}

// A long configured gap between alerts must not let an old line mute an
// attack that is still going on, and comes back after the replay.
func TestReplayLimitsAlertSuppression(t *testing.T) {
	cfg := &config.Config{}
	cfg.Thresholds.SMTPBruteForceSuppressMin = 24 * 60
	cfg.Thresholds.MailBruteForceSuppressMin = 30
	d := New(cfg, nil, nil, "")
	restore := d.limitReplaySuppression()
	if d.smtpAuthTracker.suppression != replayFresh || d.mailSpray.cfg.Suppression != replayFresh {
		t.Fatalf("suppression %v, spray %v, want %v", d.smtpAuthTracker.suppression, d.mailSpray.cfg.Suppression, replayFresh)
	}
	if d.mailAuthTracker.suppression != 30*time.Minute {
		t.Fatalf("a shorter gap was changed to %v", d.mailAuthTracker.suppression)
	}
	restore()
	if d.smtpAuthTracker.suppression != 24*time.Hour || d.mailSpray.cfg.Suppression != 24*time.Hour {
		t.Fatalf("configured suppression not restored: %v, %v", d.smtpAuthTracker.suppression, d.mailSpray.cfg.Suppression)
	}
}

// A web attack rule escalates once a day per address; an escalation too old
// to block must not use that up.
func TestOldModSecEscalationIsForgotten(t *testing.T) {
	now := time.Now()
	for ip, at := range map[string]time.Time{"203.0.113.8": now.Add(-3 * time.Hour), "203.0.113.9": now.Add(-time.Minute)} {
		modsecBlockCount.Store(ip, &modsecIPCounter{escalated: true, lastEscalated: at})
		t.Cleanup(func() { modsecBlockCount.Delete(ip) })
	}
	forgetReplayedAlerts(now)
	for ip, want := range map[string]bool{"203.0.113.8": false, "203.0.113.9": true} {
		v, _ := modsecBlockCount.Load(ip)
		if got := v.(*modsecIPCounter).escalated; got != want {
			t.Errorf("%s escalated = %v, want %v", ip, got, want)
		}
	}
}

// Old evidence is reported but suspends no mailbox and holds no mail.
func TestReplayedEvidenceTooOldToAct(t *testing.T) {
	old, recent := time.Now().Add(-admission.RootFreshness-time.Minute), time.Now().Add(-time.Minute)
	if replayTooOldToAct(old) {
		t.Fatal("live evidence judged by the replay's rule")
	}
	replayClock.Store(&old)
	t.Cleanup(func() { replayClock.Store(nil) })
	if !replayTooOldToAct(old) || replayTooOldToAct(recent) {
		t.Fatal("replayed evidence is acted on by the wrong age")
	}
	detection := sendDetection{
		findings: []alert.Finding{{Severity: alert.Critical}},
		response: &sendResponse{subject: "user@example.com", check: "email_compromised_account", reason: "test"},
	}
	if got := detection.stalwartFindings(&config.Config{}, old)[0].Context; got != "" {
		t.Fatalf("old evidence was responded to: %q", got)
	}
}

func syslogLine(at time.Time, text string) string {
	return at.Format(time.RFC3339) + " mail " + text
}

// The mail log is read where it was left and then followed by its reader
// without a gap or a repeat, also across a rotation.
func TestMailLogBacklog(t *testing.T) {
	for _, rotated := range []bool{false, true} {
		t.Run(fmt.Sprintf("rotated=%v", rotated), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newLogHost(t)
				previous := config.Active()
				config.SetActive(nil)
				defer config.SetActive(previous)
				start := func(d *Daemon) {
					d.cfg.MailLogs = config.MailLogsConfig{Source: "file", File: h.path("maillog")}
					d.startMailLogReader("", func(line string, obs alert.Observation, _ *config.Config) []alert.Finding {
						h.lines = append(h.lines, handledLine{strings.TrimSuffix(line, "\n"), logNow(), obs})
						return nil
					})
				}
				h.write("maillog", syslogLine(time.Now(), "before the first start"))
				live := syslogLine(time.Now(), "while running, and long enough to recognise")
				h.run(true, func() { h.write("maillog", live) }, start)
				h.want("first run", live)

				time.Sleep(time.Minute)
				wrote := time.Now().Truncate(time.Second)
				missed := []string{syslogLine(wrote, "while down"), syslogLine(wrote, "and more")}
				h.write("maillog", missed[0])
				if rotated {
					h.must(os.Rename(h.path("maillog"), h.path("maillog.1")))
				}
				h.write("maillog", missed[1])
				time.Sleep(time.Hour)
				live = syslogLine(time.Now(), "live again")
				h.run(true, func() { h.write("maillog", live) }, start)
				if len(h.lines) != 3 || !h.lines[0].obs.ObservedAt.Equal(wrote) || !h.lines[1].clock.Equal(wrote) {
					t.Fatalf("second run handled %+v", h.lines)
				}
				if h.lines[0].obs.Cursor == "" || time.Since(h.lines[2].obs.ObservedAt) > time.Minute {
					t.Fatalf("positions %+v", h.lines)
				}
				h.want("second run", missed[0], missed[1], live)
				h.run(true, nil, start)
				h.want("third run")
			})
		})
	}
}

// fakeJournal stands in for journald in a build without it.
type fakeJournal struct{ entries []maillog.Line }

func (j *fakeJournal) add(at time.Time, text string) {
	cursor := fmt.Sprintf("s=1;i=%d", len(j.entries))
	line := maillog.JournalLine(map[string]string{"MESSAGE": text, "_UID": "0", "_SYSTEMD_UNIT": "sshd.service", "_TRANSPORT": "syslog"},
		maillog.Position{Stream: "journal", Cursor: cursor, ObservedAt: at})
	line.Resume.Cursor = cursor
	j.entries = append(j.entries, line)
}

func (j *fakeJournal) install(t *testing.T) {
	after, tail := readJournalAfter, readJournalTail
	t.Cleanup(func() { readJournalAfter, readJournalTail = after, tail })
	readJournalTail = func(_, _ []string, _ []maillog.SenderRule, n int) ([]maillog.Line, error) {
		return j.entries[max(0, len(j.entries)-n):], nil
	}
	readJournalAfter = func(_, _ []string, _ []maillog.SenderRule, cursor string, _ time.Time, n, _ int) ([]maillog.Line, bool, error) {
		i := slices.IndexFunc(j.entries, func(l maillog.Line) bool { return l.Resume.Cursor == cursor })
		return j.entries[i+1:], true, nil
	}
}

// Journal entries written while the daemon was down are read once, after the
// last one read, or after the newest one at the first start.
func TestJournalBacklog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newLogHost(t)
		var j fakeJournal
		j.install(t)
		var got []string
		var s *readerStart
		run := func() {
			h.run(true, nil, func(d *Daemon) {
				s = d.resumeJournal("ssh_journal", nil, nil, func() []maillog.SenderRule { return nil }, func(l maillog.Line) bool {
					got = append(got, l.Resume.Cursor)
					if !logNow().Equal(l.Position.ObservedAt) {
						t.Errorf("entry of %v counted at %v", l.Position.ObservedAt, logNow())
					}
					return true
				})
			})
		}
		j.add(time.Now(), "before the first start")
		run()
		if len(got) != 0 || s.cursor != "s=1;i=0" {
			t.Fatalf("first run read %q and continues after %q", got, s.cursor)
		}
		time.Sleep(time.Minute)
		j.add(time.Now(), "one")
		j.add(time.Now().Add(time.Second), "two")
		time.Sleep(time.Hour)
		run()
		if want := []string{"s=1;i=1", "s=1;i=2"}; !slices.Equal(got, want) || s.cursor != want[1] {
			t.Fatalf("second run read %q and continues after %q", got, s.cursor)
		}
		got = nil
		run()
		if len(got) != 0 {
			t.Fatalf("third run read %q again", got)
		}
	})
}

// pure-ftpd's configuration of today says nothing about how it wrote a peer
// before the restart, so a replayed failure alerts without counting.
func TestReplayedFTPEntryOnlyAlerts(t *testing.T) {
	old := pureFTPDNumericPeers
	pureFTPDNumericPeers = func() bool { return true }
	t.Cleanup(func() { pureFTPDNumericPeers = old })
	at := time.Now().Add(-time.Minute)
	replayClock.Store(&at)
	t.Cleanup(func() { replayClock.Store(nil) })
	d := New(&config.Config{}, nil, nil, "")
	line := maillog.JournalLine(map[string]string{
		"MESSAGE": "(?@203.0.113.7) [WARNING] Authentication failed for user [web]", "SYSLOG_IDENTIFIER": "pure-ftpd",
		"_SYSTEMD_UNIT": "pure-ftpd.service", "_UID": "0", "_TRANSPORT": "syslog", "_PID": "7",
	}, maillog.Position{Stream: "journal", Cursor: "jc1:1", ObservedAt: at})
	if !d.dispatchJournalLine(d.ftpJournalSource(), line) {
		t.Fatal("not dispatched")
	}
	select {
	case f := <-d.alertCh:
		if f.Check != "ftp_auth_failure_realtime" || f.Observation.Producer != string(checkpolicy.ProducerFTPLog) || !f.Timestamp.Equal(at) {
			t.Fatalf("finding %+v", f)
		}
	default:
		t.Fatal("no finding")
	}
}

// Stalwart starts a file a day; a day that began while the daemon was down
// hides neither the rest of the day before nor its own start.
func TestStalwartLogBacklogAcrossDays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newLogHost(t)
		previous := config.Active()
		config.SetActive(nil)
		defer config.SetActive(previous)
		file := func() string { return "stalwart." + time.Now().UTC().Format(time.DateOnly) }
		line := func(text string) string { return time.Now().UTC().Format(time.RFC3339) + " INFO " + text }
		var d *Daemon
		start := func(started *Daemon) {
			d = started
			d.cfg.Stalwart.LogDir, d.cfg.Stalwart.LogPrefix = h.dir, "stalwart"
			d.startStalwartLogReader(d.cfg)
		}
		h.write(file(), line("before the first start"))
		h.run(true, func() { h.write(file(), line("while running, and long enough to recognise")) }, start)
		if n := d.stalwart.stats.read.Load(); n != 1 {
			t.Fatalf("first run read %d lines, want 1", n)
		}
		h.write(file(), line("while down"))
		time.Sleep(24 * time.Hour)
		h.write(file(), line("next day"))
		h.run(true, func() { h.write(file(), line("live again")) }, start)
		if n := d.stalwart.stats.read.Load(); n != 3 {
			t.Fatalf("second run read %d lines, want 3", n)
		}
		h.run(true, nil, start)
		if n := d.stalwart.stats.read.Load(); n != 0 {
			t.Fatalf("third run read %d lines again", n)
		}
	})
}

// rspamd names its log long after the start, and the log is still continued.
func TestRspamdLogBacklog(t *testing.T) {
	now := mailStatsTestNow
	d := newMailStatsTestDaemon(t, &now)
	enableAntispam(t, d, true)
	h := newLogHost(t)
	h.write("rspamd.log")
	d.antispamScanSource.Store(&antispam.ScanSource{Log: h.path("rspamd.log"), Milters: []string{rspamdMilter}})
	follow := func() {
		d.logPositions = openLogPositions(h.state)
		d.logPositions.source(rspamdLogPosition)
		d.logPositions.dropUnused()
		var tail rspamdLogTail
		d.followRspamdLog(&tail)
		tail.stop()
		d.logPositions.close()
	}
	follow()
	h.write("rspamd.log", rspamdRecord("198.51.100.79"))
	follow()
	follow()
	ov := d.mailStats.Overview(now.Add(-time.Hour), now)
	if ov.Totals.Scanned != 1 || ov.Series[0].T != time.Date(2026, 10, 20, 12, 0, 0, 0, time.Local).Unix() {
		t.Fatalf("scans %+v at %+v, want one at the record's own time", ov.Totals, ov.Series)
	}
}

// What another reader covers, or proves nothing later, starts at its end.
func TestLiveOnlyLogsAreNotContinued(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newLogHost(t)
		h.write("log")
		start := func(d *Daemon) {
			spec := h.spec("log")
			spec.liveOnly = true
			d.startLogWatch(spec)
		}
		h.run(true, nil, start)
		h.write("log", stamped(time.Now(), "while down"))
		h.run(true, nil, start)
		h.want("second run")
	})
}

// The scheduled login scan reads the SSH log file from its own position, so
// a backlog of it here would report the same logins twice.
func TestSSHLogFileIsNotContinued(t *testing.T) {
	d := New(&config.Config{}, nil, nil, "")
	for _, info := range []platform.Info{{OS: platform.OSUbuntu}, {OS: platform.OSAlma}} {
		for _, spec := range d.fixedLogSpecs(info, nil, false) {
			if spec.producer == checkpolicy.ProducerSSHLog && !spec.liveOnly {
				t.Errorf("%s is continued after a restart", spec.path)
			}
		}
	}
	if !newWebPeerLog().spec("log").liveOnly {
		t.Error("the web peer log is continued after a restart")
	}
}

// The mail reader waits for the other logs' backlogs. What is written
// meanwhile is read when it attaches, also on the first start with the log.
func TestMailLogLinesWrittenWhileOtherBacklogsAreRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newLogHost(t)
		previous := config.Active()
		config.SetActive(nil)
		defer config.SetActive(previous)
		h.write("log")
		h.write("maillog", syslogLine(time.Now(), "before"))
		h.watch(true, nil, "log")
		missed, meanwhile := stamped(time.Now(), "while down"), syslogLine(time.Now(), "meanwhile")
		h.write("log", missed)
		h.run(true, nil, func(d *Daemon) {
			d.startLogWatch(h.spec("log"))
			d.cfg.MailLogs = config.MailLogsConfig{Source: "file", File: h.path("maillog")}
			d.startMailLogReader("", func(line string, obs alert.Observation, _ *config.Config) []alert.Finding {
				h.lines = append(h.lines, handledLine{strings.TrimSuffix(line, "\n"), logNow(), obs})
				return nil
			})
			h.write("maillog", meanwhile)
		})
		h.want("run", missed, meanwhile)
	})
}

// On cPanel a scan of the Exim log at every start covers cloud relay abuse,
// so a replayed line must not be counted for it a second time.
func TestReplayedEximLineIsCountedOnceForCloudRelay(t *testing.T) {
	at := time.Now().Add(-time.Minute)
	for _, panel := range []platform.Panel{platform.PanelCPanel, platform.PanelNone} {
		t.Run(string(panel), func(t *testing.T) {
			platform.ResetForTest()
			platform.SetOverrides(platform.Overrides{Panel: &panel})
			t.Cleanup(platform.ResetForTest)
			resetCloudRelayState()
			t.Cleanup(resetCloudRelayState)
			replayClock.Store(&at)
			t.Cleanup(func() { replayClock.Store(nil) })
			withGlobalStore(t, func(*store.DB) {
				found := false
				for _, ip := range []string{"203.0.113.11", "203.0.113.12", "203.0.113.13"} {
					for _, f := range parseEximLogLine(gceSendLine("user@example.com", "fixture.bc.googleusercontent.com", ip), cloudRelayTestConfig()) {
						found = found || f.Check == "email_cloud_relay_abuse"
					}
				}
				if want := panel != platform.PanelCPanel; found != want {
					t.Fatalf("cloud relay abuse reported = %v, want %v", found, want)
				}
			})
		})
	}
}
