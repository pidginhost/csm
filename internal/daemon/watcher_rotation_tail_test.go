package daemon

import (
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
)

// A web server writes to a renamed log until it reopens its files.
func TestLogWatcherReadsRenamedLogUntilWriterReopens(t *testing.T) {
	w, path, ch := observingWatcher(t, checkpolicy.ProducerAccessLog)
	positions := openLogPositions(t.TempDir())
	defer positions.close()
	w.pos = positions.source(path)
	w.savePosition()
	server, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	write := func(line string) {
		if _, err := server.WriteString(line + "\n"); err != nil {
			t.Fatal(err)
		}
	}
	write("hit before rename")
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	w.readNewLines()
	write("hit after the poll")
	w.readNewLines()
	appendLog(t, path, "hit in the new log\n")
	w.readNewLines()
	var got []string
	for _, f := range drainObservedFindings(ch) {
		got = append(got, f.Message)
	}
	if want := []string{"hit before rename", "hit after the poll", "hit in the new log"}; !slices.Equal(got, want) {
		t.Errorf("delivered %q, want %q", got, want)
	}
}

// Every line of a rotated log is handled once, whichever file it reaches and
// whenever the daemon restarts.
func TestRotatedLogTailIsReadOnce(t *testing.T) {
	poll := func() {
		time.Sleep(2 * logWatcherPollInterval)
		synctest.Wait()
	}
	rotate := func(h *logHost) {
		h.must(os.Rename(h.path("log"), h.path("log.1")))
		h.write("log")
		poll()
	}
	for name, steps := range map[string]func(h *logHost, restart func(func())){
		"half a line at the switch": func(h *logHost, restart func(func())) {
			restart(func() {
				line := stamped(time.Now(), "split")
				appendLog(h.t, h.path("log"), line[:8])
				rotate(h)
				h.want("half")
				h.write("log.1", line[8:])
				poll()
				h.want("rest", line)
			})
		},
		"both files at once": func(h *logHost, restart func(func())) {
			restart(func() {
				rotate(h)
				old, cur := stamped(time.Now(), "old"), stamped(time.Now(), "new")
				for range 3 {
					h.write("log", cur)
					h.write("log.1", old)
					poll()
					h.want("poll", old, cur)
				}
			})
			restart(nil)
			h.want("restart")
		},
		"two rotations": func(h *logHost, restart func(func())) {
			restart(func() {
				rotate(h)
				one, two, three := stamped(time.Now(), "one"), stamped(time.Now(), "two"), stamped(time.Now(), "three")
				h.write("log.1", one)
				h.write("log", two)
				h.must(os.Rename(h.path("log.1"), h.path("log.2")))
				rotate(h)
				h.write("log.1", three)
				poll()
				h.want("second", one, two, three)
			})
			restart(nil)
			h.want("restart")
		},
		"rotated back": func(h *logHost, restart func(func())) {
			restart(func() {
				one, two, three := stamped(time.Now(), "one"), stamped(time.Now(), "two"), stamped(time.Now(), "three")
				h.write("log", one)
				rotate(h)
				h.write("log", two)
				h.must(os.Rename(h.path("log"), h.path("log.2")))
				h.must(os.Rename(h.path("log.1"), h.path("log")))
				h.write("log", three)
				poll()
				// The file followed for its tail is read before the one that
				// lost the name; each line still counts once.
				h.want("back", one, three, two)
			})
			restart(nil)
			h.want("restart")
		},
		"stopped before the writer reopens": func(h *logHost, restart func(func())) {
			restart(func() { rotate(h) })
			down := stamped(time.Now(), "down")
			h.write("log.1", down)
			var up, reopened string
			restart(func() {
				h.want("started", down)
				up, reopened = stamped(time.Now(), "up"), stamped(time.Now(), "reopened")
				h.write("log.1", up)
				poll()
				h.write("log", reopened)
				poll()
				h.want("up", up, reopened)
			})
			restart(nil)
			h.want("next restart")
		},
		"grace period": func(h *logHost, restart func(func())) {
			restart(func() {
				rotate(h)
				last, late, cur := stamped(time.Now(), "last"), stamped(time.Now(), "late"), stamped(time.Now(), "new")
				time.Sleep(rotatedLogGrace - 4*logWatcherPollInterval)
				h.write("log.1", last)
				time.Sleep(6 * logWatcherPollInterval)
				synctest.Wait()
				h.want("in time", last)
				h.write("log.1", late)
				h.write("log", cur)
				poll()
				h.want("over", cur)
			})
			restart(nil)
			h.want("restart")
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newLogHost(t)
				h.write("log", "before")
				h.watch(false, nil, "log")
				h.want("first start")
				steps(h, func(during func()) { h.watch(false, during, "log") })
			})
		})
	}
}

// LiteSpeed can log one match twice. The second record can follow the first
// into the renamed log, but one in the new log is another match.
func TestLiteSpeedNoticesPairInsideTheRenamedLog(t *testing.T) {
	for name, want := range map[string]int{"log.1": 1, "log": 2} {
		t.Run(name, func(t *testing.T) {
			resetModSecState()
			t.Cleanup(resetModSecState)
			h := newLogHost(t)
			h.write("log")
			w, err := newObservedLogWatcher(logWatchSpec{path: h.path("log"), handler: parseModSecLogLineDeduped, producer: checkpolicy.ProducerModSecLog},
				&config.Config{}, make(chan alert.Finding, 16))
			h.must(err)
			defer w.Stop()
			positions := openLogPositions(h.state)
			defer positions.close()
			w.pos = positions.source(w.path)
			w.savePosition()
			const ip = "192.0.2.10"
			withGlobalStore(t, func(db *store.DB) {
				h.write("log", nativeMatch(0, ip+":5000-1"))
				h.must(os.Rename(h.path("log"), h.path("log.1")))
				h.write("log")
				w.reopen()
				h.write(name, apacheMatch(0, ip, "Warning"))
				w.readNewLines()
				w.readNewLines()
				if hits := db.GetModSecRuleHits()[9900008].Hits; hits != want {
					t.Errorf("counted %d matches, want %d", hits, want)
				}
			})
		})
	}
}

// Nothing is read twice or held open once a watcher stops.
func TestStoppedWatcherReadsTheRenamedLogLast(t *testing.T) {
	h := newLogHost(t)
	h.write("log")
	w, err := newObservedLogWatcher(h.spec("log"), &config.Config{}, make(chan alert.Finding, 16))
	h.must(err)
	positions := openLogPositions(h.state)
	defer positions.close()
	w.pos = positions.source(w.path)
	w.savePosition()
	h.must(os.Rename(h.path("log"), h.path("log.1")))
	h.write("log", "new")
	w.readNewLines()
	old := w.previous.file
	h.write("log.1", "old")
	w.Stop()
	h.want("stopped", "new", "old")
	if _, err := old.Stat(); err == nil {
		t.Error("the renamed log is still open")
	}
}

func TestRotatedLogRestartWithTwoActiveWriters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newLogHost(t)
		h.write("log", "before")
		h.watch(false, func() {
			h.must(os.Rename(h.path("log"), h.path("log.1")))
			h.write("log", "new")
			time.Sleep(2 * logWatcherPollInterval)
			synctest.Wait()
			h.write("log.1", "last old")
		}, "log")
		h.want("first", "new", "last old")
		old, cur := stamped(time.Now(), "while down"), stamped(time.Now(), "current")
		h.write("log.1", old)
		h.write("log", cur)
		h.watch(false, func() {
			if got := h.takeTexts(); !slices.Equal(got, []string{old, cur}) {
				t.Errorf("backlog = %q, want %q followed by %q", got, old, cur)
			}
			h.write("log.1", "late")
		}, "log")
		h.want("live", "late")
		h.watch(false, nil, "log")
		h.want("restart")
	})
}

func TestRotatedLogRestartKeepsOriginalDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newLogHost(t)
		h.write("log", "before")
		h.watch(false, func() {
			h.must(os.Rename(h.path("log"), h.path("log.1")))
			h.write("log", "new")
		}, "log")
		h.want("first", "new")
		time.Sleep(rotatedLogGrace / 2)
		h.watch(false, func() {
			h.write("log.1", "in time")
			time.Sleep(rotatedLogGrace/2 + 2*logWatcherPollInterval)
			synctest.Wait()
			h.write("log.1", "too late")
		}, "log")
		h.want("live", "in time")
		h.watch(false, nil, "log")
		h.want("restart")
	})
}

// When the old file takes its name back on the final poll, its offset
// still names the next unread byte.
func TestRotatedLogReturnsOnLastPoll(t *testing.T) {
	h := newLogHost(t)
	h.write("log", "before")
	w, err := newObservedLogWatcher(h.spec("log"), &config.Config{}, make(chan alert.Finding, 16))
	h.must(err)
	positions := openLogPositions(h.state)
	defer positions.close()
	defer w.Stop()
	w.pos = positions.source(w.path)
	w.savePosition()
	h.must(os.Rename(h.path("log"), h.path("log.1")))
	h.write("log", "new")
	w.readNewLines()
	h.want("switch", "new")
	h.must(os.Rename(h.path("log"), h.path("log.2")))
	h.must(os.Rename(h.path("log.1"), h.path("log")))
	h.write("log", "last")
	w.previous.until = time.Now()
	w.readNewLines()
	h.want("back", "last")
}
