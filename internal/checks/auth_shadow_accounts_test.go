package checks

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func shadowTokenLine(at time.Time, query string) string {
	return fmt.Sprintf("[%s] info [whostmgrd] Host: ['192.0.2.5'] HTTP Status: ['200'], User: ['root'], Token Name: ['portal'], Request: ['GET /json-api/suspendacct?%s&api.version=1 HTTP/1.1']\n",
		at.Format("2006-01-02 15:04:05 -0700"), query)
}

const apiTokensLogForTest = "/usr/local/cpanel/logs/api_tokens_log"

// An infra event names the account it changed and explains only that one.
func TestInfraShadowEventDoesNotExplainOtherAccounts(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	for _, tc := range []struct{ name, second, want string }{
		{"control: named account", "root:a:1\nalice:LOCK:1\nbob:b:1\n", ""},
		{"root", "root:EVIL:1\nalice:LOCK:1\nbob:b:1\n", "root_password_change"},
		{"other account", "root:a:1\nalice:LOCK:1\nbob:EVIL:1\n", "shadow_change"},
	} {
		for _, realtime := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/realtime=%v", tc.name, realtime), func(t *testing.T) {
				h := newTrackedHost(t)
				h.cfg.InfraIPs = []string{"192.0.2.5/32"}
				run := func() (out []string) {
					if realtime {
						for _, f := range h.poll() {
							// The watcher's generic finding does not name an account.
							if f.Check == "sensitive_file_modified" {
								continue
							}
							out = append(out, f.Check)
						}
						return out
					}
					for _, f := range h.scan(CheckShadowChanges) {
						out = append(out, f.Check)
					}
					return out
				}
				h.write(shadowPath, "root:a:1\nalice:a:1\nbob:b:1\n")
				h.scan(CheckShadowChanges)
				h.poll()
				h.write(shadowPath, tc.second)
				stamp := h.stamp
				h.write(apiTokensLogForTest, shadowTokenLine(stamp, "user=alice"))
				got := run()
				if tc.want == "" {
					if len(got) != 0 {
						t.Fatalf("explained change reported: %v", got)
					}
					return
				}
				if len(got) != 1 || got[0] != tc.want {
					h.write(apiTokensLogForTest, "")
					t.Fatalf("got %v, want %s (next scan: %v)", got, tc.want, run())
				}
			})
		}
	}
}

// The same event must not explain a second, later change.
func TestInfraShadowEventIsSpentByItsOwnChange(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	h := newTrackedHost(t)
	h.cfg.InfraIPs = []string{"192.0.2.5/32"}
	h.write(shadowPath, "root:a:1\nalice:a:1\n")
	h.scan(CheckShadowChanges)
	h.write(shadowPath, "root:a:1\nalice:LOCK:1\n")
	h.write(apiTokensLogForTest, shadowTokenLine(h.stamp, "user=alice"))
	if got := h.scan(CheckShadowChanges); len(got) != 0 {
		t.Fatalf("infra change reported: %v", got)
	}
	// Hours later, with nothing new in any log.
	h.stamp = h.stamp.Add(5 * time.Hour)
	h.write(shadowPath, "root:EVIL:1\nalice:LOCK:1\n")
	if got := h.scan(CheckShadowChanges); len(got) != 1 || got[0].Check != "root_password_change" {
		t.Fatalf("root change 5h after the only infra event: got %v, want root_password_change", got)
	}
}

func TestInfraShadowEventNaming(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	const before = "root:a:1\nalice:a:1\nbob:b:1\n"
	post := func(at time.Time, target string) string {
		return fmt.Sprintf("[%s] info [whostmgrd] Host: ['192.0.2.5'] HTTP Status: ['200'], User: ['root'], Token Name: ['portal'], Request: ['POST %s HTTP/1.1']\n",
			at.Format("2006-01-02 15:04:05 -0700"), target)
	}
	for _, tc := range []struct{ name, target, after, want string }{
		{"new account by username", "/json-api/createacct?username=carol", before + "carol:c:1\n", ""},
		{"another new account", "/json-api/createacct?username=carol", before + "mallory:c:1\n", "shadow_change"},
		{"root named", "/json-api/passwd?user=root", "root:c:1\nalice:a:1\nbob:b:1\n", ""},
		{"removed account", "/json-api/removeacct?user=bob", "root:a:1\nalice:a:1\n", ""},
		{"unnamed, one account", "/json-api/passwd", "root:a:1\nalice:c:1\nbob:b:1\n", ""},
		{"unnamed, two accounts", "/json-api/passwd", "root:a:1\nalice:c:1\nbob:c:1\n", "shadow_change"},
		{"unnamed, root", "/json-api/passwd", "root:c:1\nalice:a:1\nbob:b:1\n", "root_password_change"},
		{"repeated name, root", "/json-api/passwd?user=alice&user=root", "root:c:1\nalice:a:1\nbob:b:1\n", "root_password_change"},
		{"second root line", "/json-api/passwd?user=alice", "root:EVIL:1\nroot:a:1\nalice:c:1\nbob:b:1\n", "root_password_change"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTrackedHost(t)
			h.cfg.InfraIPs = []string{"192.0.2.5/32"}
			h.write(shadowPath, before)
			h.scan(CheckShadowChanges)
			h.write(shadowPath, tc.after)
			h.write(apiTokensLogForTest, post(h.stamp, tc.target))
			var got string
			for _, f := range h.scan(CheckShadowChanges) {
				got += f.Check
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// One request changes an account once, so its log line cannot explain a later
// change of the same account.
func TestInfraShadowEventExplainsOneChange(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	for _, query := range []string{"user=alice", "reason=x"} {
		t.Run(query, func(t *testing.T) {
			h := newTrackedHost(t)
			h.cfg.InfraIPs = []string{"192.0.2.5/32"}
			h.write(shadowPath, "root:a:1\nalice:a:1\n")
			h.scan(CheckShadowChanges)
			h.write(shadowPath, "root:a:1\nalice:LOCK:1\n")
			line := shadowTokenLine(h.stamp, query)
			h.write(apiTokensLogForTest, line)
			for range 2 {
				if got := h.scan(CheckShadowChanges); len(got) != 0 {
					t.Fatalf("infra change reported: %v", got)
				}
			}
			h.stamp = h.stamp.Add(5 * time.Hour)
			h.write(shadowPath, "root:a:1\nalice:EVIL:1\n")
			if got := h.scan(CheckShadowChanges); len(got) != 1 || got[0].Check != "shadow_change" {
				t.Fatalf("later change without its own request: got %v, want shadow_change", got)
			}
			// A new request still explains its own change.
			h.write(shadowPath, "root:a:1\nalice:NEW:1\n")
			h.write(apiTokensLogForTest, line+shadowTokenLine(h.stamp, query))
			if got := h.scan(CheckShadowChanges); len(got) != 0 {
				t.Fatalf("second infra change reported: %v", got)
			}
		})
	}
}

// Every account needs its own log line, so the lines of a busy interval must
// all be read.
func TestInfraShadowEventsOfABusyInterval(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	h := newTrackedHost(t)
	h.cfg.InfraIPs = []string{"192.0.2.5/32"}
	h.write(shadowPath, "root:a:1\nalice:a:1\n")
	h.scan(CheckShadowChanges)
	h.write(shadowPath, "root:a:1\nalice:LOCK:1\n")
	log := shadowTokenLine(h.stamp, "user=alice")
	for range 500 {
		log += strings.ReplaceAll(shadowTokenLine(h.stamp, "user=alice"), "suspendacct", "listaccts")
	}
	h.write(apiTokensLogForTest, log)
	if got := h.scan(CheckShadowChanges); len(got) != 0 {
		t.Fatalf("infra change reported: %v", got)
	}
}

// cPanel logs one password request twice: in its own log, which can lack the
// account, and as the end of the account's sessions. Together they explain
// one account.
func TestInfraShadowRequestLoggedTwiceExplainsOneAccount(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	const (
		before   = "root:a:1\nalice:a:1\nbob:b:1\ncarol:c:1\n"
		passwd   = "/json-api/passwd"
		alice    = "root:a:1\nalice:c:1\nbob:b:1\ncarol:c:1\n"
		aliceBob = "root:a:1\nalice:c:1\nbob:EVIL:1\ncarol:c:1\n"
	)
	purge := func(at time.Time, session string) string {
		return fmt.Sprintf("[%s] info [xml-api] 192.0.2.5 PURGE %s password_change\n", at.Format("2006-01-02 15:04:05 -0700"), session)
	}
	request := func(at time.Time, target string) string {
		return fmt.Sprintf("[%s] info [whostmgrd] Host: ['192.0.2.5'] HTTP Status: ['200'], User: ['root'], Token Name: ['portal'], Request: ['POST %s HTTP/1.1']\n",
			at.Format("2006-01-02 15:04:05 -0700"), target)
	}
	type lines struct{ session, api func(at time.Time) string }
	none := func(time.Time) string { return "" }
	for _, tc := range []struct {
		name, after string
		log         lines
		want        string
	}{
		{"its own change", alice, lines{
			func(at time.Time) string { return purge(at, "alice:t1") },
			func(at time.Time) string { return request(at.Add(2*time.Second), passwd) },
		}, ""},
		{"another account", aliceBob, lines{
			func(at time.Time) string { return purge(at, "alice:t1") },
			func(at time.Time) string { return request(at.Add(2*time.Second), passwd) },
		}, "shadow_change"},
		{"another account, request logged first", aliceBob, lines{
			func(at time.Time) string { return purge(at.Add(2*time.Second), "alice:t1") },
			func(at time.Time) string { return request(at, passwd) },
		}, "shadow_change"},
		{"another account alone", "root:a:1\nalice:a:1\nbob:EVIL:1\ncarol:c:1\n", lines{
			func(at time.Time) string { return purge(at, "alice:t1") },
			func(at time.Time) string { return request(at, passwd) },
		}, "shadow_change"},
		{"two requests, two sessions of one account", aliceBob, lines{
			func(at time.Time) string { return purge(at, "alice:t1") + purge(at.Add(time.Second), "alice:t2") },
			func(at time.Time) string { return request(at, passwd) + request(at.Add(time.Second), passwd) },
		}, ""},
		{"the request names the account", aliceBob, lines{
			func(at time.Time) string { return purge(at, "alice:t1") },
			func(at time.Time) string { return request(at, passwd+"?user=alice") + request(at, passwd) },
		}, ""},
		{"a request minutes later", aliceBob, lines{
			func(at time.Time) string { return purge(at, "alice:t1") },
			func(at time.Time) string { return request(at.Add(3*time.Minute), passwd) },
		}, ""},
		{"no session", alice, lines{none, func(at time.Time) string { return request(at, passwd) }}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTrackedHost(t)
			h.cfg.InfraIPs = []string{"192.0.2.5/32"}
			h.write(shadowPath, before)
			h.scan(CheckShadowChanges)
			h.write(shadowPath, tc.after)
			at := h.stamp
			h.write(sessionLogPath, tc.log.session(at))
			h.write(apiTokensLogForTest, tc.log.api(at))
			var got string
			for _, f := range h.scan(CheckShadowChanges) {
				got += f.Check
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}

	// The request can be logged after the change was read.
	t.Run("request logged after the scan", func(t *testing.T) {
		h := newTrackedHost(t)
		h.cfg.InfraIPs = []string{"192.0.2.5/32"}
		h.write(shadowPath, before)
		h.scan(CheckShadowChanges)
		// The scan reads the change as it is made.
		h.stamp = time.Now().Add(-time.Minute)
		h.write(shadowPath, alice)
		at := h.stamp
		h.write(sessionLogPath, purge(at, "alice:t1"))
		if got := h.scan(CheckShadowChanges); len(got) != 0 {
			t.Fatalf("infra change reported: %v", got)
		}
		h.write(apiTokensLogForTest, request(at.Add(2*time.Second), passwd))
		h.write(shadowPath, aliceBob)
		if got := h.scan(CheckShadowChanges); len(got) != 1 || got[0].Check != "shadow_change" {
			t.Fatalf("got %v, want shadow_change", got)
		}
	})

	// Its lines can be further apart than a match allows. Once a scan has
	// judged everything the request could have changed, it explains nothing.
	for _, gap := range []time.Duration{6 * time.Second, 30 * time.Second, 3 * time.Minute} {
		t.Run(fmt.Sprintf("another account hours after, request %v late", gap), func(t *testing.T) {
			h := newTrackedHost(t)
			h.cfg.InfraIPs = []string{"192.0.2.5/32"}
			h.write(shadowPath, before)
			h.scan(CheckShadowChanges)
			h.write(shadowPath, alice)
			at := h.stamp
			h.write(sessionLogPath, purge(at, "alice:t1"))
			h.write(apiTokensLogForTest, request(at.Add(gap), passwd))
			for range 2 {
				if got := h.scan(CheckShadowChanges); len(got) != 0 {
					t.Fatalf("infra change reported: %v", got)
				}
			}
			h.stamp = time.Now()
			h.write(shadowPath, aliceBob)
			if got := h.scan(CheckShadowChanges); len(got) != 1 || got[0].Check != "shadow_change" {
				t.Fatalf("got %v, want shadow_change", got)
			}
		})
	}

	// A line logged after the last scan can still explain its change, however
	// late it is. A scan that found nothing changed has judged it too.
	for looks, want := range []int{0, 1} {
		t.Run(fmt.Sprintf("request logged long after its time, %d scans before the change", looks), func(t *testing.T) {
			h := newTrackedHost(t)
			h.cfg.InfraIPs = []string{"192.0.2.5/32"}
			h.write(shadowPath, before)
			at := h.stamp
			h.scan(CheckShadowChanges)
			h.write(apiTokensLogForTest, request(at, passwd))
			for range looks {
				h.scan(CheckShadowChanges)
			}
			h.stamp = time.Now()
			h.write(shadowPath, alice)
			if got := h.scan(CheckShadowChanges); len(got) != want {
				t.Fatalf("got %v, want %d findings", got, want)
			}
		})
	}

	// The two lines of one request can lie on both sides of what the last
	// scan judged.
	t.Run("another account, request half judged", func(t *testing.T) {
		h := newTrackedHost(t)
		h.cfg.InfraIPs = []string{"192.0.2.5/32"}
		h.write(shadowPath, before)
		h.scan(CheckShadowChanges)
		at := time.Now().Add(-shadowLogDelay - 2*time.Second)
		h.stamp = at.Add(-time.Minute)
		h.write(shadowPath, alice)
		h.write(sessionLogPath, purge(at, "alice:t1"))
		h.write(apiTokensLogForTest, request(at.Add(4*time.Second), passwd))
		if got := h.scan(CheckShadowChanges); len(got) != 0 {
			t.Fatalf("infra change reported: %v", got)
		}
		h.write(shadowPath, aliceBob)
		if got := h.scan(CheckShadowChanges); len(got) != 1 || got[0].Check != "shadow_change" {
			t.Fatalf("got %v, want shadow_change", got)
		}
	})

	// A request already in the log must stay free for the change it makes.
	t.Run("next request keeps its own change", func(t *testing.T) {
		h := newTrackedHost(t)
		h.cfg.InfraIPs = []string{"192.0.2.5/32"}
		h.write(shadowPath, before)
		h.scan(CheckShadowChanges)
		// The scan reads the change as it is made.
		h.stamp = time.Now().Add(-time.Minute)
		h.write(shadowPath, alice)
		at := h.stamp
		h.write(sessionLogPath, purge(at, "alice:t1"))
		h.write(apiTokensLogForTest, request(at, passwd)+request(at.Add(time.Second), passwd))
		if got := h.scan(CheckShadowChanges); len(got) != 0 {
			t.Fatalf("infra change reported: %v", got)
		}
		h.write(shadowPath, aliceBob)
		if got := h.scan(CheckShadowChanges); len(got) != 0 {
			t.Fatalf("second infra change reported: %v", got)
		}
	})
}
