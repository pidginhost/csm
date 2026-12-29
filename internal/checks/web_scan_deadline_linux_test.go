package checks

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// Both checks visit the same four accounts. Each has an old finding for a
// file that is gone, and a new one the scan must report if it gets that far.
type deadlineWebHost struct {
	*exposureHost
	finding string
	fresh   string
	list    func(string)
}

func newDeadlineWebHost(t *testing.T, owner string) *deadlineWebHost {
	t.Helper()
	h := &deadlineWebHost{exposureHost: newExposureHost(t)}
	for _, user := range []string{"carol", "dave"} {
		h.addSite(t, user, "192.0.2.10:443")
	}
	withAccountHomeRoots(t, h.root)
	content := "-- dump"
	h.finding, h.fresh = "web_exposed_db_dump", "new.sql"
	if owner == "phishing" {
		h.check, h.fn = owner, CheckPhishing
		h.finding, h.fresh = "phishing_page", "new.html"
		content = officePhishHTML + strings.Repeat(" ", 3500)
	}
	for _, user := range []string{"alice", "bob", "carol", "dave"} {
		mustWrite(t, h.page(user, h.fresh), content)
		h.answers[user+".example.com/"+h.fresh] = servedProbe
	}
	withMockOS(t, &mockOS{
		readFile: os.ReadFile, stat: os.Stat, lstat: os.Lstat,
		open: func(path string) (*os.File, error) {
			if path == h.page("alice", "BookStore/old.html") {
				return nil, os.ErrPermission
			}
			return os.Open(path)
		},
		readDir: func(path string) ([]os.DirEntry, error) {
			if filepath.Base(path) == "public_html" && h.list != nil {
				h.list(filepath.Base(filepath.Dir(path)))
			}
			return os.ReadDir(path)
		},
	})
	return h
}

func (h *deadlineWebHost) page(user, file string) string {
	return h.path(user + "/public_html/" + file)
}

func (h *deadlineWebHost) run(ctx context.Context, preview bool) ([]alert.Finding, []string, *state.ScanCoverage) {
	ctx, gaps := WithCoverageGaps(withScanBudget(ctx, 2))
	found, purge := runParallelWithContext(ctx, &config.Config{}, h.st, []namedCheck{{h.check, h.fn}}, "deep", preview)
	return found, purge, gaps.Snapshot()
}

func (h *deadlineWebHost) timeout(t *testing.T, user string, retained ...string) {
	t.Helper()
	found, purge, coverage := h.run(t.Context(), false)
	var timeouts, fresh int
	for _, f := range found {
		if f.Check == "check_timeout" {
			timeouts++
		}
		if f.Check == h.finding && f.FilePath == h.page(user, h.fresh) {
			fresh++
		}
	}
	if timeouts != 1 || fresh != 1 {
		t.Fatalf("want one timeout and one new finding for %s, got %+v", user, found)
	}
	if slices.Contains(purge, h.finding) || !coverage.IncompleteChecks[h.finding] {
		t.Fatalf("a deadline authorized replacing the whole check: %v, %v", purge, coverage)
	}
	StoreLatestScanFindingsWithCoverage(h.st, purge, found, coverage)
	var old []string
	for _, f := range h.st.LatestFindings() {
		if strings.HasPrefix(f.Message, "stored ") {
			old = append(old, f.FilePath)
		}
	}
	slices.Sort(old)
	wantFiles(t, old, retained...)
	if !hasFindingPath(h.st.LatestFindings(), h.finding, h.page(user, h.fresh)) {
		t.Errorf("the new finding for %s did not reach the active set", user)
	}
}

// A phishing scan gives the account it was cut in the whole next check.
// Only after that does it move on. No finding may change on the way.
func (h *deadlineWebHost) retryCut(t *testing.T, user string) {
	t.Helper()
	if h.check != "phishing" {
		return
	}
	before := h.st.LatestFindings()
	found, purge, coverage := h.run(t.Context(), false)
	if !containsFindingCheck(found, "check_timeout") || containsFindingCheck(found, h.finding) {
		t.Fatalf("want %s to use the whole check, got %+v", user, found)
	}
	StoreLatestScanFindingsWithCoverage(h.st, purge, found, coverage)
	for _, f := range before {
		if !hasFindingPath(h.st.LatestFindings(), f.Check, f.FilePath) {
			t.Fatalf("lost %s while only %s was scanned", f.FilePath, user)
		}
	}
}

func (h *deadlineWebHost) seed(t *testing.T, extra ...string) {
	t.Helper()
	var old []alert.Finding
	for _, user := range []string{"alice", "bob", "carol", "dave"} {
		extra = append(extra, h.page(user, "gone"))
	}
	for _, file := range extra {
		check := h.finding
		if filepath.Base(file) == "BookStore" {
			check = "phishing_directory"
		}
		old = append(old, alert.Finding{Check: check, Severity: alert.High, FilePath: file, Message: "stored " + file})
	}
	h.st.SetLatestFindings(old)
}

func TestWebScanDeadlineRetiresOnlyCompletedAccounts(t *testing.T) {
	for _, owner := range []string{"phishing", "exposed_files"} {
		t.Run(owner, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newDeadlineWebHost(t, owner)
				var gaps []string
				if owner == "phishing" {
					page := h.page("alice", "BookStore/old.html")
					mustWrite(t, page, "old page")
					gaps = []string{page, filepath.Dir(page)}
				} else {
					// The unfinished account also owns a site under a completed root.
					h.addVhost(t, "bob", "shop", "alice/public_html/store", "192.0.2.10:443")
					silent := h.page("alice", "silent.sql")
					mustWrite(t, silent, "-- dump")
					// After a restart a non-UTF-8 name reads back with a replacement character.
					h.addVhost(t, "bob", "archive", "alice/public_html/archive-\xff", "192.0.2.10:443")
					gaps = []string{silent, h.page("alice", "store/old.sql"), h.page("alice", "archive-\ufffd/old.sql")}
				}
				gaps = append(gaps, h.page("alice2", "old"))
				h.seed(t, gaps...)
				h.list = func(user string) {
					if user == "bob" || user == "dave" {
						time.Sleep(timeoutFor(owner) + time.Millisecond)
					}
				}
				left := slices.Concat(gaps, []string{h.page("bob", "gone"), h.page("dave", "gone")})
				h.timeout(t, "alice", append(slices.Clone(left), h.page("carol", "gone"))...)
				h.retryCut(t, "bob")
				h.timeout(t, "carol", slices.Clone(left)...)
				h.retryCut(t, "dave")
				h.timeout(t, "alice", slices.Clone(left)...)
				want := 3
				if owner == "phishing" {
					want = 5
				}
				if got := ChecksStayingIncomplete()[owner]; got != want {
					t.Errorf("consecutive failed checks = %d, want %d", got, want)
				}
				// Once the slow sites recover, the next scan can replace them.
				h.list = nil
				found, purge, coverage := h.run(t.Context(), false)
				StoreLatestScanFindingsWithCoverage(h.st, purge, found, coverage)
				for _, user := range []string{"alice", "bob", "carol", "dave"} {
					got := h.st.LatestFindings()
					if !hasFindingPath(got, h.finding, h.page(user, h.fresh)) || hasFindingPath(got, h.finding, h.page(user, "gone")) {
						t.Errorf("%s did not recover: %v", user, got)
					}
				}
			})
		})
	}
}

// A filesystem call can outlive even the deadline drain. The next scan must
// already have the completed account's results and start beyond the stall.
func TestWebScanProgressOutlastsDrain(t *testing.T) {
	for _, owner := range []string{"phishing", "exposed_files"} {
		t.Run(owner, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newDeadlineWebHost(t, owner)
				h.seed(t)
				release := make(chan struct{})
				unblock := sync.OnceFunc(func() { close(release) })
				defer unblock()
				h.list = func(user string) {
					switch user {
					case "bob":
						<-release
					case "dave":
						time.Sleep(timeoutFor(owner) + time.Millisecond)
					}
				}
				bob, dave := h.page("bob", "gone"), h.page("dave", "gone")
				h.timeout(t, "alice", bob, h.page("carol", "gone"), dave)
				h.retryCut(t, "bob")
				h.timeout(t, "carol", bob, dave)
				unblock()
				synctest.Wait()
				var order []string
				h.list = func(user string) { order = append(order, user) }
				h.run(t.Context(), false)
				want := []string{"alice", "bob", "carol", "dave"}
				if owner == "phishing" {
					want = []string{"dave", "alice", "bob", "carol"}
				}
				if !slices.Equal(order, want) {
					t.Errorf("late result changed the next account: %v", order)
				}
			})
		})
	}
}

func TestWebScanInterruptedRunDoesNotAdvance(t *testing.T) {
	for _, owner := range []string{"phishing", "exposed_files"} {
		for _, mode := range []string{"cancel", "parent deadline", "preview"} {
			t.Run(owner+"/"+mode, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					h := newDeadlineWebHost(t, owner)
					ctx, cancel := context.WithTimeout(t.Context(), 2*timeoutFor(owner))
					defer cancel()
					h.list = func(user string) {
						if user != "bob" {
							return
						}
						switch mode {
						case "cancel":
							cancel()
						case "parent deadline":
							time.Sleep(time.Second)
						case "preview":
							time.Sleep(timeoutFor(owner) + time.Millisecond)
						}
					}
					if mode == "parent deadline" {
						var stop context.CancelFunc
						ctx, stop = context.WithTimeout(ctx, time.Second/2)
						defer stop()
					}
					found, purge, coverage := h.run(ctx, mode == "preview")
					if mode == "preview" {
						if !containsFindingCheck(found, "check_timeout") {
							t.Fatal("preview did not time out")
						}
					} else if len(found) != 0 || len(purge) != 0 || len(coverage.CompletedScopes) != 0 {
						t.Fatalf("interrupted run published findings or coverage: %v %v %v", found, purge, coverage)
					}
					time.Sleep(2 * time.Second)
					synctest.Wait()
					var order []string
					h.list = func(user string) { order = append(order, user) }
					h.run(t.Context(), false)
					if !slices.Equal(order, []string{"alice", "bob", "carol", "dave"}) {
						t.Errorf("scheduled scan started in the wrong place: %v", order)
					}
				})
			})
		}
	}
}

// Make the first cancellation check after the cursor write observe shutdown.
// The scan must already have accepted its findings and coverage by then.
type cancelAfterWebCursor struct {
	context.Context
	cancel context.CancelFunc
	store  *state.Store
	key    string
}

func (c cancelAfterWebCursor) Err() error {
	if _, saved := c.store.GetRaw(c.key); saved {
		c.cancel()
	}
	return c.Context.Err()
}

func TestWebScanCancellationAfterCursorSave(t *testing.T) {
	for _, owner := range []string{"phishing", "exposed_files"} {
		t.Run(owner, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newDeadlineWebHost(t, owner)
				h.seed(t)
				h.list = func(user string) {
					if user == "bob" {
						time.Sleep(timeoutFor(owner) + time.Millisecond)
					}
				}
				key := phishingCursorKey
				if owner == "exposed_files" {
					key = exposureCursorKey
				}
				parent, cancel := context.WithCancel(t.Context())
				defer cancel()
				ctx := &cancelAfterWebCursor{parent, cancel, h.st, key}
				found, purge, coverage := h.run(ctx, false)
				if _, saved := h.st.GetRaw(key); !saved {
					t.Fatal("scan did not save its position")
				}
				if !containsFindingCheck(found, "check_timeout") || !hasFindingPath(found, h.finding, h.page("alice", h.fresh)) {
					t.Fatalf("advanced past Alice without reporting her findings: %v", found)
				}
				StoreLatestScanFindingsWithCoverage(h.st, purge, found, coverage)
				latest := h.st.LatestFindings()
				if hasFindingPath(latest, h.finding, h.page("alice", "gone")) || !hasFindingPath(latest, h.finding, h.page("bob", "gone")) {
					t.Fatalf("lost completed or unfinished account coverage: %v", latest)
				}
				if !h.st.ThrottleAllows(owner, 1) {
					t.Fatal("timeout counted as a successful run")
				}
				var order []string
				h.list = func(user string) { order = append(order, user) }
				h.run(t.Context(), false)
				want := []string{"carol", "dave", "alice", "bob"}
				if owner == "phishing" {
					want = []string{"bob", "carol", "dave", "alice"}
				}
				if !slices.Equal(order, want) {
					t.Fatalf("next scan visited %v", order)
				}
			})
		})
	}
}

// An incomplete inventory can omit a nested site. Seeing its parent finish
// then says nothing about whether the child was checked.
func TestWebScanDeadlineWithIncompleteInventory(t *testing.T) {
	for _, owner := range []string{"phishing", "exposed_files"} {
		t.Run(owner, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newDeadlineWebHost(t, owner)
				h.seed(t)
				scan := h.fn
				h.fn = func(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
					markCheckIncomplete(ctx, owner)
					return scan(ctx, cfg, st)
				}
				h.list = func(user string) {
					if user == "bob" {
						time.Sleep(timeoutFor(owner) + time.Millisecond)
					}
				}
				h.timeout(t, "alice", h.page("alice", "gone"), h.page("bob", "gone"), h.page("carol", "gone"), h.page("dave", "gone"))
			})
		})
	}
}

func TestPhishingDeadlineResumesAfterRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newDeadlineWebHost(t, "phishing")
		dir := t.TempDir()
		open := func() *state.Store {
			st, err := state.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			return st
		}
		h.st = open()
		h.list = func(user string) {
			if user == "bob" {
				time.Sleep(timeoutFor(h.check) + time.Millisecond)
			}
		}
		found, _, _ := h.run(t.Context(), false)
		if !containsFindingCheck(found, "check_timeout") {
			t.Fatal("first scan did not time out")
		}
		h.st = open()
		// If the account that was cut disappears, continue at the
		// following one. A stale position must not hide a later account.
		if err := os.Rename(h.path("bob"), h.path(".gone")); err != nil {
			t.Fatal(err)
		}
		var order []string
		h.list = func(user string) { order = append(order, user) }
		h.run(t.Context(), false)
		if !slices.Equal(order, []string{"carol", "dave", "alice"}) {
			t.Errorf("scan after restart visited %v", order)
		}
		order = nil
		h.run(t.Context(), false)
		if !slices.Equal(order, []string{"alice", "carol", "dave"}) {
			t.Errorf("completed scan kept a stale cursor: %v", order)
		}
	})
}

// The accounts together need more than one check allows, but each fits on its
// own. Whatever the mix, none may be the one that is cut every time.
func TestPhishingDeadlineReachesEveryAccount(t *testing.T) {
	for name, tenths := range map[string]map[string]int{
		"just over":   {"alice": 5, "bob": 2, "carol": 2, "dave": 2},
		"alternating": {"alice": 9, "bob": 2, "carol": 9, "dave": 2},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newDeadlineWebHost(t, "phishing")
				h.seed(t)
				h.list = func(user string) {
					time.Sleep(timeoutFor(h.check) * time.Duration(tenths[user]) / 10)
				}
				for range len(tenths) {
					found, purge, coverage := h.run(t.Context(), false)
					StoreLatestScanFindingsWithCoverage(h.st, purge, found, coverage)
				}
				for user := range tenths {
					got := h.st.LatestFindings()
					if !hasFindingPath(got, h.finding, h.page(user, h.fresh)) || hasFindingPath(got, h.finding, h.page(user, "gone")) {
						t.Errorf("%s was never finished: %v", user, got)
					}
				}
				time.Sleep(time.Hour)
				synctest.Wait()
			})
		})
	}
}

// Two accounts can serve the same file from nested roots. The one whose site
// answers with a refusal says nothing about the other.
func TestExposedFileDeadlineKeepsFileOfUnfinishedParent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newDeadlineWebHost(t, "exposed_files")
		h.addVhost(t, "bob", "shop", "alice/public_html/store", "192.0.2.10:443")
		leak := h.page("alice", "store/leak.sql")
		mustWrite(t, leak, "-- dump")
		h.answers["alice.example.com/store/leak.sql"] = servedProbe
		h.answers["shop.example.com/leak.sql"] = blockedProbe
		scan := func() []alert.Finding {
			found, purge, coverage := h.run(t.Context(), false)
			StoreLatestScanFindingsWithCoverage(h.st, purge, found, coverage)
			if !hasFindingPath(h.st.LatestFindings(), h.finding, leak) {
				t.Fatal("the finding for a file still served is gone")
			}
			return found
		}
		scan()
		storeExposureCursor(h.st, &exposureCursor{Account: "bob"})
		h.list = func(user string) {
			if user == "alice" {
				time.Sleep(timeoutFor(h.check) + time.Millisecond)
			}
		}
		if !containsFindingCheck(scan(), "check_timeout") {
			t.Fatal("second scan did not time out")
		}
		time.Sleep(time.Hour)
		synctest.Wait()
	})
}

// A worker stuck past the drain must not cost the accounts before it their
// place, or files beyond one turn are never checked.
func TestExposedFileDeadlineKeepsFinishedPositions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newDeadlineWebHost(t, "exposed_files")
		dumps := []string{"d0.sql", "d1.sql", "d2.sql", "d3.sql", "d4.sql", "d5.sql"}
		for _, name := range dumps {
			mustWrite(t, h.page("alice", name), "-- dump")
		}
		h.delay = 50 * time.Second
		h.list = func(user string) {
			if user == "bob" {
				time.Sleep(timeoutFor(h.check) + time.Minute)
			}
		}
		for range 6 {
			h.run(t.Context(), false)
			time.Sleep(time.Hour)
			synctest.Wait()
		}
		for _, name := range dumps {
			if h.probes["alice.example.com/"+name] == 0 {
				t.Errorf("%s was never checked", name)
			}
		}
	})
}
