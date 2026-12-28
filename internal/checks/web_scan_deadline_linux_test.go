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
				h.timeout(t, "carol", slices.Clone(left)...)
				h.timeout(t, "alice", slices.Clone(left)...)
				if got := ChecksStayingIncomplete()[owner]; got != 3 {
					t.Errorf("consecutive failed checks = %d, want 3", got)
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
				h.timeout(t, "carol", bob, dave)
				unblock()
				synctest.Wait()
				var order []string
				h.list = func(user string) { order = append(order, user) }
				h.run(t.Context(), false)
				if !slices.Equal(order, []string{"alice", "bob", "carol", "dave"}) {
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
				if !slices.Equal(order, []string{"carol", "dave", "alice", "bob"}) {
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
		// If the first account left out disappears, continue at the
		// following one. A stale position must not hide a later account.
		if err := os.Rename(h.path("carol"), h.path(".gone")); err != nil {
			t.Fatal(err)
		}
		var order []string
		h.list = func(user string) { order = append(order, user) }
		h.run(t.Context(), false)
		if !slices.Equal(order, []string{"dave", "alice", "bob"}) {
			t.Errorf("scan after restart visited %v", order)
		}
		order = nil
		h.run(t.Context(), false)
		if !slices.Equal(order, []string{"alice", "bob", "dave"}) {
			t.Errorf("completed scan kept a stale cursor: %v", order)
		}
	})
}
