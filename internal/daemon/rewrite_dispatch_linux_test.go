//go:build linux

package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/store"
)

func heldFileReports(t *testing.T) (first, last alert.Finding) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "a.php")
	synctest.Test(t, func(t *testing.T) {
		useRealtimeRules(t, realtimeHighRule)
		fm, ch := monitorRewrites(t, 2)
		first = expectRewrite(t, ch, path, scanRewrite(t, fm, path, "first"), "first")
		time.Sleep(time.Second)
		digest := scanRewrite(t, fm, path, "last")
		time.Sleep(alertDedupTTL)
		last = expectRewrite(t, ch, path, digest, "last")
	})
	if first.Key() != last.Key() || first.ContentSHA256 == last.ContentSHA256 {
		t.Fatal("expected a rewrite under the same alert key")
	}
	return first, last
}

func TestHeldRewriteKeepsCurrentDismissal(t *testing.T) {
	first, last := heldFileReports(t)
	for _, mode := range []string{"dismissal", "baseline", "out of order", "carried"} {
		t.Run(mode, func(t *testing.T) {
			cfg, hook := emailRepeatSetup(t)
			cfg.Alerts.AuditLog.File.Enabled = true
			cfg.Alerts.AuditLog.File.Path = filepath.Join(t.TempDir(), "audit.jsonl")
			t.Cleanup(alert.CloseAuditSinks)
			openStoreForTest(t)
			d := openRepeatDaemon(t, cfg)
			calls := stubQueueCompanionSweeps(t)
			batch := []alert.Finding{first, last}
			if mode == "baseline" {
				d.store.SetBaseline([]alert.Finding{last})
			} else {
				dismissListed(d, last)
			}
			switch mode {
			case "out of order":
				batch[0], batch[1] = batch[1], batch[0]
			case "carried":
				stale := first
				stale.Timestamp = last.Timestamp.Add(time.Second)
				stale.ScanCarryForward = true
				batch = append(batch, stale)
			}
			d.dispatchBatch(batch)
			if !d.store.Acknowledged(last) || d.store.Acknowledged(first) {
				t.Error("the acknowledgement no longer covers the final content alone")
			}
			if hook.count(last.Message) != 0 || historyCount(d) != 0 || len(*calls) != 0 {
				t.Error("a superseded observation triggered delivery or response")
			}
			alert.CloseAuditSinks()
			data, err := os.ReadFile(cfg.Alerts.AuditLog.File.Path)
			if err != nil {
				t.Fatal(err)
			}
			var reports int
			for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				var row alert.AuditEvent
				if err := json.Unmarshal([]byte(line), &row); err != nil {
					t.Fatal(err)
				}
				if row.Check == last.Check {
					reports++
				}
			}
			if reports != len(batch) {
				t.Fatalf("audit recorded %d observations, want %d", reports, len(batch))
			}
		})
	}
}

func TestHeldRewriteKeepsReceiptAfterNewerReport(t *testing.T) {
	first, last := heldFileReports(t)
	cfg, hook := emailRepeatSetup(t)
	openStoreForTest(t)
	d := openRepeatDaemon(t, cfg)
	calls := stubQueueCompanionSweeps(t)
	d.dispatchBatch([]alert.Finding{first})
	recent := first
	recent.Timestamp = last.Timestamp.Add(2 * alertDedupTTL)
	recent.ProcessInfo = "newer"
	d.dispatchBatch([]alert.Finding{last, recent})
	entry, ok := d.store.EntryForKey(last.Key())
	if !ok || !entry.LastFileRewrite.Equal(last.Timestamp) {
		t.Errorf("missing receipt for the original rewrite at %v", last.Timestamp)
	}
	d.dispatchBatch([]alert.Finding{last})
	if got := hook.count(last.Message); got != 2 || queuedPaths(*calls)[last.FilePath] != 2 {
		t.Errorf("got %d notifications and %d responses, want two each", got, queuedPaths(*calls)[last.FilePath])
	}
	rows, n := d.store.ReadHistory(10, 0)
	if n != 2 || len(rows) != 2 || rows[0].ProcessInfo != recent.ProcessInfo || rows[0].ContentSHA256 != recent.ContentSHA256 {
		t.Fatalf("got %d history rows, want two with the newest report first", n)
	}
}

func TestHeldRewritePHPResponseUsesCurrentEvent(t *testing.T) {
	first, last := heldFileReports(t)
	for _, mode := range []string{"unclaimed", "earlier refusal", "same event", "already claimed", "pending replay", "identical replay"} {
		t.Run(mode, func(t *testing.T) {
			cfg, _ := emailRepeatSetup(t)
			cfg.AutoResponse.Enabled, cfg.AutoResponse.QuarantineFiles = true, true
			d := openRepeatDaemon(t, cfg)
			stubQueueCompanionSweeps(t)
			older, fresh := first, last
			for _, f := range []*alert.Finding{&older, &fresh} {
				f.Check = "obfuscated_php_realtime"
				f.Severity = alert.Critical
				f.RealtimeFileResponse = new(atomic.Bool)
			}
			batch := []alert.Finding{older, fresh}
			want := 1
			switch mode {
			case "earlier refusal", "same event":
				signature := older
				if mode == "same event" {
					signature.ContentSHA256 = fresh.ContentSHA256
					signature.RealtimeFileResponse = fresh.RealtimeFileResponse
					signature.Timestamp = fresh.Timestamp.Add(-time.Millisecond)
					want = 0
				}
				signature.Check = "signature_match_realtime"
				signature.AutoFileResponseEvaluated = true
				signature.RealtimeFileResponse.Store(true)
				batch = append(batch, signature)
			case "already claimed":
				fresh.RealtimeFileResponse.Store(true)
				want = 0
			case "identical replay":
				batch[0].ContentSHA256 = fresh.ContentSHA256
			}
			replay := mode == "pending replay" || mode == "identical replay"
			if replay {
				if err := d.store.AppendPendingFindings(batch); err != nil {
					t.Fatal(err)
				}
				d.replayPendingFindings()
			} else {
				d.dispatchBatch(batch)
			}
			if got := len(d.phpEscalations); got != want {
				t.Fatalf("got %d PHP analyses, want %d", got, want)
			}
			if want > 0 {
				f := <-d.phpEscalations
				if f.ContentSHA256 != fresh.ContentSHA256 || f.ProcessInfo != fresh.ProcessInfo ||
					(!replay && f.RealtimeFileResponse != fresh.RealtimeFileResponse) {
					t.Error("PHP analysis inherited the previous writer or response")
				}
			}
		})
	}
}

func TestHeldRewriteShutdownHistory(t *testing.T) {
	first, last := heldFileReports(t)
	for _, saved := range []bool{true, false} {
		mode := "retry"
		if saved {
			mode = "saved"
		}
		t.Run(mode, func(t *testing.T) {
			cfg, hook := emailRepeatSetup(t)
			db := openStoreForTest(t)
			d := openRepeatDaemon(t, cfg)
			calls := stubQueueCompanionSweeps(t)
			d.dispatchBatch([]alert.Finding{first})
			if !saved {
				store.SetGlobal(nil)
			}
			d.persistPendingFindingsOnShutdown([]alert.Finding{last})
			store.SetGlobal(db)
			want := 1
			if saved {
				want++
			}
			if got := historyCount(d); got != want {
				t.Fatalf("shutdown history rows = %d, want %d", got, want)
			}
			if err := d.store.Close(); err != nil {
				t.Fatal(err)
			}
			d = openRepeatDaemon(t, cfg)
			d.replayPendingFindings()
			if hook.count(last.Message) != 2 || queuedPaths(*calls)[last.FilePath] != 2 || historyCount(d) != 2 {
				t.Fatal("restart did not deliver the parked rewrite with one history entry")
			}
			d.dispatchBatch([]alert.Finding{last})
			if hook.count(last.Message) != 2 || queuedPaths(*calls)[last.FilePath] != 2 {
				t.Fatal("replay did not deliver the rewrite exactly once")
			}
			rows, n := d.store.ReadHistory(10, 0)
			if n != 2 || len(rows) != 2 || rows[0].ContentSHA256 != last.ContentSHA256 || rows[1].ContentSHA256 != first.ContentSHA256 {
				t.Fatalf("history after replay has %d rows, want one per version", n)
			}
		})
	}
}
