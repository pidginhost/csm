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
	"github.com/pidginhost/csm/internal/state"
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
			cfg.AutoResponse.DryRun = new(false)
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

func TestHeldRewriteShutdownWithNewerReport(t *testing.T) {
	first, last := heldFileReports(t)
	recent := first
	recent.Timestamp = last.Timestamp.Add(2 * alertDedupTTL)
	recent.ProcessInfo = "newer"
	for _, tc := range []struct {
		name        string
		drains      [][]alert.Finding
		failedDrain int
	}{
		{"one drain", [][]alert.Finding{{last, recent}}, 0},
		{"two drains", [][]alert.Finding{{last}, {recent}}, 0},
		{"reverse drains", [][]alert.Finding{{recent}, {last}}, 0},
		{"retry selected row", [][]alert.Finding{{last}, {recent}}, 2},
		{"only selected row saved", [][]alert.Finding{{last}, {recent}}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, hook := emailRepeatSetup(t)
			db := openStoreForTest(t)
			d := openRepeatDaemon(t, cfg)
			calls := stubQueueCompanionSweeps(t)
			d.dispatchBatch([]alert.Finding{first})
			for i, batch := range tc.drains {
				if tc.failedDrain == i+1 {
					store.SetGlobal(nil)
				}
				d.persistPendingFindingsOnShutdown(batch)
				store.SetGlobal(db)
			}
			want := 3
			if tc.failedDrain != 0 {
				want--
			}
			if got := historyCount(d); got != want {
				t.Fatalf("shutdown history rows = %d, want %d", got, want)
			}
			if err := d.store.Close(); err != nil {
				t.Fatal(err)
			}
			d = openRepeatDaemon(t, cfg)
			d.replayPendingFindings()
			entry, ok := d.store.EntryForKey(last.Key())
			if !ok || !entry.LastFileRewrite.Equal(last.Timestamp) {
				t.Fatal("restart lost the rewrite receipt")
			}
			if hook.count(last.Message) != 2 || queuedPaths(*calls)[last.FilePath] != 2 {
				t.Fatal("the current report did not reach delivery and response once")
			}
			rows, n := d.store.ReadHistory(10, 0)
			writers := make(map[string]int)
			for _, row := range rows {
				writers[row.ProcessInfo]++
			}
			if tc.failedDrain == 2 {
				want++
			}
			if n != want || writers[first.ProcessInfo] != 1 || writers[recent.ProcessInfo] != 1 || writers[last.ProcessInfo] != want-2 {
				t.Fatalf("history has %d rows by writer %v, want the selected row once", n, writers)
			}
		})
	}
}

func TestHeldRewriteOlderReplayKeepsAcknowledgement(t *testing.T) {
	first, last := heldFileReports(t)
	for _, mode := range []string{
		"dismissed", "listed before dispatch", "baseline", "newer direct report",
		"dismissed ordinary", "baseline ordinary", "parked ordinary", "both ordinary",
		"carried", "unknown", "undo", "adopted",
	} {
		t.Run(mode, func(t *testing.T) {
			parked, current := last, first
			current.Timestamp = parked.Timestamp.Add(2 * alertDedupTTL)
			if mode != "dismissed ordinary" && mode != "baseline ordinary" && mode != "both ordinary" {
				current.FileRewriteAt = current.Timestamp
			}
			if mode == "parked ordinary" || mode == "both ordinary" {
				parked.FileRewriteAt = time.Time{}
			}
			cfg, hook := emailRepeatSetup(t)
			openStoreForTest(t)
			d := openRepeatDaemon(t, cfg)
			calls := stubQueueCompanionSweeps(t)
			if err := d.store.AppendPendingFindings([]alert.Finding{parked}); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "baseline", "baseline ordinary":
				d.store.SetBaseline([]alert.Finding{current})
			case "adopted":
				unknown := current
				unknown.ContentSHA256 = ""
				unknown.Timestamp = first.Timestamp
				unknown.FileRewriteAt = time.Time{}
				d.store.SetBaseline([]alert.Finding{unknown})
				d.dispatchBatch([]alert.Finding{current})
			case "carried", "unknown", "undo":
				d.store.SetBaseline([]alert.Finding{current})
				later := parked
				later.Timestamp = current.Timestamp.Add(3 * alertDedupTTL)
				later.FileRewriteAt = later.Timestamp
				if mode == "undo" {
					d.store.SetLatestFindings([]alert.Finding{later})
					undo := d.store.DismissFindingWithUndo(later.Key())
					if !d.store.Acknowledged(later) || !d.store.UndoDismiss(undo) {
						t.Fatal("could not undo dismissal over a baseline")
					}
				} else {
					later.ScanCarryForward = mode == "carried"
					if mode == "unknown" {
						later.ContentSHA256 = ""
					}
					d.store.SetBaseline([]alert.Finding{later})
				}
			case "listed before dispatch":
				d.store.SetLatestFindings([]alert.Finding{current})
				d.store.DismissFindingWithUndo(current.Key())
			default:
				dismissListed(d, current)
			}
			if err := d.store.Close(); err != nil {
				t.Fatal(err)
			}
			d = openRepeatDaemon(t, cfg)
			d.replayPendingFindings()
			if !d.store.Acknowledged(current) || d.store.Acknowledged(parked) || hook.count(parked.Message) != 0 || historyCount(d) != 0 || len(*calls) != 0 {
				t.Fatal("an older parked rewrite undid a current acknowledgement")
			}
			newer := parked
			newer.Timestamp = current.Timestamp.Add(2 * alertDedupTTL)
			newer.FileRewriteAt = newer.Timestamp
			batch := []alert.Finding{newer}
			if mode == "newer direct report" {
				newer.FileRewriteAt = time.Time{}
				batch = []alert.Finding{parked, newer}
			}
			d.dispatchBatch(batch)
			if d.store.Acknowledged(current) || hook.count(newer.Message) != 1 || historyCount(d) != 1 || queuedPaths(*calls)[newer.FilePath] != 1 {
				t.Fatal("newer content did not end the acknowledgement")
			}
		})
	}
}

func TestHeldRewriteQueuedContentKeepsOnlyFreshReports(t *testing.T) {
	initial, last := heldFileReports(t)
	for _, tc := range []struct {
		name               string
		newerFirst         bool
		evaluated          bool
		suppressedDecision bool
	}{
		{name: "older first"},
		{name: "newer first", newerFirst: true},
		{name: "older response", evaluated: true},
		{name: "older response last", newerFirst: true, evaluated: true},
		{name: "suppressed same event", suppressedDecision: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, hook := emailRepeatSetup(t)
			cfg.AutoResponse.Enabled, cfg.AutoResponse.QuarantineFiles = true, true
			cfg.AutoResponse.DryRun = new(false)
			openStoreForTest(t)
			d := openRepeatDaemon(t, cfg)
			calls := stubQueueCompanionSweeps(t)
			first, current := initial, last
			for _, f := range []*alert.Finding{&first, &current} {
				f.Check, f.Severity = "obfuscated_php_realtime", alert.Critical
				f.RealtimeFileResponse = new(atomic.Bool)
			}
			current.FileRewriteAt = time.Time{}
			dismissListed(d, current)
			fresh := first
			fresh.Timestamp = current.Timestamp.Add(time.Second)
			fresh.ContentSHA256 = strings.Repeat("c", 64)
			fresh.RealtimeFileResponse = new(atomic.Bool)
			if tc.evaluated {
				first.AutoFileResponseEvaluated = true
				first.RealtimeFileResponse.Store(true)
			}
			batch := []alert.Finding{first, fresh}
			if tc.newerFirst {
				batch[0], batch[1] = batch[1], batch[0]
			}
			if tc.suppressedDecision {
				signature := fresh
				signature.Check = "signature_match_realtime"
				signature.AutoFileResponseEvaluated = true
				if err := d.store.SaveSuppressions([]state.SuppressionRule{{Check: signature.Check}}); err != nil {
					t.Fatal(err)
				}
				batch = append(batch, signature)
			}
			d.dispatchBatch(batch)
			rows, n := d.store.ReadHistory(10, 0)
			if n != 1 || len(rows) != 1 || rows[0].ContentSHA256 != fresh.ContentSHA256 || hook.count(fresh.Message) != 1 {
				t.Fatal("queued content replaced a newer alert")
			}
			if len(*calls) != 1 || len((*calls)[0]) != 1 || (*calls)[0][0].ContentSHA256 != fresh.ContentSHA256 {
				t.Fatal("response used superseded content")
			}
			if tc.suppressedDecision {
				if len(d.phpEscalations) != 0 {
					t.Fatal("PHP analysis repeated a suppressed check's decision on the same event")
				}
				return
			}
			if len(d.phpEscalations) != 1 {
				t.Fatalf("got %d PHP analyses, want one", len(d.phpEscalations))
			}
			if got := <-d.phpEscalations; got.ContentSHA256 != fresh.ContentSHA256 || got.RealtimeFileResponse != fresh.RealtimeFileResponse {
				t.Fatal("PHP analysis used superseded content")
			}
		})
	}
}

func TestHeldRewritePHPUsesLatestCheck(t *testing.T) {
	first, last := heldFileReports(t)
	for _, mode := range []string{"live", "replay", "earlier refusal", "same event", "claimed", "seen later check", "seen later rewrite"} {
		for _, order := range []string{"older first", "newer first"} {
			t.Run(mode+"/"+order, func(t *testing.T) {
				cfg, _ := emailRepeatSetup(t)
				cfg.AutoResponse.Enabled, cfg.AutoResponse.QuarantineFiles = true, true
				cfg.AutoResponse.DryRun = new(false)
				d := openRepeatDaemon(t, cfg)
				stubQueueCompanionSweeps(t)
				older, newer := last, first
				older.Check, newer.Check = "obfuscated_php_realtime", "php_dropper_realtime"
				older.Severity, newer.Severity = alert.Critical, alert.Critical
				older.RealtimeFileResponse, newer.RealtimeFileResponse = new(atomic.Bool), new(atomic.Bool)
				newer.Timestamp = older.Timestamp.Add(2 * alertDedupTTL)
				newer.ProcessInfo = "latest"
				if mode == "replay" {
					newer.ContentSHA256 = older.ContentSHA256
				}
				if mode == "seen later rewrite" {
					newer.FileRewriteAt = newer.Timestamp
				}
				batch := []alert.Finding{older, newer}
				if order == "newer first" {
					batch[0], batch[1] = batch[1], batch[0]
				}
				want, selected := 1, newer
				switch mode {
				case "earlier refusal", "same event":
					signature := older
					if mode == "same event" {
						signature = newer
						signature.Timestamp = newer.Timestamp.Add(-time.Millisecond)
						want = 0
					} else {
						signature.RealtimeFileResponse.Store(true)
					}
					signature.Check = "signature_match_realtime"
					signature.AutoFileResponseEvaluated = true
					batch = append(batch, signature)
				case "claimed":
					newer.RealtimeFileResponse.Store(true)
					want = 0
				case "seen later check", "seen later rewrite":
					d.store.Update([]alert.Finding{newer})
					selected = older
				}
				if mode == "replay" {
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
					if f.Check != selected.Check || f.ProcessInfo != selected.ProcessInfo || f.ContentSHA256 != selected.ContentSHA256 ||
						(mode != "replay" && f.RealtimeFileResponse != selected.RealtimeFileResponse) {
						t.Fatal("PHP analysis did not select the latest eligible check and writer")
					}
				}
			})
		}
	}
}
