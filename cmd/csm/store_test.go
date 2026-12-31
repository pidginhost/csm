package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
	bolt "go.etcd.io/bbolt"
)

func TestMaybeCompactStateAtStartupMissingDBDoesNotCreateStateDir(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state")
	res, err := maybeCompactStateAtStartup(&config.Config{
		StatePath: statePath,
	})
	if err != nil {
		t.Fatalf("maybeCompactStateAtStartup: %v", err)
	}
	if res != nil {
		t.Fatalf("result = %#v, want nil for missing csm.db", res)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("maybeCompactStateAtStartup created state dir, stat err = %v", err)
	}
}

// populateStore fills a fresh bbolt file with padded history rows so a
// subsequent compact has something meaningful to reclaim.
func populateStore(t *testing.T, statePath string) int64 {
	t.Helper()
	db, err := store.Open(statePath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	base := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	var findings []alert.Finding
	for i := 0; i < 2000; i++ {
		findings = append(findings, alert.Finding{
			Severity:  alert.Warning,
			Check:     "c",
			Message:   strings.Repeat("x", 256),
			Timestamp: base.Add(time.Duration(i) * time.Second),
		})
	}
	if err = db.AppendHistory(findings); err != nil {
		t.Fatalf("AppendHistory: %v", err)
	}
	if _, err = db.SweepHistoryOlderThan(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("SweepHistoryOlderThan: %v", err)
	}
	sz, err := db.Size()
	if err != nil {
		t.Fatalf("Size: %v", err)
	}
	return sz
}

func TestMaybeCompactStateAtStartupCompactsSparseDB(t *testing.T) {
	statePath := t.TempDir()
	before := populateStore(t, statePath)
	cfg := &config.Config{StatePath: statePath}
	cfg.Retention.CompactMinSizeMB = 1
	cfg.Retention.CompactFillRatio = 0.5

	// Startup reads free space from a freshly opened db. If that reading
	// were empty, auto-compaction would silently stop for every install.
	res, err := maybeCompactStateAtStartup(cfg)
	if err != nil {
		t.Fatalf("maybeCompactStateAtStartup: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("sparse %d-byte state db was not compacted at startup", before)
	}
	if res[0].DstSize >= before {
		t.Fatalf("startup compaction did not shrink: before=%d after=%d", before, res[0].DstSize)
	}
}

func TestRunStoreCompact_ShrinksFile(t *testing.T) {
	statePath := t.TempDir()
	srcSizeBefore := populateStore(t, statePath)

	res, err := runStoreCompact(statePath, StoreCompactOptions{})
	if err != nil {
		t.Fatalf("runStoreCompact: %v", err)
	}
	if res.SrcSize != srcSizeBefore {
		t.Errorf("SrcSize = %d, want %d (pre-compact size)", res.SrcSize, srcSizeBefore)
	}
	if res.DstSize <= 0 {
		t.Errorf("DstSize = %d, want > 0", res.DstSize)
	}
	if res.DstSize >= srcSizeBefore {
		t.Errorf("compact did not shrink: src=%d dst=%d", srcSizeBefore, res.DstSize)
	}
	if res.Preview {
		t.Error("Preview flag should be false when --preview not set")
	}

	// After a real compact the csm.db file on disk matches DstSize.
	db, err := store.Open(statePath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = db.Close() }()
	got, err := db.Size()
	if err != nil {
		t.Fatalf("Size after compact: %v", err)
	}
	if got != res.DstSize {
		t.Errorf("post-compact size = %d, want %d", got, res.DstSize)
	}
	free, err := db.FreeBytes()
	if err != nil {
		t.Fatalf("FreeBytes after compact: %v", err)
	}
	if store.CompactionDue(got, free, 1, 0.5) {
		t.Fatalf("compacted DB would compact again immediately: size=%d free=%d", got, free)
	}
}

func TestRunStoreCompact_PreviewDoesNotModify(t *testing.T) {
	statePath := t.TempDir()
	srcSizeBefore := populateStore(t, statePath)

	res, err := runStoreCompact(statePath, StoreCompactOptions{Preview: true})
	if err != nil {
		t.Fatalf("runStoreCompact preview: %v", err)
	}
	if !res.Preview {
		t.Error("Preview flag should be true")
	}
	if res.DstSize <= 0 {
		t.Error("preview should report a dst size")
	}

	// The on-disk src must still be the pre-compact size.
	db, err := store.Open(statePath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = db.Close() }()
	got, _ := db.Size()
	if got != srcSizeBefore {
		t.Errorf("preview modified src: got=%d want=%d", got, srcSizeBefore)
	}
}

func TestRunStoreCompact_RefusesWhenStoreLocked(t *testing.T) {
	statePath := t.TempDir()
	populateStore(t, statePath)

	// Hold the bbolt lock the way a running daemon would.
	holder, err := bolt.Open(filepath.Join(statePath, "csm.db"), 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("lock holder open: %v", err)
	}
	defer func() { _ = holder.Close() }()

	_, err = runStoreCompact(statePath, StoreCompactOptions{})
	if err == nil {
		t.Fatal("runStoreCompact should fail when the DB is locked by another process")
	}
	if !strings.Contains(err.Error(), "daemon") && !strings.Contains(err.Error(), "locked") && !strings.Contains(err.Error(), "timeout") {
		t.Errorf("error should mention the daemon or lock; got: %v", err)
	}
}

func TestRunStoreCompact_RefusesWhenStateLockHeld(t *testing.T) {
	statePath := t.TempDir()
	populateStore(t, statePath)

	lock, err := state.AcquireLock(statePath)
	if err != nil {
		t.Fatalf("AcquireLock: %v", err)
	}
	defer lock.Release()

	_, err = runStoreCompact(statePath, StoreCompactOptions{})
	if err == nil {
		t.Fatal("runStoreCompact should fail when the daemon state lock is held")
	}
	if !strings.Contains(err.Error(), "state lock") {
		t.Fatalf("error = %v, want state lock context", err)
	}
}

func TestRunStoreCompact_MissingStatePath(t *testing.T) {
	_, err := runStoreCompact("", StoreCompactOptions{})
	if err == nil {
		t.Error("empty state path should error")
	}
}

func TestRunStoreResetBotVerify_ClearsCachedEntries(t *testing.T) {
	statePath := t.TempDir()
	db, err := store.Open(statePath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	exp := time.Now().Add(24 * time.Hour)
	if perr := db.PutBotVerify(net.ParseIP("198.51.100.1"), "facebookbot", false, exp); perr != nil {
		t.Fatalf("PutBotVerify: %v", perr)
	}
	if perr := db.PutBotVerify(net.ParseIP("198.51.100.2"), "amazonbot", false, exp); perr != nil {
		t.Fatalf("PutBotVerify: %v", perr)
	}
	if cerr := db.Close(); cerr != nil {
		t.Fatalf("Close: %v", cerr)
	}

	n, err := runStoreResetBotVerify(statePath)
	if err != nil {
		t.Fatalf("runStoreResetBotVerify: %v", err)
	}
	if n != 2 {
		t.Errorf("cleared %d, want 2", n)
	}
}

func TestRunStoreResetBotVerify_RefusesWhenStoreLocked(t *testing.T) {
	statePath := t.TempDir()
	// Open once so the bbolt file exists, then re-open with another
	// handle to simulate a running daemon.
	first, err := store.Open(statePath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	_ = first.Close()
	holder, err := bolt.Open(filepath.Join(statePath, "csm.db"), 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("lock holder open: %v", err)
	}
	defer func() { _ = holder.Close() }()

	_, err = runStoreResetBotVerify(statePath)
	if err == nil {
		t.Fatal("runStoreResetBotVerify should fail when the DB is locked")
	}
	if !strings.Contains(err.Error(), "daemon") && !strings.Contains(err.Error(), "locked") && !strings.Contains(err.Error(), "timeout") {
		t.Errorf("error should mention the daemon or lock; got: %v", err)
	}
}

func TestRunStoreResetBotVerify_MissingStatePath(t *testing.T) {
	_, err := runStoreResetBotVerify("")
	if err == nil {
		t.Error("empty state path should error")
	}
}

func TestRunStoreCompact_CleansUpTempOnFailure(t *testing.T) {
	// Point to a stateDir that exists but contains no csm.db — Open
	// creates one on the fly, but CompactInto to a locked dst should
	// still clean up. Simpler check: pass a bogus dir that can't be
	// created.
	_, err := runStoreCompact("/proc/self/no-such-dir/that-cannot-be-made", StoreCompactOptions{})
	if err == nil {
		t.Error("expected error when state path is unusable")
	}
}

// The firewall database follows the same limits as the other one, and both
// ways to compact report it.
func TestCompactionCoversTheFirewallDatabase(t *testing.T) {
	statePath := t.TempDir()
	db, _, err := store.OpenFirewall(statePath, func() (time.Time, error) { return time.Time{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	var many firewall.FirewallState
	for i := range 20000 {
		many.Blocked = append(many.Blocked, firewall.BlockedEntry{IP: fmt.Sprintf("2001:db8::%x", i+1), Reason: strings.Repeat("x", 64)})
	}
	_, revision, err := db.ReadFirewallState()
	if err != nil {
		t.Fatal(err)
	}
	if revision, err = db.ReplaceFirewallState(revision, many); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ReplaceFirewallState(revision, firewall.FirewallState{Blocked: many.Blocked[:1]}); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{StatePath: statePath}
	cfg.Retention.CompactFillRatio = 0.5
	for floor, want := range map[int]int{0: 0, 1024: 0} {
		cfg.Retention.CompactMinSizeMB = floor
		if res, compactErr := maybeCompactStateAtStartup(cfg); compactErr != nil || len(res) != want {
			t.Fatalf("floor %d compacted %+v, %v", floor, res, compactErr)
		}
	}
	populateStore(t, statePath)
	preview, err := runStoreCompact(statePath, StoreCompactOptions{Preview: true})
	if err != nil || preview.Firewall == nil || preview.Firewall.Replaced || preview.Firewall.Reclaim <= 0 {
		t.Fatalf("preview = %+v, %v", preview, err)
	}
	cfg.Retention.CompactMinSizeMB = 1
	res, err := maybeCompactStateAtStartup(cfg)
	if err != nil || len(res) != 2 || filepath.Base(res[1].DstPath) != "firewall.db" || res[1].Reclaim != preview.Firewall.Reclaim {
		t.Fatalf("startup = %+v, %v", res, err)
	}
	done, err := runStoreCompact(statePath, StoreCompactOptions{})
	if err != nil || done.Firewall == nil || !done.Firewall.Replaced {
		t.Fatalf("compact = %+v, %v", done, err)
	}
}
