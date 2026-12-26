package daemon

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/store"
)

func TestShutdownWritesModSecHits(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	old := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() { store.SetGlobal(old) })

	flushModSecHits() // nothing pending
	before := db.WriteTxID()
	db.IncrModSecRuleHit(9900111, time.Now())
	flushModSecHits()
	if got := db.WriteTxID() - before; got != 1 {
		t.Errorf("shutdown took %d transactions, want 1", got)
	}
	if closeErr := db.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	store.SetGlobal(nil)
	flushModSecHits() // a host without a store
}

// The log watchers count until stopParseWorkers has waited for them.
func TestRunWritesModSecHitsAfterTheWatchersStop(t *testing.T) {
	source, err := os.ReadFile("daemon.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	// A restart can arrive during the baseline scan, after systemd sees
	// READY and the log watchers have already started counting.
	watchers := strings.Index(text, "\td.startLogWatchers()")
	notify := strings.Index(text, "syscall.SIGTERM")
	if notify < 0 || notify > watchers {
		t.Fatal("a restart can bypass shutdown while log watchers count")
	}
	if strings.Count(text, "\tflushModSecHits()\n") != 1 {
		t.Fatal("shutdown must write the ModSecurity rule hits once")
	}
	drain := strings.Index(text, "\td.stopParseWorkers()\n")
	if drain < 0 || strings.Index(text, "\tflushModSecHits()\n") < drain {
		t.Fatal("rule hits are written while log watchers still count")
	}
}
