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
	if strings.Count(text, "\tflushModSecHits()\n") != 1 {
		t.Fatal("shutdown must write the ModSecurity rule hits once")
	}
	if strings.Index(text, "\tflushModSecHits()\n") < strings.Index(text, "\td.stopParseWorkers()\n") {
		t.Fatal("rule hits are written while log watchers still count")
	}
}
