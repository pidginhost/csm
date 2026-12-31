//go:build linux

package daemon

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// faultyRows is an open firewall database that can stop answering.
type faultyRows struct {
	*store.FirewallDB
	noReads, noWrites atomic.Bool
}

var errRowsFault = errors.New("fixture disk fault")

func (f *faultyRows) ReadFirewallState() (firewall.FirewallState, uint64, error) {
	if f.noReads.Load() {
		return firewall.FirewallState{}, 0, errRowsFault
	}
	return f.FirewallDB.ReadFirewallState()
}

func (f *faultyRows) FirewallRevision() (uint64, error) {
	if f.noReads.Load() {
		return 0, errRowsFault
	}
	return f.FirewallDB.FirewallRevision()
}

func (f *faultyRows) ReplaceFirewallState(revision uint64, state firewall.FirewallState) (uint64, error) {
	if f.noWrites.Load() {
		return 0, errRowsFault
	}
	return f.FirewallDB.ReplaceFirewallState(revision, state)
}

var openRows = struct {
	sync.Mutex
	at map[string]*faultyRows
}{at: map[string]*faultyRows{}}

// rowsOnDisk opens the firewall database below statePath as a daemon start
// does and closes it with the test. Only one can be open at a time, so the
// engines of one test share it.
func rowsOnDisk(t *testing.T, statePath string) *faultyRows {
	t.Helper()
	if rows := rowsOpenAt(statePath); rows != nil {
		return rows
	}
	db, _, err := store.OpenFirewall(statePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	rows := &faultyRows{FirewallDB: db}
	openRows.Lock()
	openRows.at[statePath] = rows
	openRows.Unlock()
	t.Cleanup(func() {
		openRows.Lock()
		delete(openRows.at, statePath)
		openRows.Unlock()
		_ = db.Close()
	})
	return rows
}

func rowsOpenAt(statePath string) *faultyRows {
	openRows.Lock()
	defer openRows.Unlock()
	return openRows.at[statePath]
}

func engineOnDisk(t *testing.T, cfg *firewall.FirewallConfig, statePath string) (*firewall.Engine, error) {
	t.Helper()
	return firewall.NewEngine(cfg, statePath, rowsOnDisk(t, statePath))
}

// saveRows replaces the rows behind the engine, as a rollback does.
func saveRows(t *testing.T, rows firewall.StateStore, state firewall.FirewallState) {
	t.Helper()
	revision, err := rows.FirewallRevision()
	if err != nil && !errors.Is(err, firewall.ErrStateUninitialized) {
		t.Fatal(err)
	}
	if _, err = rows.ReplaceFirewallState(revision, state); err != nil {
		t.Fatal(err)
	}
}
