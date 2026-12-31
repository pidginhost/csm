package firewall

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Tests of this package link the store, which sets the source.
func withStateSource(t *testing.T, read func(string) (FirewallState, error)) {
	before := stateSource.Load()
	t.Cleanup(func() { stateSource.Store(before) })
	if read == nil {
		stateSource.Store(nil)
		return
	}
	SetStateSource(read)
}

func TestLoadRowsWithoutTheDatabase(t *testing.T) {
	withStateSource(t, nil)
	dir := t.TempDir()
	if _, err := LoadRows(dir); !errors.Is(err, ErrStateUninitialized) {
		t.Fatalf("no file: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "firewall"), 0o700); err != nil {
		t.Fatal(err)
	}
	rows := FirewallState{Blocked: []BlockedEntry{{IP: "192.0.2.50"}, {IP: "192.0.2.51", Unverified: true}}}
	writeClockResetFile(t, dir, "state.json", rows)
	if got, err := LoadRows(dir); err != nil || len(got.Blocked) != 2 {
		t.Fatalf("rows = %+v, %v", got, err)
	}
	if got, err := LoadState(dir); err != nil || len(got.Blocked) != 1 {
		t.Fatalf("enforced = %+v, %v", got, err)
	}
	// The copy can be behind the database, and nothing here can tell.
	ours, err := EncodeStateCopy(rows, "store", 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{string(ours), "{broken"} {
		if err = os.WriteFile(filepath.Join(dir, "firewall", "state.json"), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := LoadState(dir); err == nil || got != nil || !strings.Contains(err.Error(), "state.json") {
			t.Fatalf("%.20q: %+v, %v", data, got, err)
		}
	}
}

func TestLoadStateReportsAFailedSource(t *testing.T) {
	fault := errors.New("disk fault")
	withStateSource(t, func(string) (FirewallState, error) { return FirewallState{}, fault })
	if got, err := LoadState(t.TempDir()); !errors.Is(err, fault) || got != nil {
		t.Fatalf("state = %+v, %v", got, err)
	}
}
