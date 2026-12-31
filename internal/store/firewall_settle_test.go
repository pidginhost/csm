package store

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/firewall/statetest"
	"github.com/pidginhost/csm/internal/safepath"
	bolt "go.etcd.io/bbolt"
)

func oneBlock(reason string) firewall.FirewallState {
	return firewall.FirewallState{Blocked: []firewall.BlockedEntry{{IP: "192.0.2.50", Reason: reason}}, Allowed: []firewall.AllowedEntry{}}
}

func testClock(hour int) firewall.LeaseCheckpoint {
	return firewall.LeaseCheckpoint{Lease: time.Date(2026, 1, 2, hour, 0, 0, 1, time.UTC), BootID: "boot", SinceBoot: time.Minute}
}

func noMark() (time.Time, error) { return time.Time{}, errors.New("no reset is pending") }

type settleHost struct {
	path, dir string
	store     string // ID of the database, if it has rows
}

func (h settleHost) write(t *testing.T, name string, data []byte, err error) {
	t.Helper()
	if err == nil {
		err = os.WriteFile(filepath.Join(h.dir, name), data, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
}

const settleRevision = 3

// newSettleHost makes a host whose database is in the named condition. Its
// rows are oneBlock("database") at settleRevision, its clock testClock(5).
func newSettleHost(t *testing.T, database string) settleHost {
	t.Helper()
	h := settleHost{path: t.TempDir(), store: "lost"}
	h.dir = filepath.Join(h.path, "firewall")
	if err := os.Mkdir(h.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if database == "absent" {
		return h
	}
	d := openTestJournal(t, h.dir)
	if err := d.BeginFirewallAction(journalRecord("act_one", time.Now())); err != nil {
		t.Fatal(err)
	}
	if database != "no rows" {
		for rev, state := range []firewall.FirewallState{{}, statetest.Sample(), oneBlock("database")} {
			if _, err := d.ReplaceFirewallState(uint64(rev), state); err != nil {
				t.Fatal(err)
			}
		}
		if err := d.SaveLeaseCheckpoint(testClock(5)); err != nil {
			t.Fatal(err)
		}
		h.store = d.StoreID()
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"state.json", "lease.json"} {
		_ = os.Remove(filepath.Join(h.dir, name))
	}
	db := filepath.Join(h.dir, FirewallJournalName)
	switch database {
	case "no rows", "rows":
	case "damaged row":
		damageFirewallDB(t, h.dir, func(tx *bolt.Tx) error { return putFirst(tx.Bucket(firewallRowBuckets[0]), []byte("{}")) })
	case "damaged clock":
		damageFirewallDB(t, h.dir, func(tx *bolt.Tx) error {
			return tx.Bucket(firewallMetaBucket).Put(firewallLeaseKey, []byte("{}"))
		})
	case "damaged journal":
		damageFirewallDB(t, h.dir, func(tx *bolt.Tx) error { return tx.DeleteBucket(journalOrder) })
	case "damaged pages":
		info, err := os.Stat(db)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.Truncate(db, info.Size()/2); err != nil {
			t.Fatal(err)
		}
	case "not a database":
		h.write(t, FirewallJournalName, []byte("rows"), nil)
	case "newer":
		// It may also have changed what this version knows of the journal.
		damageFirewallDB(t, h.dir, func(tx *bolt.Tx) error {
			return errors.Join(tx.DeleteBucket(journalOrder), tx.Bucket(firewallMetaBucket).Put(firewallMetaKey, []byte(`{"version":2}`)))
		})
	default:
		t.Fatalf("unknown database %q", database)
	}
	return h
}

// putState writes state.json in the named condition with oneBlock("file").
func (h settleHost) putState(t *testing.T, file string) {
	t.Helper()
	encode := func(store string, revision uint64) {
		data, err := firewall.EncodeStateCopy(oneBlock("file"), store, revision)
		h.write(t, "state.json", data, err)
	}
	switch file {
	case "missing":
	case "no stamp":
		h.write(t, "state.json", []byte(`{"blocked":[{"ip":"192.0.2.50","reason":"file","blocked_at":"0001-01-01T00:00:00Z","expires_at":"0001-01-01T00:00:00Z"}],"allowed":[]}`), nil)
	case "same revision":
		encode(h.store, settleRevision)
	case "older revision":
		encode(h.store, settleRevision-1)
	case "newer revision":
		encode(h.store, settleRevision+1)
	case "other store":
		encode("other", settleRevision)
	case "edited":
		data, err := firewall.EncodeStateCopy(oneBlock("before"), h.store, settleRevision)
		h.write(t, "state.json", []byte(strings.Replace(string(data), "before", "file", 1)), err)
	case "unreadable":
		h.write(t, "state.json", []byte(`{"blocked":[`), nil)
	case "invalid timezone":
		h.write(t, "state.json", []byte(`{"blocked":[{"ip":"192.0.2.50","expires_at":"2026-01-02T03:04:05+24:00"}]}`), nil)
	case "omitted timezone":
		h.write(t, "state.json", []byte(`{"blocked":[{"ip":"192.0.2.50","held":{"until":"0001-01-01T01:00:00+01:00"}}]}`), nil)
	case "omitted range timezone":
		h.write(t, "state.json", []byte(`{"blocked_nets":[{"cidr":"192.0.2.0/24","held":{"until":"0001-01-01T01:00:00+01:00"}}]}`), nil)
	case "empty":
		h.write(t, "state.json", nil, nil)
	default:
		t.Fatalf("unknown file %q", file)
	}
}

type settleCase struct {
	database, file string
	rows           string // reason of the row that must win, "" for none
	imported       bool
	recovered      bool
	aside          []string // kept files, by name before the time
	empty          bool
	warning        bool
	err            error
}

func settleCases() []settleCase {
	cases := []settleCase{
		{database: "absent", file: "missing"},
		{database: "no rows", file: "missing"},
		{database: "no rows", file: "same revision", rows: "file", recovered: true},
		{database: "rows", file: "same revision", rows: "database"},
		{database: "rows", file: "older revision", rows: "database"},
		{database: "rows", file: "newer revision", rows: "database", warning: true},
		{database: "rows", file: "other store", rows: "database", warning: true},
		{database: "rows", file: "no stamp", rows: "file", imported: true},
		{database: "rows", file: "edited", rows: "file", imported: true},
		{database: "rows", file: "missing", rows: "database", warning: true},
	}
	for _, database := range []string{"absent", "no rows"} {
		cases = append(cases,
			settleCase{database: database, file: "no stamp", rows: "file", imported: true},
			settleCase{database: database, file: "other store", rows: "file", recovered: true},
			settleCase{database: database, file: "edited", rows: "file", imported: true},
		)
	}
	for _, file := range []string{"unreadable", "empty", "invalid timezone", "omitted timezone", "omitted range timezone"} {
		cases = append(cases,
			settleCase{database: "absent", file: file, aside: []string{"state.json"}, empty: true},
			settleCase{database: "no rows", file: file, aside: []string{"state.json"}, empty: true},
			settleCase{database: "rows", file: file, rows: "database", aside: []string{"state.json"}},
		)
	}
	for _, database := range []string{"damaged row", "damaged clock", "damaged journal", "damaged pages", "not a database"} {
		db := []string{FirewallJournalName}
		cases = append(cases,
			settleCase{database: database, file: "older revision", rows: "file", recovered: true, aside: db},
			settleCase{database: database, file: "other store", rows: "file", recovered: true, aside: db},
			settleCase{database: database, file: "no stamp", rows: "file", imported: true, aside: db},
			settleCase{database: database, file: "missing", aside: db, empty: true},
			settleCase{database: database, file: "unreadable", aside: []string{"state.json", FirewallJournalName}, empty: true},
		)
	}
	for _, file := range []string{"missing", "no stamp", "same revision", "other store", "unreadable"} {
		cases = append(cases, settleCase{database: "newer", file: file, err: firewall.ErrStateUnsupported})
	}
	return cases
}

func (c settleCase) want() firewall.FirewallState {
	if c.rows == "" {
		return firewall.FirewallState{}
	}
	return oneBlock(c.rows)
}

func filesOf(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, name := range dirNames(t, dir) {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		out[name] = string(data)
	}
	return out
}

func TestSettle(t *testing.T) {
	for _, c := range settleCases() {
		t.Run(c.database+"/"+c.file, func(t *testing.T) {
			h := newSettleHost(t, c.database)
			h.putState(t, c.file)
			before := filesOf(t, h.dir)
			d, got, err := OpenFirewall(h.path, noMark)
			if c.err != nil {
				if !errors.Is(err, c.err) || d != nil || !reflect.DeepEqual(filesOf(t, h.dir), before) {
					t.Fatalf("open = %v, %+v, %v; files changed: %v", d, got, err, !reflect.DeepEqual(filesOf(t, h.dir), before))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = d.Close() }()
			if rows, _, readErr := d.ReadFirewallState(); readErr != nil || !reflect.DeepEqual(rows, c.want()) {
				t.Fatalf("rows = %+v, %v; want %q", rows, readErr, c.rows)
			}
			if got.Imported != c.imported || (got.Recovered != nil) != c.recovered || got.StartedEmpty != c.empty || (got.Warning != "") != c.warning {
				t.Fatalf("settled = %+v", got)
			}
			if c.recovered && (got.RecoveredAt.IsZero() || got.Recovered.Revision == 0) {
				t.Fatalf("recovered from %+v at %v", got.Recovered, got.RecoveredAt)
			}
			if c.rows != "" && got.Rows != 1 {
				t.Fatalf("%d rows reported", got.Rows)
			}
			var aside []string
			for _, path := range got.SetAside {
				kept, readErr := os.ReadFile(path)
				name, _, _ := strings.Cut(filepath.Base(path), ".unreadable-")
				if readErr != nil || filepath.Dir(path) != h.dir || string(kept) != before[name] {
					t.Fatalf("kept file %s: %v", path, readErr)
				}
				aside = append(aside, name)
			}
			if !slices.Equal(aside, c.aside) {
				t.Fatalf("set aside %v, want %v", aside, c.aside)
			}
			if d.CopyError() != nil {
				t.Fatal(d.CopyError())
			}
			rev, _ := d.FirewallRevision()
			if rows, ours := readStateCopy(t, h.dir); ours == nil || ours.Store != d.StoreID() || ours.Revision != rev || !reflect.DeepEqual(rows, c.want()) {
				t.Fatalf("copy after settling: %+v, %+v", ours, rows)
			}
			// Settled once is settled: nothing is left to decide or report.
			if closeErr := d.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
			files := filesOf(t, h.dir)
			d, again, err := OpenFirewall(h.path, noMark)
			if err != nil || !reflect.DeepEqual(again, FirewallSettled{Rows: got.Rows}) {
				t.Fatalf("second open = %+v, %v", again, err)
			}
			_ = d.Close()
			if after := filesOf(t, h.dir); after["state.json"] != files["state.json"] || len(after) != len(files) {
				t.Fatalf("the second open changed the files: %v", dirNames(t, h.dir))
			}
		})
	}
}

func TestReadFirewallRowsDecidesAlikeAndWritesNothing(t *testing.T) {
	for _, c := range settleCases() {
		t.Run(c.database+"/"+c.file, func(t *testing.T) {
			h := newSettleHost(t, c.database)
			h.putState(t, c.file)
			before := filesOf(t, h.dir)
			rows, err := ReadFirewallRows(h.path)
			switch {
			case c.err != nil:
				if !errors.Is(err, c.err) {
					t.Fatalf("read = %v, want %v", err, c.err)
				}
			case c.empty:
				// An empty answer would read as "nothing is blocked".
				if !errors.Is(err, firewall.ErrStateCorrupt) {
					t.Fatalf("read = %+v, %v; nothing readable is not an empty list", rows, err)
				}
			case c.rows == "":
				if !errors.Is(err, firewall.ErrStateUninitialized) {
					t.Fatalf("read = %+v, %v; this host never saved a row", rows, err)
				}
			case err != nil || !reflect.DeepEqual(rows, c.want()):
				t.Fatalf("rows = %+v, %v; want %q", rows, err, c.rows)
			}
			if !reflect.DeepEqual(filesOf(t, h.dir), before) {
				t.Fatal("a read changed the files")
			}
		})
	}
	if rows, err := ReadFirewallRows(filepath.Join(t.TempDir(), "none")); !errors.Is(err, firewall.ErrStateUninitialized) || !reflect.DeepEqual(rows, firewall.FirewallState{}) {
		t.Fatalf("no state directory: %+v, %v", rows, err)
	}
}

func TestReadFirewallRowsWhileHeld(t *testing.T) {
	h := newSettleHost(t, "rows")
	h.putState(t, "same revision")
	d, _, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	// This process has it open. Another one does not know that.
	openFirewalls.Delete(d.openAs)
	if rows, err := ReadFirewallRows(h.path); !errors.Is(err, firewall.ErrStateHeld) {
		t.Fatalf("read = %+v, %v", rows, err)
	}
	if again, _, err := OpenFirewall(h.path, noMark); !errors.Is(err, firewall.ErrStateHeld) || again != nil {
		t.Fatalf("second open = %v", err)
	}
}

func TestSettleClock(t *testing.T) {
	stamped := func(store string) func(*testing.T, settleHost) {
		return func(t *testing.T, h settleHost) {
			if store == "" {
				store = h.store
			}
			data, err := firewall.EncodeLeaseCopy(testClock(3), store, 1)
			h.write(t, "lease.json", data, err)
		}
	}
	text := func(s string) func(*testing.T, settleHost) {
		return func(t *testing.T, h settleHost) { h.write(t, "lease.json", []byte(s), nil) }
	}
	old := text(`{"lease":"2026-01-02T03:00:00.000000001Z","boot_id":"boot","since_boot":60000000000}`)
	for name, c := range map[string]struct {
		database, state string
		lease           func(*testing.T, settleHost)
		hour            int // 0: none
	}{
		"first switch":                   {"no rows", "no stamp", old, 3},
		"first switch, none":             {"no rows", "no stamp", nil, 0},
		"first switch, damaged":          {"no rows", "no stamp", text("{"), 0},
		"our copy":                       {"rows", "same revision", stamped(""), 5},
		"other store":                    {"rows", "same revision", stamped("other"), 5},
		"missing":                        {"rows", "same revision", nil, 5},
		"damaged":                        {"rows", "same revision", text("{"), 5},
		"invalid timezone":               {"rows", "same revision", text(`{"lease":"2026-01-02T03:04:05+24:00","boot_id":"boot"}`), 5},
		"no time":                        {"rows", "same revision", text(`{"boot_id":"boot"}`), 5},
		"no boot":                        {"rows", "same revision", text(`{"lease":"2026-01-02T03:00:00Z"}`), 5},
		"before the boot":                {"rows", "same revision", text(`{"lease":"2026-01-02T03:00:00Z","boot_id":"boot","since_boot":-1}`), 5},
		"older version, rows as ours":    {"rows", "same revision", old, 3},
		"older version, its rows too":    {"rows", "no stamp", old, 3},
		"older version saved no time":    {"rows", "no stamp", nil, 5},
		"older rows, our clock":          {"rows", "no stamp", stamped(""), 5},
		"lost database":                  {"no rows", "same revision", stamped(""), 3},
		"damaged database":               {"damaged pages", "same revision", stamped(""), 3},
		"damaged clock record":           {"damaged clock", "same revision", stamped(""), 3},
		"damaged database, old file":     {"damaged row", "no stamp", old, 3},
		"damaged rows, stale clock copy": {"damaged row", "same revision", stamped(""), 5},
		"damaged rows, no clock copy":    {"damaged row", "same revision", nil, 5},
		"damaged journal, no clock copy": {"damaged journal", "same revision", nil, 5},
	} {
		t.Run(name, func(t *testing.T) {
			h := newSettleHost(t, c.database)
			h.putState(t, c.state)
			if c.lease != nil {
				c.lease(t, h)
			}
			d, _, err := OpenFirewall(h.path, noMark)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				ck, err := d.ReadLeaseCheckpoint()
				if err != nil || (ck != nil) != (c.hour != 0) || ck != nil && *ck != testClock(c.hour) {
					t.Fatalf("clock = %+v, %v; want hour %d", ck, err, c.hour)
				}
				if ck != nil {
					if saved, ours := readLeaseCopy(t, h.dir); ours == nil || ours.Store != d.StoreID() || saved != *ck {
						t.Fatalf("clock copy = %+v, %+v", saved, ours)
					}
				} else if _, statErr := os.Stat(filepath.Join(h.dir, firewallLeaseCopy)); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("clock file left for older versions without a saved clock: %v", statErr)
				}
				_ = d.Close()
				if d, _, err = OpenFirewall(h.path, noMark); err != nil {
					t.Fatal(err)
				}
			}
			_ = d.Close()
		})
	}
}

// Whatever a crash interrupts, the next start ends with the same rows.
func TestSettleSurvivesACrashAtEveryStep(t *testing.T) {
	for _, c := range settleCases() {
		if c.err != nil {
			continue
		}
		reached := false
		for crash := 0; !reached; crash++ {
			name := fmt.Sprintf("%s/%s/%d", c.database, c.file, crash)
			h := newSettleHost(t, c.database)
			h.putState(t, c.file)
			steps := 0
			firewallSettleStep = func() {
				if steps == crash {
					panic("crash")
				}
				steps++
			}
			t.Cleanup(func() { firewallSettleStep = nil })
			func() {
				defer func() {
					if p := recover(); p == nil {
						reached = true
					} else if p != "crash" {
						panic(p)
					}
				}()
				d, _, err := OpenFirewall(h.path, noMark)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				_ = d.Close()
			}()
			firewallSettleStep = nil
			if !reached {
				before := filesOf(t, h.dir)
				rows, err := ReadFirewallRows(h.path)
				if c.empty {
					if !errors.Is(err, firewall.ErrStateCorrupt) || strings.Contains(err.Error(), "%!") {
						t.Errorf("%s: an interrupted start with lost rows read as %+v, %v", name, rows, err)
					}
				} else if fresh := c.rows == "" && errors.Is(err, firewall.ErrStateUninitialized); err != nil && !fresh || !reflect.DeepEqual(rows, c.want()) {
					t.Errorf("%s: read after crash = %+v, %v; want %q", name, rows, err, c.rows)
				}
				if err = CheckFirewall(h.path); (c.empty || c.recovered) && !errors.Is(err, firewall.ErrStateCorrupt) {
					t.Errorf("%s: a command that would hide the damage got %v", name, err)
				}
				if !reflect.DeepEqual(before, filesOf(t, h.dir)) {
					t.Fatalf("%s: a read changed the files after a crash", name)
				}
			}
			d, got, err := OpenFirewall(h.path, noMark)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			// A replacement without rows would look like a lost database and
			// hide that a damaged one was found.
			if !reached && (got.StartedEmpty != c.empty || (got.Recovered != nil) != c.recovered ||
				len(got.SetAside) != len(c.aside) || c.imported && !got.Imported) {
				t.Fatalf("%s: lost the startup outcome: %+v", name, got)
			}
			for _, kept := range got.SetAside {
				if _, err := os.Stat(kept); err != nil {
					t.Fatalf("%s: damaged file missing: %v", name, err)
				}
			}
			if rows, _, readErr := d.ReadFirewallState(); readErr != nil || !reflect.DeepEqual(rows, c.want()) {
				t.Fatalf("%s: rows = %+v, %v; want %q", name, rows, readErr, c.rows)
			}
			if _, ours := readStateCopy(t, h.dir); ours == nil || ours.Store != d.StoreID() {
				t.Fatalf("%s: copy %+v", name, ours)
			}
			_ = d.Close()
		}
	}
}

func TestImportNeedsBothCopies(t *testing.T) {
	for _, blocked := range []string{"state.json", "lease.json"} {
		h := newSettleHost(t, "no rows")
		h.putState(t, "no stamp")
		h.write(t, "lease.json", []byte(`{"lease":"2026-01-02T03:00:00.000000001Z","boot_id":"boot","since_boot":60000000000}`), nil)
		injected := errors.New("disk full")
		firewallCopyWrite = func(dir *safepath.Dir, name string, data []byte) error {
			if name == blocked {
				return injected
			}
			return writeFirewallCopy(dir, name, data)
		}
		t.Cleanup(func() { firewallCopyWrite = nil })
		for range 2 {
			if d, _, err := OpenFirewall(h.path, noMark); !errors.Is(err, injected) || d != nil {
				t.Fatalf("%s: open = %v, %v", blocked, d, err)
			}
		}
		firewallCopyWrite = nil
		d, _, err := OpenFirewall(h.path, noMark)
		if err != nil {
			t.Fatal(err)
		}
		if rows, _, err := d.ReadFirewallState(); err != nil || !reflect.DeepEqual(rows, oneBlock("file")) {
			t.Fatalf("%s: rows = %+v, %v", blocked, rows, err)
		}
		if ck, err := d.ReadLeaseCheckpoint(); err != nil || ck == nil || *ck != testClock(3) {
			t.Fatalf("%s: clock = %+v, %v", blocked, ck, err)
		}
		_ = d.Close()
	}
}

func TestRemovedBlockStaysRemovedWhenTheCopyWasBehind(t *testing.T) {
	h := newSettleHost(t, "rows")
	h.putState(t, "same revision")
	d, _, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	firewallCopyWrite = func(*safepath.Dir, string, []byte) error { return errors.New("disk full") }
	t.Cleanup(func() { firewallCopyWrite = nil })
	rev, _ := d.FirewallRevision()
	if _, err = d.ReplaceFirewallState(rev, firewall.FirewallState{Blocked: []firewall.BlockedEntry{}}); err != nil {
		t.Fatal(err)
	}
	_ = d.Close()
	// Still failing: the database decides, and the start is not refused.
	for _, repaired := range []bool{false, true} {
		if repaired {
			firewallCopyWrite = nil
		}
		if d, _, err = OpenFirewall(h.path, noMark); err != nil {
			t.Fatal(err)
		}
		if rows, _, err := d.ReadFirewallState(); err != nil || len(rows.Blocked) != 0 {
			t.Fatalf("rows = %+v, %v", rows, err)
		}
		if (d.CopyError() == nil) != repaired {
			t.Fatalf("repaired %v: copy error %v", repaired, d.CopyError())
		}
		_ = d.Close()
	}
	if rows, ours := readStateCopy(t, h.dir); ours == nil || len(rows.Blocked) != 0 {
		t.Fatalf("copy = %+v, %+v", ours, rows)
	}
}

func TestOnlyThreeFilesAreSetAside(t *testing.T) {
	h := newSettleHost(t, "absent")
	h.write(t, "state.json.unreadable-notes", []byte("an operator's file"), nil)
	h.write(t, "state.json.unreadable-20010101T000000Z-10", []byte("oldest but one"), nil)
	h.write(t, "state.json.unreadable-20010101T000000Z-9", []byte("oldest"), nil)
	var last string
	for i := range 7 {
		h.write(t, "state.json", []byte(fmt.Sprintf("{ broken %d", i)), nil)
		h.write(t, "lease.json", []byte(fmt.Sprintf("clock %d", i)), nil)
		h.write(t, FirewallJournalName, []byte(fmt.Sprintf("broken %d", i)), nil)
		d, got, err := OpenFirewall(h.path, noMark)
		if err != nil || len(got.SetAside) != 2 {
			t.Fatalf("settled = %+v, %v", got, err)
		}
		last = got.SetAside[0]
		_ = d.Close()
	}
	kept := map[string][]string{}
	for _, name := range dirNames(t, h.dir) {
		if base, rest, ok := strings.Cut(name, ".unreadable-"); ok && rest != "notes" {
			data, err := os.ReadFile(filepath.Join(h.dir, name))
			if err != nil {
				t.Fatal(err)
			}
			kept[base] = append(kept[base], string(data))
		}
	}
	for base, prefix := range map[string]string{"state.json": "{ broken ", "lease.json": "clock ", FirewallJournalName: "broken "} {
		slices.Sort(kept[base])
		if want := []string{prefix + "4", prefix + "5", prefix + "6"}; !slices.Equal(kept[base], want) {
			t.Fatalf("%s: kept %q, want %q", base, kept[base], want)
		}
	}
	if _, err := os.Stat(last); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(h.dir, "state.json.unreadable-notes")); err != nil {
		t.Fatal(err)
	}
}

func TestSettleRemovesLeftoversOfACrash(t *testing.T) {
	h := newSettleHost(t, "rows")
	h.putState(t, "same revision")
	for _, name := range []string{".state.json.123.tmp", ".lease.json.9.tmp", "state.json.tmp", "lease.json.tmp", ".csm-journal-" + rand.Text()} {
		h.write(t, name, []byte("part"), nil)
	}
	h.write(t, "rollback.nft.state.json", []byte("{}"), nil)
	h.write(t, ".state.json.operator.tmp", []byte("notes"), nil)
	d, _, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Close()
	if names := dirNames(t, h.dir); !slices.Equal(names, []string{".state.json.operator.tmp", FirewallJournalName, "lease.json", "rollback.nft.state.json", "state.json"}) {
		t.Fatalf("files: %v", names)
	}
}

func TestSettleFinishesAnOlderClockResetFirst(t *testing.T) {
	h := newSettleHost(t, "no rows")
	at := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	timed := firewall.FirewallState{Blocked: []firewall.BlockedEntry{{IP: "192.0.2.50", ActionID: "act_two", BlockedAt: at.Add(-time.Hour), ExpiresAt: at.Add(time.Hour)}}}
	data, err := firewall.EncodeStateCopy(timed, "", 0)
	h.write(t, "state.json", data, err)
	if err = firewall.PrepareClockReset(h.path, nil, 30*time.Minute, at); err != nil {
		t.Fatal(err)
	}
	if d, _, openErr := OpenFirewall(h.path, func() (time.Time, error) { return time.Time{}, errors.New("ledger is locked") }); openErr == nil || d != nil {
		t.Fatalf("opened with a reset nobody finished: %v", openErr)
	}
	d, _, err := OpenFirewall(h.path, func() (time.Time, error) { return at.Add(-30 * time.Minute), nil })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if rows, _, err := d.ReadFirewallState(); err != nil || !rows.Blocked[0].ExpiresAt.Equal(at.Add(30*time.Minute)) {
		t.Fatalf("rows = %+v, %v", rows, err)
	}
}

func TestSettleStagedFirewall(t *testing.T) {
	h := newSettleHost(t, "rows")
	h.putState(t, "no stamp")
	if found, err := SettleStagedFirewall(h.path, filepath.Join(h.path, "csm.db")); err != nil || !found {
		t.Fatalf("settled = %v, %v", found, err)
	}
	// It is closed again, and complete.
	if rows, err := ReadFirewallRows(h.path); err != nil || !reflect.DeepEqual(rows, oneBlock("file")) {
		t.Fatalf("rows = %+v, %v", rows, err)
	}
}

func TestImportIsReadBack(t *testing.T) {
	for _, database := range []string{"no rows", "rows"} {
		t.Run(database, func(t *testing.T) {
			h := newSettleHost(t, database)
			h.putState(t, "no stamp")
			before := filesOf(t, h.dir)
			hookBoltUpdate(t, func(*bolt.DB, func(*bolt.Tx) error) error { return nil }) // a commit that never lands
			// Apply treats an uninitialized store as an empty policy. A
			// missing import must never authorize replacing live rules.
			if d, _, err := OpenFirewall(h.path, noMark); !errors.Is(err, firewall.ErrStateCorrupt) ||
				errors.Is(err, firewall.ErrStateUninitialized) || d != nil {
				t.Fatalf("open = %v, %v", d, err)
			}
			if !reflect.DeepEqual(filesOf(t, h.dir), before) {
				t.Fatal("files changed after an import that was not saved")
			}
		})
	}
}

func TestSetAsideKeepsTheNewestOfOneSecond(t *testing.T) {
	dir := t.TempDir()
	root, err := safepath.OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	const base = "state.json.unreadable-20260102T030405Z"
	for _, suffix := range []string{"", "-1", "-2", "-9", "-10", "-11"} {
		if err = os.WriteFile(filepath.Join(dir, base+suffix), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err = pruneFirewallSetAside(root, "state.json", base+"-11"); err != nil {
		t.Fatal(err)
	}
	if names := dirNames(t, dir); !slices.Equal(names, []string{base + "-10", base + "-11", base + "-9"}) {
		t.Fatalf("kept %v", names)
	}
}

// A read that failed for a passing reason says nothing about the file.
// Setting it aside would start the firewall without its blocks.
func TestSettleLeavesAFileAloneAfterAPassingReadError(t *testing.T) {
	for _, database := range []string{"absent", "no rows", "rows", "damaged row"} {
		for _, name := range []string{firewallStateCopy, firewallLeaseCopy} {
			t.Run(database+"/"+name, func(t *testing.T) {
				h := newSettleHost(t, database)
				h.putState(t, "no stamp")
				h.write(t, ".state.json.123.tmp", []byte("part"), nil)
				before := filesOf(t, h.dir)
				failFirewallRead(t, name, syscall.EMFILE)
				if d, _, err := OpenFirewall(h.path, noMark); !errors.Is(err, syscall.EMFILE) || d != nil {
					t.Fatalf("open = %v, %v", d, err)
				}
				if _, err := ReadFirewallRows(h.path); !errors.Is(err, syscall.EMFILE) {
					t.Fatalf("read = %v", err)
				}
				if !reflect.DeepEqual(filesOf(t, h.dir), before) {
					t.Fatal("files changed")
				}
			})
		}
	}
}

func TestSettleSetsAFileWithAReadFaultAside(t *testing.T) {
	for _, fault := range []error{syscall.EIO, syscall.EISDIR} {
		h := newSettleHost(t, "no rows")
		h.putState(t, "no stamp")
		failFirewallRead(t, firewallStateCopy, fault)
		d, got, err := OpenFirewall(h.path, noMark)
		if err != nil {
			t.Fatalf("%v: %v", fault, err)
		}
		if err = d.Close(); err != nil {
			t.Fatal(err)
		}
		if !got.StartedEmpty || len(got.SetAside) != 1 {
			t.Fatalf("%v: settled = %+v", fault, got)
		}
	}
}

// failFirewallRead fails the first read of name in each settling.
func failFirewallRead(t *testing.T, name string, fault error) {
	t.Helper()
	read := readFirewallCopy
	t.Cleanup(func() { readFirewallCopy = read })
	readFirewallCopy = func(dir *safepath.Dir, file string) ([]byte, error) {
		data, err := read(dir, file)
		// Our own copy, written after settling, reads back as usual.
		if file == name && !strings.Contains(string(data), `"copy"`) {
			return nil, &os.PathError{Op: "read", Path: file, Err: fault}
		}
		return data, err
	}
}

func TestSettleNamesMovedFileOnListingFailure(t *testing.T) {
	h := newSettleHost(t, "no rows")
	h.putState(t, "unreadable")
	sync := syncFirewallAside
	t.Cleanup(func() { syncFirewallAside = sync })
	syncFirewallAside = func(dir *safepath.Dir) error {
		if err := sync(dir); err != nil {
			return err
		}
		// The next directory operation, after the rename, will fail.
		return dir.Close()
	}
	if d, result, err := OpenFirewall(h.path, noMark); d != nil || err == nil || len(result.SetAside) != 1 {
		t.Fatalf("missing location on failed start: %+v, %v", result, err)
	} else if data, readErr := os.ReadFile(result.SetAside[0]); readErr != nil || string(data) != `{"blocked":[` {
		t.Fatalf("moved file = %q, %v", data, readErr)
	}
}

// A file that could not be kept for certain ends the start for good: another
// attempt would find no file and take the host for a new one. If it already
// moved, the caller still learns where it is.
func TestSettleStopsWhenAFileIsNotKeptAside(t *testing.T) {
	for _, fault := range []string{"rename", "sync"} {
		t.Run(fault, func(t *testing.T) {
			h := newSettleHost(t, "no rows")
			h.putState(t, "unreadable")
			before := filesOf(t, h.dir)
			rename, sync := renameFirewallAside, syncFirewallAside
			t.Cleanup(func() { renameFirewallAside, syncFirewallAside = rename, sync })
			if fault == "rename" {
				renameFirewallAside = func(*safepath.Dir, string, *safepath.Dir, string) error { return os.ErrPermission }
			} else {
				syncFirewallAside = func(*safepath.Dir) error { return os.ErrPermission }
			}
			d, got, err := OpenFirewall(h.path, noMark)
			if d != nil || !errors.Is(err, firewall.ErrStateNotKeptAside) || !errors.Is(err, os.ErrPermission) {
				t.Fatalf("open = %v, %v", d, err)
			}
			if fault == "rename" {
				if len(got.SetAside) != 0 || !reflect.DeepEqual(filesOf(t, h.dir), before) {
					t.Fatalf("settled = %+v, or files changed", got)
				}
				return
			}
			if len(got.SetAside) != 1 {
				t.Fatalf("settled = %+v; the moved file is not named", got)
			}
			if data, err := os.ReadFile(got.SetAside[0]); err != nil || string(data) != `{"blocked":[` {
				t.Fatalf("kept file = %q, %v", data, err)
			}
		})
	}
}

func TestCheckFirewall(t *testing.T) {
	for _, c := range []struct {
		database, file string
		damaged        bool
	}{
		{"absent", "missing", false}, {"absent", "no stamp", false}, {"no rows", "missing", false},
		{"rows", "missing", false}, {"rows", "no stamp", false}, {"rows", "same revision", false},
		{"rows", "unreadable", true}, {"absent", "unreadable", true}, {"absent", "same revision", true},
		{"damaged row", "no stamp", true}, {"not a database", "same revision", true},
	} {
		h := newSettleHost(t, c.database)
		h.putState(t, c.file)
		before := filesOf(t, h.dir)
		if err := CheckFirewall(h.path); errors.Is(err, firewall.ErrStateCorrupt) != c.damaged || (err != nil) != c.damaged {
			t.Errorf("%s, %s: %v", c.database, c.file, err)
		}
		if !reflect.DeepEqual(filesOf(t, h.dir), before) {
			t.Errorf("%s, %s: the check changed files", c.database, c.file)
		}
	}
	if err := CheckFirewall(t.TempDir()); err != nil {
		t.Error(err)
	}
}

// Readers in the process that has the database open get its committed rows,
// whatever the copy beside it says and however they name the directory.
func TestLoadRowsFollowsTheOpenDatabase(t *testing.T) {
	h := newSettleHost(t, "rows")
	h.putState(t, "same revision")
	link := filepath.Join(t.TempDir(), "state")
	if err := os.Symlink(h.path, link); err != nil {
		t.Fatal(err)
	}
	d, _, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	firewallCopyWrite = func(*safepath.Dir, string, []byte) error { return errors.New("disk full") }
	t.Cleanup(func() { firewallCopyWrite = nil })
	h.save(t, d, firewall.FirewallState{Blocked: []firewall.BlockedEntry{{IP: "192.0.2.60"}, {IP: "192.0.2.61", Unverified: true}}})
	read := func(when string) {
		t.Helper()
		for _, path := range []string{h.path, link} {
			rows, readErr := firewall.LoadRows(path)
			if readErr != nil || len(rows.Blocked) != 2 || rows.Blocked[0].IP != "192.0.2.60" {
				t.Fatalf("%s, %s: rows = %+v, %v", when, path, rows, readErr)
			}
			rows.Blocked[0].IP = "changed by the reader"
			if state, readErr := firewall.LoadState(path); readErr != nil || len(state.Blocked) != 1 || state.Blocked[0].IP != "192.0.2.60" {
				t.Fatalf("%s, %s: state = %+v, %v", when, path, state, readErr)
			}
		}
	}
	read("open")
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	read("closed")
}

// A host without a block ever is not one whose lists were emptied: the first
// can still have blocks in the oldest format.
func TestLoadRowsKnowsAFreshHost(t *testing.T) {
	h := newSettleHost(t, "absent")
	fresh := func(when string, want bool) {
		t.Helper()
		if _, err := firewall.LoadRows(h.path); errors.Is(err, firewall.ErrStateUninitialized) != want || err != nil && !want {
			t.Fatalf("%s: %v", when, err)
		}
		if state, err := firewall.LoadState(h.path); err != nil || len(state.Blocked) != 0 {
			t.Fatalf("%s: %+v, %v", when, state, err)
		}
	}
	fresh("before the first start", true)
	for range 2 {
		d, _, err := OpenFirewall(h.path, noMark)
		if err != nil {
			t.Fatal(err)
		}
		fresh("while open", true)
		if err = d.Close(); err != nil {
			t.Fatal(err)
		}
		fresh("after it", true)
	}
	d, _, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	h.save(t, d, firewall.FirewallState{})
	fresh("lists emptied", false)
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	fresh("lists emptied, closed", false)

	old := newSettleHost(t, "absent")
	old.write(t, "state.json", []byte(`{"blocked":[]}`), nil)
	d, _, err = OpenFirewall(old.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if _, err = firewall.LoadRows(old.path); err != nil {
		t.Fatalf("an older version's empty lists: %v", err)
	}
}

// A relative path would put the database wherever the process was started.
func TestOpenFirewallNeedsAStatePath(t *testing.T) {
	t.Chdir(t.TempDir())
	if d, _, err := OpenFirewall("", noMark); err == nil || d != nil {
		t.Fatalf("open = %v, %v", d, err)
	}
	if names := dirNames(t, "."); len(names) != 0 {
		t.Fatalf("created %v", names)
	}
}

// A reader that comes while the daemon opens the database waits for it. It
// must not fail on the daemon's own lock.
func TestReadFirewallRowsDuringTheOpening(t *testing.T) {
	h := newSettleHost(t, "rows")
	h.putState(t, "no stamp")
	type answer struct {
		rows firewall.FirewallState
		err  error
	}
	got := make(chan answer, 1)
	started := false
	firewallSettleStep = func() {
		if !started {
			started = true
			go func() {
				rows, err := ReadFirewallRows(h.path)
				got <- answer{rows, err}
			}()
			time.Sleep(50 * time.Millisecond) // it is waiting by now
		}
	}
	t.Cleanup(func() { firewallSettleStep = nil })
	d, _, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if a := <-got; a.err != nil || !reflect.DeepEqual(a.rows, oneBlock("file")) {
		t.Fatalf("rows = %+v, %v", a.rows, a.err)
	}
}
