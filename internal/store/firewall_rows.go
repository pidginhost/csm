package store

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"runtime/debug"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	bolt "go.etcd.io/bbolt"
)

var _ firewall.StateStore = (*FirewallDB)(nil)

const firewallRowsVersion = 1

// FirewallFormatToken names that format in the capabilities of a version. The
// deploy scripts check the copies when the other version does not list it.
var FirewallFormatToken = fmt.Sprintf("firewall.db.v%d", firewallRowsVersion)

var (
	firewallMetaBucket = []byte("state.meta")
	firewallMetaKey    = []byte("meta")
	firewallLeaseKey   = []byte("lease")
	// The order is part of the format: firewallMeta.Lists follows it.
	firewallRowBuckets = [...][]byte{[]byte("rows.blocked"), []byte("rows.subnets"), []byte("rows.allowed"), []byte("rows.ports")}
)

// firewallRowWritten lets tests count the rows a change writes.
var firewallRowWritten func(deleted bool)

// firewallMeta exists once rows were saved, even if there are none.
type firewallMeta struct {
	Version  uint64             `json:"version"`
	Store    string             `json:"store"`
	Revision uint64             `json:"revision"`
	Lists    []firewallListMeta `json:"collections"`
	Fresh    bool               `json:"fresh,omitempty"` // no row was ever saved
	// A crash can leave either copy stamped. Keep the import outcome with
	// its rows until both copies have been checked, including on a retry.
	Pending *FirewallSettled `json:"pending,omitempty"`
	SHA256  string           `json:"sha256"` // of this record without it
}

type firewallListMeta struct {
	Rows int    `json:"rows"`
	Next uint64 `json:"next"` // first unused key
	Nil  bool   `json:"nil,omitempty"`
}

// firewallRows is one immutable, committed revision.
type firewallRows struct {
	meta  firewallMeta
	state firewall.FirewallState
	keys  [len(firewallRowBuckets)][]uint64
}

// ReadFirewallState returns the last committed rows.
func (j *FirewallDB) ReadFirewallState() (state firewall.FirewallState, revision uint64, err error) {
	started := time.Now()
	defer func() {
		firewallReadDuration.Observe(time.Since(started).Seconds())
		if err != nil {
			firewallReadFailures.Inc()
		}
	}()
	rows, err := j.committed()
	if err != nil {
		return firewall.FirewallState{}, 0, err
	}
	return rows.detached(), rows.meta.Revision, nil
}

func (rows *firewallRows) detached() firewall.FirewallState {
	return firewall.FirewallState{
		Blocked:     slices.Clone(rows.state.Blocked),
		BlockedNet:  slices.Clone(rows.state.BlockedNet),
		Allowed:     slices.Clone(rows.state.Allowed),
		PortAllowed: slices.Clone(rows.state.PortAllowed),
	}
}

// FirewallRevision reads only metadata even on the first lookup after open.
func (j *FirewallDB) FirewallRevision() (uint64, error) {
	if rows := j.rows.Load(); rows != nil {
		return rows.meta.Revision, nil
	}
	j.rowsMu.Lock()
	defer j.rowsMu.Unlock()
	if rows := j.rows.Load(); rows != nil {
		return rows.meta.Revision, nil
	}
	if j.rowsErr != nil {
		return 0, j.rowsErr
	}
	var meta firewallMeta
	err := viewFirewallState(j.db, func(tx *bolt.Tx) error {
		var err error
		meta, err = readFirewallMeta(tx)
		return err
	})
	if err != nil {
		return 0, err
	}
	return meta.Revision, nil
}

// StoreID names this set of rows for good. It is empty until rows are saved.
func (j *FirewallDB) StoreID() string {
	rows, err := j.committed()
	if err != nil {
		return ""
	}
	return rows.meta.Store
}

func (j *FirewallDB) committed() (*firewallRows, error) {
	if rows := j.rows.Load(); rows != nil {
		return rows, nil
	}
	j.rowsMu.Lock()
	defer j.rowsMu.Unlock()
	return j.committedLocked()
}

func (j *FirewallDB) committedLocked() (*firewallRows, error) {
	if rows := j.rows.Load(); rows != nil {
		return rows, nil
	}
	if j.rowsErr != nil {
		return nil, j.rowsErr
	}
	rows, err := loadFirewallRows(j.db)
	if err != nil {
		if errors.Is(err, firewall.ErrStateCorrupt) {
			j.rowsErr = err
		}
		return nil, err
	}
	j.rows.Store(rows)
	return rows, nil
}

// ReplaceFirewallState writes only the rows that differ from the last
// committed ones, with the new revision, in one transaction. The copy for
// older versions follows; the change stands even if that fails.
func (j *FirewallDB) ReplaceFirewallState(expectedRevision uint64, state firewall.FirewallState) (revision uint64, err error) {
	defer func() { recordFirewallWriteError(err) }()
	j.rowsMu.Lock()
	defer j.rowsMu.Unlock()
	next, err := j.replaceLocked(expectedRevision, state, nil, nil, false)
	if commit, ok := errors.AsType[*firewall.StateCommitError](err); ok {
		copies := j.copies
		copies.state = commit.Cause // only the writer owns the prior rows
		_ = j.setCopiesLocked(copies)
	}
	if err != nil {
		return 0, err
	}
	// The first rows also name the store for a clock saved before them.
	_ = j.copyLocked(expectedRevision == 0, true, false)
	return next.meta.Revision, nil
}

// replaceLocked commits the rows, and the clock if one is given.
func (j *FirewallDB) replaceLocked(expectedRevision uint64, state firewall.FirewallState, lease *firewall.LeaseCheckpoint, pending *FirewallSettled, fresh bool) (*firewallRows, error) {
	old, err := j.committedLocked()
	if errors.Is(err, firewall.ErrStateUninitialized) {
		old, err = &firewallRows{meta: firewallMeta{Store: rand.Text(), Lists: make([]firewallListMeta, len(firewallRowBuckets))}}, nil
	}
	if err != nil {
		return nil, err
	}
	if old.meta.Revision != expectedRevision {
		return nil, firewall.ErrStateConflict
	}
	if expectedRevision == math.MaxUint64 {
		return nil, fmt.Errorf("%w: revision exhausted", firewall.ErrStateConflict)
	}
	next := &firewallRows{meta: firewallMeta{
		Version: firewallRowsVersion, Store: old.meta.Store, Revision: expectedRevision + 1,
		Fresh: fresh,
		Lists: make([]firewallListMeta, len(firewallRowBuckets)), Pending: pending,
	}}
	var writes [len(firewallRowBuckets)]rowWrites
	err = errors.Join(
		diffList(old, next, &writes, 0, old.state.Blocked, state.Blocked, &next.state.Blocked, func(e *firewall.BlockedEntry) string { return e.IP }),
		diffList(old, next, &writes, 1, old.state.BlockedNet, state.BlockedNet, &next.state.BlockedNet, func(e *firewall.SubnetEntry) string { return e.CIDR }),
		diffList(old, next, &writes, 2, old.state.Allowed, state.Allowed, &next.state.Allowed, func(e *firewall.AllowedEntry) string { return e.IP }),
		diffList(old, next, &writes, 3, old.state.PortAllowed, state.PortAllowed, &next.state.PortAllowed, portRowIdentity),
	)
	if err != nil {
		return nil, err
	}
	committed, err := j.commitRowsLocked(old, next, writes[:], lease)
	if pending == nil && errors.Is(err, firewall.ErrStateCommitUncertain) {
		// Once we release rowsMu a rollback could have written even the
		// exact same rows. Only this read can identify our own commit.
		fault := &firewall.StateCommitError{Cause: err}
		seen, readErr := j.committedLocked()
		if readErr == nil && seen.meta.Revision == next.meta.Revision {
			fault.VisibleRevision, fault.Previous = seen.meta.Revision, old.detached()
		} else if readErr != nil && !errors.Is(readErr, firewall.ErrStateUninitialized) {
			fault.Cause = errors.Join(err, readErr)
		}
		return nil, fault
	}
	return committed, err
}

// A clock-only import and the end of an import change the record without
// changing the row revision. They use the same transaction and cache rules.
func (j *FirewallDB) commitRowsLocked(old, next *firewallRows, writes []rowWrites, lease *firewall.LeaseCheckpoint) (*firewallRows, error) {
	meta, err := next.meta.encode()
	if err != nil {
		return nil, err
	}
	var clock []byte
	if lease != nil {
		if _, clock, err = encodeRow(*lease); err != nil {
			return nil, err
		}
	}
	// bbolt can publish the new pages before the commit returns. Readers
	// wait for the outcome and reload from disk on any error or panic.
	j.rows.Store(nil)
	err = updateFirewallRows(j.db, next.count(), func(tx *bolt.Tx) error {
		base, readErr := readFirewallMeta(tx)
		if readErr != nil && !errors.Is(readErr, firewall.ErrStateUninitialized) {
			return readErr
		}
		if base.Revision != old.meta.Revision || base.SHA256 != old.meta.SHA256 {
			return firewall.ErrStateConflict
		}
		if p := next.meta.Pending; base.Revision == 0 && p != nil && !p.Imported && p.Recovered == nil {
			if markErr := markMissingFirewallRows(tx, p.StartedEmpty); markErr != nil {
				return markErr
			}
		}
		for i := range writes {
			if applyErr := writes[i].apply(tx, firewallRowBuckets[i]); applyErr != nil {
				return applyErr
			}
		}
		b, bucketErr := tx.CreateBucketIfNotExists(firewallMetaBucket)
		if bucketErr != nil {
			return bucketErr
		}
		if clock != nil {
			if putErr := b.Put(firewallLeaseKey, rowValue(firewallLeaseKey, clock)); putErr != nil {
				return putErr
			}
		}
		return b.Put(firewallMetaKey, meta)
	})
	if err != nil {
		return nil, err
	}
	j.rows.Store(next)
	return next, nil
}

// An undo needs an actual saved image, even on a fresh host. A damaged
// image proves nothing for any action. Mark only actions already open,
// atomically with the first empty rows, and leave the verdict until Apply.
func markMissingFirewallRows(tx *bolt.Tx, damaged bool) error {
	open, err := listedJournalRecords(tx, journalOpen)
	if err != nil {
		return err
	}
	for _, rec := range open {
		if damaged || rec.Request.UndoOf != "" {
			rec.RowsLost = true
			if err = putJournalRecord(tx, rec); err != nil {
				return err
			}
		}
	}
	return nil
}

type rowWrites struct {
	deletes []uint64
	keys    []uint64 // ascending, one per value
	values  [][]byte
}

func (w *rowWrites) apply(tx *bolt.Tx, bucket []byte) error {
	b, err := tx.CreateBucketIfNotExists(bucket)
	if err != nil {
		return err
	}
	for _, key := range w.deletes {
		if err := b.Delete(rowKey(key)); err != nil {
			return err
		}
		if firewallRowWritten != nil {
			firewallRowWritten(true)
		}
	}
	for i, key := range w.keys {
		if err := b.Put(rowKey(key), w.values[i]); err != nil {
			return err
		}
		if firewallRowWritten != nil {
			firewallRowWritten(false)
		}
	}
	return nil
}

type portIdentity struct {
	ip    string
	port  int
	proto string
}

func portRowIdentity(e *firewall.PortAllowEntry) portIdentity {
	return portIdentity{e.IP, e.Port, e.Proto}
}

// matchRows finds the longest prefix we can store under increasing existing
// keys. A middle insertion or a move can force the remaining rows to the end.
func matchRows[T, K comparable](saved, want []T, identity func(*T) K) []int {
	places := make([]int, 0, min(len(saved), len(want)))
	at := 0
	for n := range want {
		id := identity(&want[n])
		for at < len(saved) && identity(&saved[at]) != id {
			at++
		}
		if at == len(saved) {
			break
		}
		places = append(places, at)
		at++
	}
	if len(places) == len(saved) {
		return places // No gaps, so there is only one possible alignment.
	}

	// Match unchanged duplicates from the end. Even when the first match
	// is equal, an earlier duplicate may need it too.
	end := len(saved)
	for n := len(places) - 1; n >= 0; n-- {
		for k := end - 1; k > places[n]; k-- {
			if sameStoredRow(&saved[k], &want[n]) {
				places[n] = k
				break
			}
		}
		end = places[n]
	}

	// A changed duplicate can still occupy a key an earlier unchanged
	// row needs. Move unmatched rows as far right as their identities
	// permit, then take exact matches from the left. Each pass is linear.
	end = len(saved)
	for n := len(places) - 1; n >= 0; n-- {
		if end > places[n]+1 && !sameStoredRow(&saved[places[n]], &want[n]) {
			id := identity(&want[n])
			for k := end - 1; k > places[n]; k-- {
				if identity(&saved[k]) == id {
					places[n] = k
					break
				}
			}
		}
		end = places[n]
	}
	at = 0
	for n, place := range places {
		for at < place && !sameStoredRow(&saved[at], &want[n]) {
			at++
		}
		places[n] = at
		at++
	}
	return places
}

// diffList preserves nil slices and keeps the cache in the form a reopen returns.
func diffList[T, K comparable](old, next *firewallRows, writes *[len(firewallRowBuckets)]rowWrites, i int, saved, want []T, out *[]T, identity func(*T) K) error {
	meta := firewallListMeta{Rows: len(want), Next: max(old.meta.Lists[i].Next, 1), Nil: want == nil}
	savedKeys, w := old.keys[i], &writes[i]
	if len(want) != 0 && slices.Equal(saved, want) {
		*out, next.keys[i], next.meta.Lists[i] = saved, savedKeys, meta
		return nil
	}
	var rows []T
	if want != nil {
		rows = make([]T, len(want))
	}
	keys := make([]uint64, len(want))
	places := matchRows(saved, want, identity)
	at := 0
	for n := range want {
		if n < len(places) {
			place := places[n]
			w.deletes = append(w.deletes, savedKeys[at:place]...)
			at = place + 1
			keys[n] = savedKeys[place]
			if sameStoredRow(&saved[place], &want[n]) {
				rows[n] = saved[place]
				continue
			}
		} else {
			if meta.Next == math.MaxUint64 {
				return errors.New("firewall row sequence exhausted")
			}
			keys[n] = meta.Next
			meta.Next++
		}
		row, value, err := encodeRow(want[n])
		if err != nil {
			return err
		}
		rows[n] = row
		w.keys = append(w.keys, keys[n])
		w.values = append(w.values, rowValue(rowKey(keys[n]), value))
	}
	w.deletes = append(w.deletes, savedKeys[at:]...)
	*out, next.keys[i], next.meta.Lists[i] = rows, keys, meta
	return nil
}

// encodeRow checks the round trip. JSON can silently replace invalid text,
// round time offsets or omit a zero instant with a nonzero offset.
func encodeRow[T comparable](row T) (read T, value []byte, err error) {
	if value, err = json.Marshal(row); err != nil {
		return read, nil, fmt.Errorf("encoding firewall row: %w", err)
	}
	read, err = decodeFirewallRow[T](value)
	if err == nil && !sameStoredRow(&row, &read) {
		return read, nil, errors.New("firewall row cannot be encoded losslessly")
	}
	return read, value, err
}

func sameStoredRow[T comparable](a, b *T) bool {
	return *a == *b || sameStoredFields(reflect.ValueOf(a).Elem(), reflect.ValueOf(b).Elem())
}

// Only the instant and UTC offset of a time survive in storage. Location
// names, pointers and monotonic readings may differ after decoding.
func sameStoredFields(a, b reflect.Value) bool {
	if a.Type() == reflect.TypeFor[time.Time]() {
		// Taking the address avoids boxing a copy of every timestamp.
		left, right := a.Addr().Interface().(*time.Time), b.Addr().Interface().(*time.Time)
		_, leftOffset := left.Zone()
		_, rightOffset := right.Zone()
		return leftOffset == rightOffset && left.Equal(*right)
	}
	if a.Kind() != reflect.Struct {
		return a.Equal(b)
	}
	for i := range a.NumField() {
		if !sameStoredFields(a.Field(i), b.Field(i)) {
			return false
		}
	}
	return true
}

func rowKey(seq uint64) []byte { return binary.BigEndian.AppendUint64(nil, seq) }

// rowValue puts a checksum of the key and the content before the content.
func rowValue(key, content []byte) []byte {
	sum := sha256.Sum256(append(bytes.Clone(key), content...))
	return append(sum[:], content...)
}

func rowContent(key, value []byte) ([]byte, error) {
	if len(value) <= sha256.Size {
		return nil, fmt.Errorf("%w: short row", firewall.ErrStateCorrupt)
	}
	content := value[sha256.Size:]
	if !bytes.Equal(rowValue(key, content), value) {
		return nil, fmt.Errorf("%w: changed row", firewall.ErrStateCorrupt)
	}
	return content, nil
}

// Different collections can have the same key. A misplaced value can pass
// the checksum while JSON silently drops fields of the other row type.
func readStoredRow[T any](key, value []byte) (T, error) {
	var zero T
	content, err := rowContent(key, value)
	if err != nil {
		return zero, err
	}
	row, err := decodeFirewallRow[T](content)
	if err != nil {
		return zero, err
	}
	if encoded, err := json.Marshal(row); err != nil || !bytes.Equal(encoded, content) {
		return zero, fmt.Errorf("%w: unexpected row format", firewall.ErrStateCorrupt)
	}
	return row, nil
}

func (m firewallMeta) sum() (string, error) {
	m.SHA256 = ""
	raw, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func (m *firewallMeta) encode() ([]byte, error) {
	sum, err := m.sum()
	if err != nil {
		return nil, err
	}
	m.SHA256 = sum
	return json.Marshal(m)
}

func hasFirewallRowBuckets(tx *bolt.Tx) bool {
	for _, name := range firewallRowBuckets {
		if tx.Bucket(name) != nil {
			return true
		}
	}
	return false
}

func readFirewallMeta(tx *bolt.Tx) (firewallMeta, error) {
	var meta firewallMeta
	raw, err := firewallMetaRecord(tx)
	if err != nil {
		return meta, err
	}
	if raw == nil {
		if hasFirewallRowBuckets(tx) {
			return meta, fmt.Errorf("%w: rows without a record", firewall.ErrStateCorrupt)
		}
		return meta, firewall.ErrStateUninitialized
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return meta, fmt.Errorf("%w: record: %v", firewall.ErrStateCorrupt, err)
	}
	// Compare the entire record. JSON decoding alone ignores unknown
	// fields and case changes in names, even with a matching checksum.
	if encoded, err := meta.encode(); err != nil || !bytes.Equal(encoded, raw) {
		return meta, fmt.Errorf("%w: changed record", firewall.ErrStateCorrupt)
	}
	if meta.Store == "" || meta.Revision == 0 || len(meta.Lists) != len(firewallRowBuckets) {
		return meta, fmt.Errorf("%w: incomplete record", firewall.ErrStateCorrupt)
	}
	for i, list := range meta.Lists {
		if list.Next == 0 || list.Rows < 0 || list.Nil && list.Rows != 0 {
			return meta, fmt.Errorf("%w: invalid collection metadata", firewall.ErrStateCorrupt)
		}
		if tx.Bucket(firewallRowBuckets[i]) == nil {
			return meta, fmt.Errorf("%w: missing %s", firewall.ErrStateCorrupt, firewallRowBuckets[i])
		}
	}
	return meta, nil
}

func viewFirewallState(db *bolt.DB, fn func(*bolt.Tx) error) (err error) {
	// A page the disk cannot return faults in the mapped file.
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("reading firewall state: %v", p)
		}
	}()
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	return db.View(fn)
}

func loadFirewallRows(db *bolt.DB) (rows *firewallRows, err error) {
	err = viewFirewallState(db, func(tx *bolt.Tx) error {
		meta, metaErr := readFirewallMeta(tx)
		if metaErr != nil {
			return metaErr
		}
		rows = &firewallRows{meta: meta}
		return errors.Join(
			loadList(tx, rows, 0, &rows.state.Blocked),
			loadList(tx, rows, 1, &rows.state.BlockedNet),
			loadList(tx, rows, 2, &rows.state.Allowed),
			loadList(tx, rows, 3, &rows.state.PortAllowed),
		)
	})
	if err != nil {
		return nil, err
	}
	return rows, nil
}

func loadList[T any](tx *bolt.Tx, rows *firewallRows, i int, out *[]T) error {
	name, meta := firewallRowBuckets[i], rows.meta.Lists[i]
	b := tx.Bucket(name)
	if !meta.Nil {
		*out = []T{}
	}
	rows.keys[i] = []uint64{}
	err := b.ForEach(func(k, v []byte) error {
		if v == nil || len(k) != 8 {
			return fmt.Errorf("%w: unexpected row in %s", firewall.ErrStateCorrupt, name)
		}
		seq := binary.BigEndian.Uint64(k)
		if seq == 0 || seq >= meta.Next {
			return fmt.Errorf("%w: invalid sequence in %s", firewall.ErrStateCorrupt, name)
		}
		row, err := readStoredRow[T](k, v)
		if err != nil {
			return err
		}
		*out = append(*out, row)
		rows.keys[i] = append(rows.keys[i], seq)
		return nil
	})
	if err != nil {
		return err
	}
	if len(*out) != meta.Rows {
		return fmt.Errorf("%w: %d rows in %s, %d recorded", firewall.ErrStateCorrupt, len(*out), name, meta.Rows)
	}
	return nil
}

// ReadLeaseCheckpoint returns the saved firewall clock, nil if there is none.
func (j *FirewallDB) ReadLeaseCheckpoint() (*firewall.LeaseCheckpoint, error) {
	var ck *firewall.LeaseCheckpoint
	err := viewFirewallState(j.db, func(tx *bolt.Tx) error {
		value, err := firewallClockRecord(tx)
		if err != nil || value == nil {
			return err
		}
		saved, err := readStoredRow[firewall.LeaseCheckpoint](firewallLeaseKey, value)
		if err != nil {
			return err
		}
		if !saved.Valid() {
			return fmt.Errorf("%w: invalid lease checkpoint", firewall.ErrStateCorrupt)
		}
		ck = &saved
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ck, nil
}

// SaveLeaseCheckpoint replaces the saved clock. The rows keep their revision.
func (j *FirewallDB) SaveLeaseCheckpoint(ck firewall.LeaseCheckpoint) error {
	if !ck.Valid() {
		return errors.New("invalid lease checkpoint")
	}
	_, content, err := encodeRow(ck)
	if err != nil {
		return err
	}
	j.rowsMu.Lock()
	defer j.rowsMu.Unlock()
	err = updateFirewallRows(j.db, 0, func(tx *bolt.Tx) error {
		if _, recordErr := firewallClockRecord(tx); recordErr != nil {
			return recordErr
		}
		b, bucketErr := tx.CreateBucketIfNotExists(firewallMetaBucket)
		if bucketErr != nil {
			return bucketErr
		}
		return b.Put(firewallLeaseKey, rowValue(firewallLeaseKey, content))
	})
	if err != nil {
		// It may be on disk all the same.
		copies := j.copies
		copies.lease = err
		_ = j.setCopiesLocked(copies)
		return err
	}
	_ = j.copyLocked(true, false, false)
	return nil
}

// A newer format can change the journal layout. Refuse it before checking
// the journal for damage. Row and clock errors belong to their readers.
func checkFirewallFormat(tx *bolt.Tx) error {
	if _, err := firewallMetaRecord(tx); errors.Is(err, firewall.ErrStateUnsupported) {
		return err
	}
	return nil
}

func firewallMetaRecord(tx *bolt.Tx) ([]byte, error) {
	b := tx.Bucket(firewallMetaBucket)
	if b == nil {
		return nil, nil
	}
	// A newer format may change everything except the version.
	raw := b.Get(firewallMetaKey)
	if raw != nil {
		return raw, checkFirewallVersion(raw, firewallRowsVersion)
	}
	if b.Bucket(firewallMetaKey) != nil {
		return nil, fmt.Errorf("%w: nested metadata record", firewall.ErrStateCorrupt)
	}
	return nil, nil
}

func firewallClockRecord(tx *bolt.Tx) ([]byte, error) {
	// The clock and rows can be recovered independently. Only a newer
	// format makes the row header decisive for the clock too.
	if err := checkFirewallFormat(tx); err != nil {
		return nil, err
	}
	b := tx.Bucket(firewallMetaBucket)
	if b == nil {
		return nil, nil
	}
	if value := b.Get(firewallLeaseKey); value != nil {
		return value, nil
	}
	// A damaged key or a nested bucket must not look like a missing clock.
	return nil, b.ForEach(func(key, _ []byte) error {
		if !bytes.Equal(key, firewallMetaKey) {
			return fmt.Errorf("%w: unexpected clock entry", firewall.ErrStateCorrupt)
		}
		return nil
	})
}
