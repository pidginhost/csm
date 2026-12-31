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
	"reflect"
	"runtime/debug"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/firewall"
	bolt "go.etcd.io/bbolt"
)

var _ firewall.StateStore = (*FirewallDB)(nil)

const firewallRowsVersion = 1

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
	SHA256   string             `json:"sha256"` // of this record without it
}

type firewallListMeta struct {
	Rows int    `json:"rows"`
	Next uint64 `json:"next"` // first unused key
	Nil  bool   `json:"nil,omitempty"`
}

// firewallRows is one committed revision. It is never changed: a commit
// publishes another one. The file lock keeps every other writer out.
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
	return firewall.FirewallState{
		Blocked:     slices.Clone(rows.state.Blocked),
		BlockedNet:  slices.Clone(rows.state.BlockedNet),
		Allowed:     slices.Clone(rows.state.Allowed),
		PortAllowed: slices.Clone(rows.state.PortAllowed),
	}, rows.meta.Revision, nil
}

// FirewallRevision is the revision ReadFirewallState would return.
func (j *FirewallDB) FirewallRevision() (uint64, error) {
	rows, err := j.committed()
	if err != nil {
		return 0, err
	}
	return rows.meta.Revision, nil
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
	rows, err := loadFirewallRows(j.db)
	if err != nil {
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
	next, err := j.replaceLocked(expectedRevision, state, nil)
	if errors.Is(err, firewall.ErrStateCommitUncertain) {
		copies := j.copies
		copies.state = err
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
func (j *FirewallDB) replaceLocked(expectedRevision uint64, state firewall.FirewallState, lease *firewall.LeaseCheckpoint) (*firewallRows, error) {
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
	next := &firewallRows{meta: firewallMeta{
		Version: firewallRowsVersion, Store: old.meta.Store, Revision: expectedRevision + 1,
		Lists: make([]firewallListMeta, len(firewallRowBuckets)),
	}}
	var writes [len(firewallRowBuckets)]rowWrites
	err = errors.Join(
		diffList(old, next, &writes, 0, old.state.Blocked, state.Blocked, &next.state.Blocked, func(e *firewall.BlockedEntry) string { return e.IP }),
		diffList(old, next, &writes, 1, old.state.BlockedNet, state.BlockedNet, &next.state.BlockedNet, func(e *firewall.SubnetEntry) string { return e.CIDR }),
		diffList(old, next, &writes, 2, old.state.Allowed, state.Allowed, &next.state.Allowed, func(e *firewall.AllowedEntry) string { return e.IP }),
		diffList(old, next, &writes, 3, old.state.PortAllowed, state.PortAllowed, &next.state.PortAllowed, func(e *firewall.PortAllowEntry) string { return portAllowKey(e.IP, e.Port, e.Proto) }),
	)
	if err != nil {
		return nil, err
	}
	if next.meta.SHA256, err = next.meta.sum(); err != nil {
		return nil, err
	}
	meta, err := json.Marshal(next.meta)
	if err != nil {
		return nil, err
	}
	var clock []byte
	if lease != nil {
		if _, clock, err = encodeRow(*lease); err != nil {
			return nil, err
		}
	}
	// Unless the commit is acknowledged, the file decides what is saved.
	committed := false
	defer func() {
		if !committed {
			j.rows.Store(nil)
		}
	}()
	err = updateFirewallRows(j.db, next.count(), func(tx *bolt.Tx) error {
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
	committed = true
	j.rows.Store(next)
	return next, nil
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

// diffList finds what turns the saved list i into want. Keys ascend in list
// order, so a row can be kept, overwritten, deleted or added at the end; one
// added elsewhere moves the rows after it to the end as well.
func diffList[T comparable](old, next *firewallRows, writes *[len(firewallRowBuckets)]rowWrites, i int, saved, want []T, out *[]T, identity func(*T) string) error {
	meta := firewallListMeta{Rows: len(want), Next: max(old.meta.Lists[i].Next, 1), Nil: want == nil}
	savedKeys, w := old.keys[i], &writes[i]
	var rows []T
	if want != nil {
		rows = make([]T, 0, len(want))
	}
	keys := make([]uint64, 0, len(want))
	var places map[string][]int
	at := 0 // saved rows before it are settled
	for n := range want {
		if at < len(saved) && want[n] == saved[at] {
			rows, keys = append(rows, saved[at]), append(keys, savedKeys[at])
			at++
			continue
		}
		row, value, err := encodeRow(want[n])
		if err != nil {
			return err
		}
		id, place := identity(&want[n]), len(saved)
		if at < len(saved) && identity(&saved[at]) == id {
			place = at
		} else if at < len(saved) {
			if places == nil {
				places = make(map[string][]int, len(saved)-at)
				for k := at; k < len(saved); k++ {
					places[identity(&saved[k])] = append(places[identity(&saved[k])], k)
				}
			}
			found := places[id]
			if k, _ := slices.BinarySearch(found, at); k < len(found) {
				place = found[k]
			}
		}
		w.deletes = append(w.deletes, savedKeys[at:place]...)
		if at = place; at == len(saved) {
			rows, keys = append(rows, row), append(keys, meta.Next)
			w.keys, w.values = append(w.keys, meta.Next), append(w.values, rowValue(rowKey(meta.Next), value))
			meta.Next++
			continue
		}
		// Times can differ in memory and still be stored alike.
		if _, before, err := encodeRow(saved[at]); err == nil && bytes.Equal(before, value) {
			row = saved[at]
		} else {
			w.keys, w.values = append(w.keys, savedKeys[at]), append(w.values, rowValue(rowKey(savedKeys[at]), value))
		}
		rows, keys = append(rows, row), append(keys, savedKeys[at])
		at++
	}
	w.deletes = append(w.deletes, savedKeys[at:]...)
	*out, next.keys[i], next.meta.Lists[i] = rows, keys, meta
	return nil
}

// encodeRow returns the stored form of a row and the row as it will be read.
func encodeRow[T any](row T) (read T, value []byte, err error) {
	if !lossless(reflect.ValueOf(row)) {
		return read, nil, errors.New("firewall row cannot be encoded losslessly")
	}
	if value, err = json.Marshal(row); err != nil {
		return read, nil, fmt.Errorf("encoding firewall row: %w", err)
	}
	read, err = decodeFirewallRow[T](value)
	return read, value, err
}

// encoding/json replaces invalid UTF-8 and rounds time offsets to minutes.
// Refuse either loss before a save can report altered rows as stored.
func lossless(v reflect.Value) bool {
	if at, ok := v.Interface().(time.Time); ok {
		_, offset := at.Zone()
		return offset%60 == 0
	}
	switch v.Kind() {
	case reflect.String:
		return utf8.ValidString(v.String())
	case reflect.Struct:
		for i := range v.NumField() {
			if !lossless(v.Field(i)) {
				return false
			}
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

func (m firewallMeta) sum() (string, error) {
	m.SHA256 = ""
	raw, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// readFirewallMeta checks the format before anything else: a newer one may
// change every other field.
func readFirewallMeta(tx *bolt.Tx) (firewallMeta, error) {
	var meta firewallMeta
	var raw []byte
	if b := tx.Bucket(firewallMetaBucket); b != nil {
		raw = b.Get(firewallMetaKey)
	}
	if raw == nil {
		for _, name := range firewallRowBuckets {
			if tx.Bucket(name) != nil {
				return meta, fmt.Errorf("%w: rows without a record", firewall.ErrStateCorrupt)
			}
		}
		return meta, firewall.ErrStateUninitialized
	}
	if err := checkFirewallVersion(raw, firewallRowsVersion); err != nil {
		return meta, err
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return meta, fmt.Errorf("%w: record: %v", firewall.ErrStateCorrupt, err)
	}
	if sum, err := meta.sum(); err != nil || sum != meta.SHA256 {
		return meta, fmt.Errorf("%w: changed record", firewall.ErrStateCorrupt)
	}
	if meta.Store == "" || meta.Revision == 0 || len(meta.Lists) != len(firewallRowBuckets) {
		return meta, fmt.Errorf("%w: incomplete record", firewall.ErrStateCorrupt)
	}
	return meta, nil
}

func loadFirewallRows(db *bolt.DB) (rows *firewallRows, err error) {
	// A page the disk cannot return faults in the mapped file.
	defer func() {
		if p := recover(); p != nil {
			rows, err = nil, fmt.Errorf("reading firewall rows: %v", p)
		}
	}()
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	err = db.View(func(tx *bolt.Tx) error {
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
	if b == nil {
		return fmt.Errorf("%w: missing %s", firewall.ErrStateCorrupt, name)
	}
	if !meta.Nil {
		*out = []T{}
	}
	rows.keys[i] = []uint64{}
	err := b.ForEach(func(k, v []byte) error {
		if v == nil || len(k) != 8 || binary.BigEndian.Uint64(k) >= meta.Next {
			return fmt.Errorf("%w: unexpected row in %s", firewall.ErrStateCorrupt, name)
		}
		content, err := rowContent(k, v)
		if err != nil {
			return err
		}
		row, err := decodeFirewallRow[T](content)
		if err != nil {
			return err
		}
		*out = append(*out, row)
		rows.keys[i] = append(rows.keys[i], binary.BigEndian.Uint64(k))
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
	err := j.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(firewallMetaBucket)
		if b == nil || b.Get(firewallLeaseKey) == nil {
			return nil
		}
		content, err := rowContent(firewallLeaseKey, b.Get(firewallLeaseKey))
		if err != nil {
			return err
		}
		saved, err := decodeFirewallRow[firewall.LeaseCheckpoint](content)
		if err != nil {
			return err
		}
		ck = &saved
		return nil
	})
	return ck, err
}

// SaveLeaseCheckpoint replaces the saved clock. The rows keep their revision.
func (j *FirewallDB) SaveLeaseCheckpoint(ck firewall.LeaseCheckpoint) error {
	_, content, err := encodeRow(ck)
	if err != nil {
		return err
	}
	j.rowsMu.Lock()
	defer j.rowsMu.Unlock()
	err = boltUpdate(j.db, func(tx *bolt.Tx) error {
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

// checkFirewallFormat refuses a newer database, and only that.
func checkFirewallFormat(tx *bolt.Tx) error {
	if _, err := readFirewallMeta(tx); errors.Is(err, firewall.ErrStateUnsupported) {
		return err
	}
	return nil
}
