package attackdb

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/store"
)

const (
	recordsFile    = "records.json"
	eventsFile     = "events.jsonl"
	maxEventsBytes = 10 * 1024 * 1024 // 10 MB
)

// load reads IP records from the bbolt store (if available) or from
// the flat-file records.json.
func (db *DB) load() {
	if sdb := store.Global(); sdb != nil {
		storeRecords := sdb.LoadAllIPRecords()
		db.mu.Lock()
		defer db.mu.Unlock()
		if db.records == nil {
			db.records = make(map[string]*IPRecord, len(storeRecords))
		}
		for ip, sr := range storeRecords {
			rec := fromStoreIPRecord(sr)
			changed, emptied := normalizeLoadedRecord(rec)
			if emptied {
				db.markDeletedLocked(ip)
				continue
			}
			if changed || sr.NeedsRewrite {
				db.markDirtyLocked(ip)
			}
			db.records[ip] = rec
		}
		db.recountMailOnlyLocked()
		return
	}

	// No configured directory means there is nowhere to persist to. Joining
	// an empty dbPath yields a relative path, which would read and write
	// state in whatever directory the process was started from.
	if db.dbPath == "" {
		return
	}

	// Fallback: flat-file records.json.
	path := filepath.Join(db.dbPath, recordsFile)
	// #nosec G304 -- filepath.Join under operator-configured db.dbPath.
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var storedRecords map[string]*store.IPRecord
	if err := json.Unmarshal(data, &storedRecords); err != nil {
		fmt.Fprintf(os.Stderr, "attackdb: error loading %s: %v\n", path, err)
		return
	}
	db.mu.Lock()
	records := make(map[string]*IPRecord, len(storedRecords))
	for ip, sr := range storedRecords {
		rec := fromStoreIPRecord(sr)
		changed, emptied := normalizeLoadedRecord(rec)
		if emptied {
			db.markDeletedLocked(ip)
			continue
		}
		if changed || sr.NeedsRewrite {
			db.markDirtyLocked(ip)
		}
		records[ip] = rec
	}
	db.records = records
	db.recountMailOnlyLocked()
	db.mu.Unlock()
}

func fromStoreIPRecord(sr *store.IPRecord) *IPRecord {
	rec := &IPRecord{
		IP:                  sr.IP,
		FirstSeen:           sr.FirstSeen,
		LastSeen:            sr.LastSeen,
		EventCount:          sr.EventCount,
		ThreatScore:         sr.ThreatScore,
		AutoBlocked:         sr.AutoBlocked,
		AttackCounts:        make(map[AttackType]int, len(sr.AttackCounts)),
		Accounts:            maps.Clone(sr.Accounts),
		AuthSuccessAccounts: maps.Clone(sr.AuthSuccessAccounts),
		wafObservations:     maps.Clone(sr.WAFObservations),
	}
	for k, v := range sr.AttackCounts {
		rec.AttackCounts[AttackType(k)] = v
	}
	if sr.Mail != nil {
		m := *sr.Mail
		rec.Mail = &m
	}
	return rec
}

// textDerivedAttackTypes are attack types no producer counts against a
// structured source address. Earlier builds counted them against addresses
// read from message text (connection destinations, process names, file
// paths), so stored counts of them prove nothing about an attacker.
var textDerivedAttackTypes = []AttackType{AttackC2, AttackWebshell, AttackPhishing, AttackSPAM, AttackCPanelLogin}

// normalizeLoadedRecord repairs a stored record in place. It reports whether
// the record changed, and whether nothing but text-derived events was left
// in it, so the caller drops the record.
func normalizeLoadedRecord(rec *IPRecord) (changed, emptied bool) {
	// Empty maps are an in-memory invariant; bbolt omits them, so nil-to-empty
	// alone should not dirty every account-free record on each startup.
	if rec.AttackCounts == nil {
		rec.AttackCounts = make(map[AttackType]int)
	}
	if rec.Accounts == nil {
		rec.Accounts = make(map[string]int)
	}
	dropped := 0
	for _, t := range textDerivedAttackTypes {
		if n := rec.AttackCounts[t]; n > 0 {
			dropped += n
			delete(rec.AttackCounts, t)
		}
	}
	if dropped > 0 {
		rec.EventCount = max(0, rec.EventCount-dropped)
		changed = true
		if rec.EventCount == 0 && rec.Mail == nil {
			return true, true
		}
	}
	score := ComputeScore(rec)
	if rec.ThreatScore != score {
		rec.ThreatScore = score
		changed = true
	}
	return changed, false
}

// saveRecords writes records to the bbolt store (if available) or to
// the flat-file records.json.
func (db *DB) saveRecords() {
	if sdb := store.Global(); sdb != nil {
		// Incremental: only records changed since the last flush are
		// re-serialized. On a host tracking tens of thousands of IPs the old
		// full rewrite cost seconds of CPU on every 30s flush and on shutdown.
		// Snapshot and clear the dirty set under the lock so concurrent
		// mutations land in the fresh set for the next flush; a write that
		// fails is re-marked dirty below so it retries.
		db.mu.Lock()
		dirty := db.dirtyIPs
		db.dirtyIPs = make(map[string]struct{})
		records := make([]store.IPRecord, 0, len(dirty))
		for ip := range dirty {
			rec, ok := db.records[ip]
			if !ok {
				continue // removed since marked; deletedIPs carries the removal
			}
			records = append(records, toStoreIPRecord(rec))
		}
		var deleted []string
		for ip := range db.deletedIPs {
			deleted = append(deleted, ip)
		}
		batch := db.detachRecordsLocked()
		db.mu.Unlock()
		defer batch.finish(db)

		if len(records) == 0 && len(deleted) == 0 {
			return
		}
		save := db.saveRecord
		if save == nil {
			save = (*store.IPRecordTx).Save
		}
		remove := db.deleteRecord
		if remove == nil {
			remove = (*store.IPRecordTx).Delete
		}
		update := db.updateRecords
		if update == nil {
			update = (*store.DB).UpdateIPRecords
		}
		// One transaction for the whole flush: a sync per record made a large
		// flush take minutes on a slow disk. A record the store refuses fails
		// alone; the rest are written when the transaction commits.
		var saved, removed, failed, failedDeletes []string
		refused := make(map[string]error)
		batch.beginTransaction()
		err := update(sdb, func(w *store.IPRecordTx) error {
			for _, sr := range records {
				batch.begin(sr.IP)
				if err := save(w, sr); err != nil {
					refused[sr.IP] = err
					batch.result(sr.IP, err)
					fmt.Fprintf(os.Stderr, "attackdb: store save %s: %v\n", sr.IP, err)
					failed = append(failed, sr.IP)
					continue
				}
				batch.staged()
				saved = append(saved, sr.IP)
			}
			for _, ip := range deleted {
				batch.begin(ip)
				if err := remove(w, ip); err != nil {
					refused[ip] = err
					batch.result(ip, err)
					fmt.Fprintf(os.Stderr, "attackdb: store delete %s: %v\n", ip, err)
					failedDeletes = append(failedDeletes, ip)
					continue
				}
				batch.staged()
				removed = append(removed, ip)
			}
			return nil
		})
		batch.endTransaction()
		if err != nil {
			// Nothing was written, whether or not the transaction got as
			// far as the records: every one of them retries.
			fmt.Fprintf(os.Stderr, "attackdb: store commit: %v\n", err)
			saved, removed, failed = nil, nil, failed[:0]
			for _, sr := range records {
				failed = append(failed, sr.IP)
			}
			failedDeletes = deleted
			for _, ip := range append(failed, deleted...) {
				batch.result(ip, err)
			}
		}
		for _, ip := range append(saved, removed...) {
			// A save and delete share one queue key. Either refusal must
			// remain visible even if the other operation committed.
			batch.result(ip, refused[ip])
		}
		if len(removed) > 0 {
			db.mu.Lock()
			for _, ip := range removed {
				delete(db.deletedIPs, ip)
			}
			db.mu.Unlock()
		}
		if len(failedDeletes) > 0 {
			db.mu.Lock()
			db.dirty = true
			db.mu.Unlock()
		}
		if len(failed) > 0 {
			db.mu.Lock()
			for _, ip := range failed {
				db.markDirtyLocked(ip)
			}
			db.mu.Unlock()
		}
		return
	}

	// No configured directory means there is nowhere to persist to. Joining
	// an empty dbPath yields a relative path, which would read and write
	// state in whatever directory the process was started from.
	if db.dbPath == "" {
		return
	}

	// Fallback: flat-file records.json. The whole records map is rewritten
	// each flush, so removals are reflected by absence and deletedIPs is
	// redundant here -- but it must still be drained or it grows for the
	// process lifetime on a host with no bbolt store. Snapshot under the same
	// lock as the marshal and swap dirtyIPs before disk I/O, so mutations
	// during the write land in a fresh set. Failed writes requeue the snapshot.
	db.mu.Lock()
	// Use the same private fields as bbolt without exposing log positions
	// on the public IPRecord or copying its count maps under the lock.
	type diskRecord struct {
		*IPRecord
		WAFObservations map[string]time.Time `json:"waf_observations,omitempty"`
	}
	records := make(map[string]diskRecord, len(db.records))
	for ip, rec := range db.records {
		records[ip] = diskRecord{rec, rec.wafObservations}
	}
	data, err := json.Marshal(records)
	var drained []string
	for ip := range db.deletedIPs {
		drained = append(drained, ip)
	}
	flushedDirty := db.dirtyIPs
	db.dirtyIPs = make(map[string]struct{})
	batch := db.detachRecordsLocked()
	db.mu.Unlock()
	defer batch.finish(db)

	if err != nil {
		batch.resultAll(err)
		fmt.Fprintf(os.Stderr, "attackdb: error marshaling records: %v\n", err)
		db.requeueDirty(flushedDirty, len(drained) > 0)
		return
	}

	path := filepath.Join(db.dbPath, recordsFile)
	write := db.writeRecords
	if write == nil {
		write = writeRecordFile
	}
	batch.beginAll()
	err = write(path, data)
	batch.resultAll(err)
	if err != nil {
		fmt.Fprintf(os.Stderr, "attackdb: %v\n", err)
		db.requeueDirty(flushedDirty, len(drained) > 0)
		return
	}
	db.mu.Lock()
	for _, ip := range drained {
		delete(db.deletedIPs, ip)
	}
	db.mu.Unlock()
}

func (db *DB) requeueDirty(dirty map[string]struct{}, hasPendingDelete bool) {
	if len(dirty) == 0 && !hasPendingDelete {
		return
	}
	db.mu.Lock()
	if hasPendingDelete {
		db.dirty = true
	}
	for ip := range dirty {
		db.markDirtyLocked(ip)
	}
	db.mu.Unlock()
}

// toStoreIPRecord projects an in-memory record into the store's persistence
// shape, copying the count maps so the store never aliases live maps.
func toStoreIPRecord(rec *IPRecord) store.IPRecord {
	sr := store.IPRecord{
		IP:                  rec.IP,
		FirstSeen:           rec.FirstSeen,
		LastSeen:            rec.LastSeen,
		EventCount:          rec.EventCount,
		ThreatScore:         rec.ThreatScore,
		AutoBlocked:         rec.AutoBlocked,
		AttackCounts:        make(map[string]int, len(rec.AttackCounts)),
		Accounts:            make(map[string]int, len(rec.Accounts)),
		AuthSuccessAccounts: maps.Clone(rec.AuthSuccessAccounts),
		WAFObservations:     maps.Clone(rec.wafObservations),
	}
	for k, v := range rec.AttackCounts {
		sr.AttackCounts[string(k)] = v
	}
	for k, v := range rec.Accounts {
		sr.Accounts[k] = v
	}
	if rec.Mail != nil {
		m := *rec.Mail
		sr.Mail = &m
	}
	return sr
}

// eventsPerTransaction bounds how long one write holds up other store writers.
const eventsPerTransaction = 1000

// appendEvents writes events to the bbolt store (if available) or appends
// to the JSONL file, rotating if needed.
func (db *DB) appendEvents(events []Event, batch *eventBatch) {
	defer batch.finish()
	if sdb := store.Global(); sdb != nil {
		written := 0
		for chunk := range slices.Chunk(events, eventsPerTransaction) {
			rows := make([]store.AttackEvent, len(chunk))
			for i, ev := range chunk {
				ts := ev.Timestamp
				if ts.IsZero() {
					ts = time.Now()
				}
				rows[i] = store.AttackEvent{
					Timestamp:  ts,
					IP:         ev.IP,
					AttackType: string(ev.AttackType),
					CheckName:  ev.CheckName,
					Severity:   ev.Severity,
					Account:    ev.Account,
					Message:    ev.Message,
				}
			}
			batch.beginWrite(len(rows))
			refused, err := sdb.RecordAttackEvents(rows, written)
			written += len(rows)
			if err != nil {
				batch.advance(0, len(rows))
				fmt.Fprintf(os.Stderr, "attackdb: store %d events: %v\n", len(rows), err)
				continue
			}
			batch.advance(len(rows)-len(refused), len(refused))
			for _, err := range refused {
				fmt.Fprintf(os.Stderr, "attackdb: store event: %v\n", err)
			}
		}
		return
	}

	// No configured directory means there is nowhere to persist to. Joining
	// an empty dbPath yields a relative path, which would read and write
	// state in whatever directory the process was started from.
	if db.dbPath == "" {
		batch.discardRemaining()
		return
	}

	// Fallback: flat-file JSONL.
	path := filepath.Join(db.dbPath, eventsFile)

	// Check file size and rotate if needed
	if info, err := os.Stat(path); err == nil && info.Size() > maxEventsBytes {
		rotateEventsFile(path)
	}

	open := db.openEvents
	if open == nil {
		open = openEventsFile
	}
	f, err := open(path)
	if err != nil {
		batch.discardRemaining()
		fmt.Fprintf(os.Stderr, "attackdb: error opening %s: %v\n", path, err)
		return
	}
	defer func() {
		returned := false
		defer func() {
			if !returned {
				batch.uncertainOutcome()
			}
		}()
		err := f.Close()
		returned = true
		if err != nil {
			batch.uncertainOutcome()
		}
	}()

	// Settle buffered and unencoded work before file cleanup, which may block.
	// Only complete records offered to an interrupted write remain uncertain.
	defer batch.settleInterrupted()
	w := bufio.NewWriter(eventWriter{writer: f, batch: batch})
	output := &eventEncoderWriter{writer: w}
	enc := json.NewEncoder(output)
	for _, ev := range events {
		output.called = false
		if err := enc.Encode(ev); err != nil && !output.called {
			batch.advance(0, 1)
		}
	}
	_ = w.Flush()
	batch.discardRemaining()
}

// rotateEventsFile keeps the newest half of the file.
func rotateEventsFile(path string) {
	// #nosec G304 -- path is filepath.Join under operator-configured db.dbPath.
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	// Find the midpoint newline
	mid := len(data) / 2
	for mid < len(data) {
		if data[mid] == '\n' {
			mid++
			break
		}
		mid++
	}
	if mid >= len(data) {
		return
	}

	tmpPath := path + ".tmp"
	// #nosec G703 -- path is db.path, derived from the operator-configured
	// statePath at DB open time (see Open / NewDB).
	if err := os.WriteFile(tmpPath, data[mid:], 0600); err != nil {
		return
	}
	_ = os.Rename(tmpPath, path)
}

// QueryEvents reads events for a specific IP from the bbolt store (if
// available) or from the JSONL file. Returns the most recent `limit`
// events in reverse chronological order.
func (db *DB) QueryEvents(ip string, limit int) []Event {
	if sdb := store.Global(); sdb != nil {
		storeEvents := sdb.QueryAttackEvents(ip, limit)
		result := make([]Event, len(storeEvents))
		for i, se := range storeEvents {
			result[i] = Event{
				Timestamp:  se.Timestamp,
				IP:         se.IP,
				AttackType: AttackType(se.AttackType),
				CheckName:  se.CheckName,
				Severity:   se.Severity,
				Account:    se.Account,
				Message:    se.Message,
			}
		}
		return result
	}

	// See the note in saveRecords: an empty dbPath would resolve to a
	// relative path and read an unrelated file from the working directory.
	if db.dbPath == "" {
		return nil
	}

	// Fallback: flat-file JSONL.
	path := filepath.Join(db.dbPath, eventsFile)
	// #nosec G304 -- filepath.Join under operator-configured db.dbPath.
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	var all []Event
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	for scanner.Scan() {
		var ev Event
		if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil {
			continue
		}
		if ev.IP == ip {
			all = append(all, ev)
		}
	}

	// Return most recent first
	if len(all) > limit && limit > 0 {
		all = all[len(all)-limit:]
	}
	// Reverse
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	return all
}

func openEventsFile(path string) (io.WriteCloser, error) {
	// #nosec G304 -- path is eventsFile under the operator-configured db.dbPath.
	return os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
}

func writeRecordFile(path string, data []byte) error {
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0600); err != nil {
		return fmt.Errorf("error writing %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("error renaming %s: %w", path, err)
	}
	return nil
}
