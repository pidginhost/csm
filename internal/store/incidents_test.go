package store

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/incident"
)

func newTestStore(t *testing.T) *DB {
	t.Helper()
	dir := t.TempDir()
	db, err := Open(filepath.Join(dir, "csm.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func sampleIncident(id string) incident.Incident {
	return incident.Incident{
		ID:        id,
		Kind:      incident.KindWebAccountCompromise,
		Status:    incident.StatusOpen,
		Severity:  alert.High,
		Account:   "alice",
		CreatedAt: time.Unix(1_700_000_000, 0).UTC(),
		UpdatedAt: time.Unix(1_700_000_000, 0).UTC(),
	}
}

func putRawIncidentRow(t *testing.T, db *DB, id string, raw []byte) {
	t.Helper()
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(incidentsBucket)).Put([]byte(id), raw)
	})
	if err != nil {
		t.Fatalf("put raw incident row %q: %v", id, err)
	}
}

func mustMarshalIncident(t *testing.T, inc incident.Incident) []byte {
	t.Helper()
	raw, err := json.Marshal(inc)
	if err != nil {
		t.Fatalf("marshal incident: %v", err)
	}
	return raw
}

func TestSaveAndGetIncident(t *testing.T) {
	db := newTestStore(t)
	want := sampleIncident("inc_a")
	if err := db.SaveIncident(want); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, ok, err := db.GetIncident("inc_a")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !ok {
		t.Fatal("expected found")
	}
	if got.ID != want.ID || got.Account != want.Account || got.Severity != want.Severity {
		t.Errorf("incident: %+v", got)
	}
}

func TestIncidentBlockLadderSurvivesStoreAndRestore(t *testing.T) {
	for _, spray := range []bool{false, true} {
		t.Run(map[bool]string{false: "generic", true: "spray"}[spray], func(t *testing.T) {
			db := newTestStore(t)
			now := time.Now().UTC()
			inc := sampleIncident("inc_ladder")
			inc.Account = ""
			inc.CorrelationKey = &incident.Key{RemoteIP: "192.0.2.10"}
			inc.Kind = incident.KindWebAttack
			check := "modsec_csm_block_escalation"
			if spray {
				inc.Kind, check = incident.KindCredentialSpray, "email_auth_failure_realtime"
			}
			inc.Timeline = []incident.IncidentEvent{{Kind: "finding", Check: check, RemoteIP: "192.0.2.10"}}
			// A restart can happen long after the last finding and block expiry.
			inc.UpdatedAt = now.Add(-25 * time.Hour)
			inc.AutoBlock = incident.AutoBlockState{Count: 1, LastAt: inc.UpdatedAt, ExpiresAt: now.Add(-time.Hour)}
			for _, count := range []int{1, 2, 3} {
				if err := db.SaveIncident(inc); err != nil {
					t.Fatal(err)
				}
				rows, err := db.ListIncidents()
				if err != nil {
					t.Fatal(err)
				}
				if len(rows) != 1 || rows[0].AutoBlock != inc.AutoBlock {
					t.Fatalf("stored block state = %+v, want %+v", rows, inc.AutoBlock)
				}
				var calls []time.Duration
				block := func(_, _ string, ttl time.Duration, _ string, _ incident.PreparedRoot) incident.BlockAnswer {
					calls = append(calls, ttl)
					return incident.BlockLive
				}
				// Every finding attests its address: this test is about the
				// ladder surviving storage, not the evidence gate.
				cfg := incident.CorrelatorConfig{Persist: db.SaveIncident, AutoBlock: incident.IncidentAutoBlockConfig{Enabled: true, BlockAtSeverity: "high"}, OnIncidentBlock: block,
					AddressEvidence: func(string, alert.Severity) bool { return true }}
				if spray {
					cfg.SpraySuppression = incident.SpraySuppressionConfig{Enabled: true, DistinctMailboxes: 2, BlockAtSeverity: "high", PerCheck: map[string]bool{check: true}}
					cfg.OnSprayBlock = block
					cfg.OnIncidentBlock = func(string, string, time.Duration, string, incident.PreparedRoot) incident.BlockAnswer {
						t.Error("spray reached generic hand-off")
						return incident.BlockDeclined
					}
				}
				c := incident.NewCorrelator(cfg)
				c.Restore(rows)
				if len(calls) != 0 {
					t.Fatal("restore requested a block without a finding")
				}
				for i := 0; i < 3; i++ {
					id, _, findingErr := c.OnFinding(alert.Finding{Check: check, SourceIP: "192.0.2.10", Mailbox: "alice@example.com", Severity: alert.Critical, Timestamp: now})
					if findingErr != nil || id != inc.ID {
						t.Fatalf("restored finding id=%q err=%v, want %q", id, findingErr, inc.ID)
					}
				}
				got, ok, err := db.GetIncident(inc.ID)
				if err != nil || !ok {
					t.Fatalf("read blocked incident: found=%v err=%v", ok, err)
				}
				if count == 3 {
					if len(calls) != 0 || got.AutoBlock != inc.AutoBlock {
						t.Fatalf("older permanent block re-requested: calls=%v state=%+v", calls, got.AutoBlock)
					}
				} else {
					wantTTL := admission.LongLifetime
					if count == 1 {
						wantTTL = 7 * 24 * time.Hour
					}
					if len(calls) != 1 || calls[0] != wantTTL || got.AutoBlock.Count != count+1 {
						t.Fatalf("restored ladder skipped or duplicated a rung: calls=%v state=%+v", calls, got.AutoBlock)
					}
					if !got.AutoBlock.ExpiresAt.Equal(got.AutoBlock.LastAt.Add(wantTTL)) {
						t.Fatalf("rung expiry was not persisted: %+v", got.AutoBlock)
					}
				}
				inc = got
				inc.UpdatedAt = now.Add(-25 * time.Hour)
				if count == 1 {
					inc.AutoBlock.ExpiresAt = now.Add(-time.Hour)
				}
				if count == 2 {
					// A third rung an older build stored as permanent.
					inc.AutoBlock.ExpiresAt = time.Time{}
				}
			}
		})
	}
}

func TestGetIncidentMissReturnsFalseNoError(t *testing.T) {
	db := newTestStore(t)
	_, ok, err := db.GetIncident("inc_missing")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if ok {
		t.Errorf("expected miss")
	}
}

func TestGetIncidentCorruptRecordReturnsErrorWithoutFound(t *testing.T) {
	db := newTestStore(t)
	putRawIncidentRow(t, db, "inc_corrupt", []byte("{bad"))

	got, ok, err := db.GetIncident("inc_corrupt")
	if err == nil {
		t.Fatal("expected error for corrupt incident row")
	}
	if ok {
		t.Fatalf("found = true with error; got incident %+v", got)
	}
}

func TestGetIncidentInvalidStoredRecordReturnsErrorWithoutFound(t *testing.T) {
	db := newTestStore(t)
	bad := sampleIncident("inc_value_id")
	putRawIncidentRow(t, db, "inc_key_id", mustMarshalIncident(t, bad))

	got, ok, err := db.GetIncident("inc_key_id")
	if err == nil {
		t.Fatal("expected error for invalid incident row")
	}
	if ok {
		t.Fatalf("found = true with error; got incident %+v", got)
	}
}

func TestListIncidentsReturnsAllSortedByUpdatedAtDesc(t *testing.T) {
	db := newTestStore(t)
	a := sampleIncident("inc_a")
	a.UpdatedAt = time.Unix(1_700_000_000, 0).UTC()
	b := sampleIncident("inc_b")
	b.UpdatedAt = time.Unix(1_700_000_300, 0).UTC()
	if err := db.SaveIncident(a); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveIncident(b); err != nil {
		t.Fatal(err)
	}
	list, err := db.ListIncidents()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("len: %d", len(list))
	}
	if list[0].ID != "inc_b" {
		t.Errorf("expected newest first; got %s then %s", list[0].ID, list[1].ID)
	}
}

func TestSaveIncidentRoundTripsTimeline(t *testing.T) {
	db := newTestStore(t)
	want := sampleIncident("inc_c")
	want.Timeline = []incident.IncidentEvent{
		{Time: time.Unix(1_700_000_000, 0).UTC(), Kind: "finding", Check: "wp_login_bruteforce", Message: "burst"},
	}
	if err := db.SaveIncident(want); err != nil {
		t.Fatal(err)
	}
	got, _, _ := db.GetIncident("inc_c")
	if len(got.Timeline) != 1 || got.Timeline[0].Check != "wp_login_bruteforce" {
		t.Errorf("Timeline lost or mangled: %+v", got.Timeline)
	}
}

func TestSaveIncidentRoundTripsCompoundFlags(t *testing.T) {
	db := newTestStore(t)
	want := sampleIncident("inc_flags")
	want.CompoundFlags = incident.CompoundFlags{Webshell: true, UID0: true, SUID: true}
	if err := db.SaveIncident(want); err != nil {
		t.Fatal(err)
	}
	got, _, err := db.GetIncident("inc_flags")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !got.CompoundFlags.Webshell || got.CompoundFlags.C2 || !got.CompoundFlags.UID0 || !got.CompoundFlags.SUID {
		t.Errorf("CompoundFlags = %+v, want webshell, uid0, and suid only", got.CompoundFlags)
	}
}

func TestListIncidentsByStatusFilters(t *testing.T) {
	db := newTestStore(t)
	a := sampleIncident("inc_a")
	a.Status = incident.StatusOpen
	b := sampleIncident("inc_b")
	b.Status = incident.StatusResolved
	c := sampleIncident("inc_c")
	c.Status = incident.StatusOpen
	for _, inc := range []incident.Incident{a, b, c} {
		if err := db.SaveIncident(inc); err != nil {
			t.Fatal(err)
		}
	}
	open, err := db.ListIncidentsByStatus(incident.StatusOpen)
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != 2 {
		t.Errorf("open count: want 2, got %d", len(open))
	}
}

func TestCompactIncidentsPrunesOldResolved(t *testing.T) {
	db := newTestStore(t)
	now := time.Unix(1_700_000_000, 0).UTC()

	stale := sampleIncident("inc_stale")
	stale.Status = incident.StatusResolved
	stale.UpdatedAt = now.Add(-31 * 24 * time.Hour)

	fresh := sampleIncident("inc_fresh")
	fresh.Status = incident.StatusResolved
	fresh.UpdatedAt = now.Add(-29 * 24 * time.Hour)

	openOld := sampleIncident("inc_open_old")
	openOld.Status = incident.StatusOpen
	openOld.UpdatedAt = now.Add(-90 * 24 * time.Hour)

	for _, inc := range []incident.Incident{stale, fresh, openOld} {
		if err := db.SaveIncident(inc); err != nil {
			t.Fatal(err)
		}
	}

	pruned, err := db.CompactIncidents(now, incident.ClosedRetention{Operator: 30 * 24 * time.Hour, Auto: 30 * 24 * time.Hour})
	if err != nil {
		t.Fatalf("compact: %v", err)
	}
	if pruned != 1 {
		t.Errorf("pruned: want 1 (only inc_stale), got %d", pruned)
	}

	if _, ok, _ := db.GetIncident("inc_stale"); ok {
		t.Errorf("inc_stale should be gone")
	}
	if _, ok, _ := db.GetIncident("inc_fresh"); !ok {
		t.Errorf("inc_fresh (29 days old) must survive")
	}
	if _, ok, _ := db.GetIncident("inc_open_old"); !ok {
		t.Errorf("inc_open_old (open status) must survive any age")
	}
}

// A single corrupt JSON row must not block restore of every other
// incident at startup.
func TestListIncidentsSkipsCorruptRecord(t *testing.T) {
	db := newTestStore(t)

	good1 := sampleIncident("inc_good1")
	good2 := sampleIncident("inc_good2")
	if err := db.SaveIncident(good1); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveIncident(good2); err != nil {
		t.Fatal(err)
	}

	putRawIncidentRow(t, db, "inc_corrupt", []byte("not-json{"))

	list, err := db.ListIncidents()
	if err != nil {
		t.Fatalf("ListIncidents must not fail on a single corrupt row: %v", err)
	}
	gotIDs := make([]string, 0, len(list))
	for _, inc := range list {
		gotIDs = append(gotIDs, inc.ID)
	}
	sort.Strings(gotIDs)
	if len(gotIDs) != 2 || gotIDs[0] != "inc_good1" || gotIDs[1] != "inc_good2" {
		t.Errorf("ListIncidents = %v, want [inc_good1 inc_good2]", gotIDs)
	}
}

func TestListIncidentsSkipsInvalidStoredRecord(t *testing.T) {
	db := newTestStore(t)

	good := sampleIncident("inc_good")
	if err := db.SaveIncident(good); err != nil {
		t.Fatal(err)
	}

	emptyID := sampleIncident("")
	putRawIncidentRow(t, db, "inc_empty_id", mustMarshalIncident(t, emptyID))

	mismatchedID := sampleIncident("inc_value_id")
	putRawIncidentRow(t, db, "inc_key_id", mustMarshalIncident(t, mismatchedID))

	badStatus := sampleIncident("inc_bad_status")
	badStatus.Status = incident.Status("bogus")
	putRawIncidentRow(t, db, "inc_bad_status", mustMarshalIncident(t, badStatus))

	list, err := db.ListIncidents()
	if err != nil {
		t.Fatalf("ListIncidents must not fail on invalid stored rows: %v", err)
	}
	if len(list) != 1 || list[0].ID != "inc_good" {
		t.Fatalf("ListIncidents = %+v, want only inc_good", list)
	}
}

func TestCompactIncidentsSkipsCorruptRecord(t *testing.T) {
	db := newTestStore(t)
	now := time.Unix(1_700_000_000, 0).UTC()

	stale := sampleIncident("inc_stale")
	stale.Status = incident.StatusResolved
	stale.UpdatedAt = now.Add(-31 * 24 * time.Hour)
	if err := db.SaveIncident(stale); err != nil {
		t.Fatal(err)
	}

	putRawIncidentRow(t, db, "inc_corrupt", []byte("{bad"))

	pruned, err := db.CompactIncidents(now, incident.ClosedRetention{Operator: 30 * 24 * time.Hour, Auto: 30 * 24 * time.Hour})
	if err != nil {
		t.Fatalf("compact must not fail on corrupt row: %v", err)
	}
	if pruned != 1 {
		t.Errorf("pruned = %d, want 1 (only inc_stale)", pruned)
	}
	if _, ok, err := db.GetIncident("inc_stale"); err != nil {
		t.Fatalf("GetIncident: %v", err)
	} else if ok {
		t.Errorf("inc_stale should be gone")
	}
}

func TestCompactIncidentsPrunesAutoClosedSooner(t *testing.T) {
	db := newTestStore(t)
	now := time.Unix(1_700_000_000, 0).UTC()
	day := 24 * time.Hour
	closed := func(id, by string, age time.Duration) incident.Incident {
		inc := sampleIncident(id)
		inc.Status = incident.StatusResolved
		inc.ClosedBy = by
		inc.ClosedAt = now.Add(-age)
		inc.UpdatedAt = now.Add(-age)
		return inc
	}
	rows := []incident.Incident{
		closed("inc_auto_8d", "auto:stale", 8*day),
		closed("inc_age_cap_8d", "auto:age_cap", 8*day),
		closed("inc_auto_6d", "auto:stale", 6*day),
		closed("inc_operator_8d", "operator", 8*day),
		closed("inc_unattributed_8d", "", 8*day),
		closed("inc_operator_31d", "operator", 31*day),
	}
	for _, inc := range rows {
		if err := db.SaveIncident(inc); err != nil {
			t.Fatal(err)
		}
	}

	pruned, err := db.CompactIncidents(now, incident.ClosedRetention{Operator: 30 * day, Auto: 7 * day})
	if err != nil {
		t.Fatalf("compact: %v", err)
	}
	if pruned != 3 {
		t.Errorf("pruned %d rows, want 3", pruned)
	}
	for id, want := range map[string]bool{
		"inc_auto_8d":         false,
		"inc_age_cap_8d":      false,
		"inc_auto_6d":         true,
		"inc_operator_8d":     true,
		"inc_unattributed_8d": true,
		"inc_operator_31d":    false,
	} {
		if _, ok, _ := db.GetIncident(id); ok != want {
			t.Errorf("%s present = %v, want %v", id, ok, want)
		}
	}
}

func TestCompactIncidentsYieldsWriterDuringBacklog(t *testing.T) {
	db := newTestStore(t)
	now := time.Unix(1_700_000_000, 0).UTC()
	const count = 3000
	if err := db.bolt.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(incidentsBucket))
		for i := 0; i < count; i++ {
			inc := sampleIncident(fmt.Sprintf("inc_%06d", i))
			inc.Status = incident.StatusResolved
			inc.ClosedBy = "auto:stale"
			inc.UpdatedAt = now.Add(-8 * 24 * time.Hour)
			if i%3 == 0 {
				inc.ClosedBy = "operator"
			}
			if err := bucket.Put([]byte(inc.ID), mustMarshalIncident(t, inc)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before := db.WriteTxID()
	pruned, err := db.CompactIncidents(now, incident.ClosedRetention{Operator: 30 * 24 * time.Hour, Auto: 7 * 24 * time.Hour})
	if err != nil || pruned != 2000 {
		t.Fatalf("compact: pruned=%d err=%v", pruned, err)
	}
	if writes := db.WriteTxID() - before; writes < 2 {
		t.Errorf("backlog held the writer for a single transaction: %d commits", writes)
	}
	rows, err := db.ListIncidents()
	if err != nil || len(rows) != 1000 {
		t.Fatalf("remaining=%d err=%v, want 1000", len(rows), err)
	}
	for _, inc := range rows {
		if inc.ClosedBy != "operator" {
			t.Errorf("expired row survived across batch boundaries: %s", inc.ID)
		}
	}
}

func TestCompactIncidentsBatchBoundsScanAndKeepsConcurrentUpdate(t *testing.T) {
	db := newTestStore(t)
	now := time.Unix(1_700_000_000, 0).UTC()
	retention := incident.ClosedRetention{Operator: 30 * 24 * time.Hour, Auto: 7 * 24 * time.Hour}
	const tailID = "inc_tail"
	if err := db.bolt.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(incidentsBucket))
		for i := 0; i < incidentCompactionBatchSize; i++ {
			inc := sampleIncident(fmt.Sprintf("inc_%06d", i))
			if err := bucket.Put([]byte(inc.ID), mustMarshalIncident(t, inc)); err != nil {
				return err
			}
		}
		inc := sampleIncident(tailID)
		inc.Status = incident.StatusResolved
		inc.ClosedBy = "auto:stale"
		inc.UpdatedAt = now.Add(-8 * 24 * time.Hour)
		return bucket.Put([]byte(inc.ID), mustMarshalIncident(t, inc))
	}); err != nil {
		t.Fatal(err)
	}
	n, next, err := db.compactIncidentsBatch(now, retention, nil)
	if err != nil || n != 0 || string(next) != tailID {
		t.Fatalf("retained rows did not bound the scan: n=%d next=%q err=%v", n, next, err)
	}
	// An operator can update the next candidate while the sweep yields the
	// writer. The next transaction must evaluate the new state.
	inc := sampleIncident(tailID)
	inc.Status = incident.StatusDismissed
	inc.ClosedBy = "operator"
	inc.UpdatedAt = now.Add(-8 * 24 * time.Hour)
	if saveErr := db.SaveIncident(inc); saveErr != nil {
		t.Fatal(saveErr)
	}
	n, next, err = db.compactIncidentsBatch(now, retention, next)
	if err != nil || n != 0 || next != nil {
		t.Fatalf("tail: n=%d next=%q err=%v", n, next, err)
	}
	if _, ok, err := db.GetIncident(tailID); err != nil || !ok {
		t.Fatalf("operator update was lost: ok=%v err=%v", ok, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := db.CompactIncidents(now, retention); err == nil || n != 0 {
		t.Fatalf("closed database: n=%d err=%v", n, err)
	}
}

func BenchmarkCompactIncidentsUpgradeBacklog(b *testing.B) {
	now := time.Unix(1_700_000_000, 0).UTC()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		db, openErr := Open(b.TempDir())
		if openErr != nil {
			b.Fatal(openErr)
		}
		if err := db.bolt.Update(func(tx *bolt.Tx) error {
			bucket := tx.Bucket([]byte(incidentsBucket))
			for j := 0; j < 93000; j++ {
				inc := sampleIncident(fmt.Sprintf("inc_%06d", j))
				inc.ClosedBy = "auto:stale"
				inc.Status = incident.StatusResolved
				inc.UpdatedAt = now.Add(-8 * 24 * time.Hour)
				if j >= 58000 {
					inc.UpdatedAt = now
				}
				if j >= 88000 {
					inc.Status = incident.StatusOpen
				}
				for n := 0; n < 4; n++ {
					inc.Timeline = append(inc.Timeline, incident.IncidentEvent{Time: inc.UpdatedAt, Kind: "finding", Check: "wp_login_bruteforce", Message: "Repeated authentication failures", RemoteIP: "192.0.2.10"})
				}
				raw, err := json.Marshal(inc)
				if err != nil {
					return err
				}
				if err := bucket.Put([]byte(inc.ID), raw); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			b.Fatal(err)
		}
		before := db.WriteTxID()
		b.StartTimer()
		pruned, err := db.CompactIncidents(now, incident.ClosedRetention{Operator: 30 * 24 * time.Hour, Auto: 7 * 24 * time.Hour})
		b.StopTimer()
		if err != nil || pruned != 58000 {
			b.Fatalf("pruned=%d err=%v", pruned, err)
		}
		b.ReportMetric(float64(db.WriteTxID()-before), "commits/op")
		if err := db.Close(); err != nil {
			b.Fatal(err)
		}
	}
}
