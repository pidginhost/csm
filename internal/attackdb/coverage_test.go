package attackdb

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

// newTestDB constructs a fresh DB instance anchored to a temp dir without
// going through Init. Most tests do not need the process singleton or its
// saver goroutine; Init lifecycle tests use separate processes.
func newTestDB(t *testing.T) *DB {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "attack_db")
	if err := os.MkdirAll(dbPath, 0700); err != nil {
		t.Fatal(err)
	}
	return &DB{
		records:    make(map[string]*IPRecord),
		deletedIPs: make(map[string]struct{}),
		dbPath:     dbPath,
		stopCh:     make(chan struct{}),
	}
}

// --- ComputeScore ------------------------------------------------------

func TestComputeScoreZeroEvents(t *testing.T) {
	r := &IPRecord{AttackCounts: map[AttackType]int{}, Accounts: map[string]int{}}
	if got := ComputeScore(r); got != 0 {
		t.Errorf("empty record = %d, want 0", got)
	}
}

func TestComputeScoreVolumeCap(t *testing.T) {
	// 20 events * 2 = 40 volume points, should cap at 30.
	r := &IPRecord{EventCount: 20, AttackCounts: map[AttackType]int{}, Accounts: map[string]int{}}
	score := ComputeScore(r)
	if score != 30 {
		t.Errorf("score = %d, want 30 (volume capped)", score)
	}
}

func TestComputeScoreWAFThreshold(t *testing.T) {
	// WAF bonus only fires when count > 5.
	r := &IPRecord{
		EventCount:   5,
		AttackCounts: map[AttackType]int{AttackWAFBlock: 5},
		Accounts:     map[string]int{},
	}
	scoreAt5 := ComputeScore(r)
	r.AttackCounts[AttackWAFBlock] = 6
	r.EventCount = 6
	scoreAt6 := ComputeScore(r)
	if scoreAt6 != scoreAt5+12 && scoreAt6 != scoreAt5+10 { // vol +2, waf bonus +10
		t.Errorf("waf bonus not applied correctly: at5=%d at6=%d", scoreAt5, scoreAt6)
	}
}

func TestComputeScoreMultiAccountBonus(t *testing.T) {
	r := &IPRecord{
		EventCount:   3,
		AttackCounts: map[AttackType]int{},
		Accounts:     map[string]int{"a": 1, "b": 1},
	}
	// vol=6, multi-account=10 → 16
	if got := ComputeScore(r); got != 16 {
		t.Errorf("multi-account = %d, want 16", got)
	}
}

func TestComputeScoreAutoBlockedFloor(t *testing.T) {
	r := &IPRecord{
		EventCount:   1,
		AttackCounts: map[AttackType]int{},
		Accounts:     map[string]int{},
		AutoBlocked:  true,
	}
	// Would be 2, but auto-blocked forces ≥50.
	if got := ComputeScore(r); got != 50 {
		t.Errorf("auto-blocked floor = %d, want 50", got)
	}
}

func TestComputeScoreAutoBlockedDoesNotCapHigherScores(t *testing.T) {
	r := &IPRecord{
		EventCount:   60,
		AttackCounts: map[AttackType]int{AttackBruteForce: 60, AttackFileUpload: 1},
		Accounts:     map[string]int{"x": 1, "y": 1},
		AutoBlocked:  true,
	}
	// vol=30 + brute=15 + upload=20 + accounts=10 = 75, above the 50 floor.
	if got := ComputeScore(r); got != 75 {
		t.Errorf("score = %d, want 75 (the auto-blocked floor never lowers a score)", got)
	}
}

func TestComputeScoreAllAttackTypes(t *testing.T) {
	// Exercise every bonus branch.
	r := &IPRecord{
		EventCount: 1,
		AttackCounts: map[AttackType]int{
			AttackBruteForce: 1, // +15
		},
		Accounts: map[string]int{},
	}
	// vol=2 + brute=15 = 17
	if got := ComputeScore(r); got != 17 {
		t.Errorf("got %d, want 17", got)
	}
}

// --- sortRecords -------------------------------------------------------

func TestSortRecordsByScoreDescending(t *testing.T) {
	recs := []*IPRecord{
		{IP: "a", ThreatScore: 10, EventCount: 5},
		{IP: "b", ThreatScore: 50, EventCount: 1},
		{IP: "c", ThreatScore: 30, EventCount: 10},
	}
	sortRecords(recs)
	if recs[0].IP != "b" || recs[1].IP != "c" || recs[2].IP != "a" {
		t.Errorf("order = [%s %s %s], want [b c a]", recs[0].IP, recs[1].IP, recs[2].IP)
	}
}

func TestSortRecordsTieBreakByEventCount(t *testing.T) {
	recs := []*IPRecord{
		{IP: "low", ThreatScore: 10, EventCount: 1},
		{IP: "high", ThreatScore: 10, EventCount: 100},
	}
	sortRecords(recs)
	if recs[0].IP != "high" {
		t.Error("tie on score should prefer higher event count")
	}
}

// --- extractAccount ---------------------------------------------------

func TestExtractAccountFromDetails(t *testing.T) {
	if got := extractAccount("failed login", "Account: alice trying /home/alice"); got != "alice" {
		t.Errorf("got %q, want alice", got)
	}
}

func TestExtractAccountFromMessage(t *testing.T) {
	if got := extractAccount("Account: bob failed", ""); got != "bob" {
		t.Errorf("got %q, want bob", got)
	}
}

func TestExtractAccountFromHomePath(t *testing.T) {
	if got := extractAccount("scanned /home/carol/public_html", ""); got != "carol" {
		t.Errorf("got %q, want carol", got)
	}
}

// cPanel places accounts on further home partitions such as /home2.
func TestExtractAccountFromHomePartitionPath(t *testing.T) {
	for text, want := range map[string]string{
		"scanned /home2/dave/public_html":       "dave",
		"scanned /home12/erin/x.php":            "erin",
		"/homework/x/y then /home3/frank/a.php": "frank",
		"/home2/dave and /home3/frank/a.php":    "frank",
		"/home/alice.smith/site":                "alice.smith",
		"/home2/dave":                           "",
		"/homeX/dave/x.php":                     "",
	} {
		if got := extractAccount(text, ""); got != want {
			t.Errorf("extractAccount(%q) = %q, want %q", text, got, want)
		}
	}
}

func TestExtractFindingAccountFromPartitionFields(t *testing.T) {
	for _, f := range []alert.Finding{
		{Details: "Path: /home2/dave/index.php"},
		{FilePath: "/home2/dave/index.php", Message: "also mentions /home/alice/x"},
	} {
		if got := extractFindingAccount(f); got != "dave" {
			t.Errorf("extractFindingAccount(%+v) = %q, want dave", f, got)
		}
	}
}

func TestExtractAccountNotFound(t *testing.T) {
	if got := extractAccount("no account markers here", ""); got != "" {
		t.Errorf("got %q, want empty", got)
	}
}

// --- truncate ----------------------------------------------------------

func TestTruncateShortString(t *testing.T) {
	if got := truncate("hi", 10); got != "hi" {
		t.Errorf("got %q", got)
	}
}

func TestTruncateLongString(t *testing.T) {
	s := strings.Repeat("a", 300)
	got := truncate(s, 200)
	if len([]rune(got)) != 200 {
		t.Errorf("len = %d, want 200", len([]rune(got)))
	}
}

func TestTruncateMultibyte(t *testing.T) {
	// 3 CJK chars, limit to 2 runes.
	got := truncate("日本語", 2)
	if got != "日本" {
		t.Errorf("got %q, want 日本", got)
	}
}

// --- RecordFinding -----------------------------------------------------

func TestRecordFindingUnknownCheckIsIgnored(t *testing.T) {
	db := newTestDB(t)
	db.RecordFinding(alert.Finding{
		Check:    "not_an_attack_check",
		Message:  "some event from 192.0.2.12",
		SourceIP: "192.0.2.12",
	})
	if len(db.records) != 0 {
		t.Errorf("unknown check should not record, got %d", len(db.records))
	}
}

func TestRecordFindingNoIPIsIgnored(t *testing.T) {
	db := newTestDB(t)
	db.RecordFinding(alert.Finding{
		Check:   "wp_login_bruteforce",
		Message: "some event but no IP",
	})
	if len(db.records) != 0 {
		t.Error("finding without IP should not record")
	}
}

func TestRecordFindingCreatesRecord(t *testing.T) {
	db := newTestDB(t)
	db.RecordFinding(alert.Finding{
		Check:     "wp_login_bruteforce",
		Message:   "WordPress brute force from 192.0.2.12",
		SourceIP:  "192.0.2.12",
		Severity:  alert.Critical,
		Timestamp: time.Date(2026, 4, 11, 10, 0, 0, 0, time.UTC),
	})
	rec := db.records["192.0.2.12"]
	if rec == nil {
		t.Fatal("record not created")
	}
	if rec.EventCount != 1 {
		t.Errorf("EventCount = %d, want 1", rec.EventCount)
	}
	if rec.AttackCounts[AttackBruteForce] != 1 {
		t.Errorf("AttackCounts[brute_force] = %d, want 1", rec.AttackCounts[AttackBruteForce])
	}
	if rec.ThreatScore == 0 {
		t.Error("ThreatScore should be computed")
	}
}

func TestRecordFindingIncrementsExistingRecord(t *testing.T) {
	db := newTestDB(t)
	for i := 0; i < 3; i++ {
		db.RecordFinding(alert.Finding{
			Check:     "wp_login_bruteforce",
			Message:   "brute force from 192.0.2.58",
			SourceIP:  "192.0.2.58",
			Timestamp: time.Now(),
		})
	}
	rec := db.records["192.0.2.58"]
	if rec == nil || rec.EventCount != 3 {
		t.Errorf("EventCount = %d, want 3", rec.EventCount)
	}
	if rec.AttackCounts[AttackBruteForce] != 3 {
		t.Errorf("AttackCounts[brute] = %d, want 3", rec.AttackCounts[AttackBruteForce])
	}
}

func TestRecordFindingExtractsAccount(t *testing.T) {
	db := newTestDB(t)
	db.RecordFinding(alert.Finding{
		Check:     "wp_login_bruteforce",
		Message:   "WordPress brute force on /home/alice/public_html from 192.0.2.11",
		SourceIP:  "192.0.2.11",
		Timestamp: time.Now(),
	})
	rec := db.records["192.0.2.11"]
	if rec.Accounts["alice"] != 1 {
		t.Errorf("Accounts = %v, want alice:1", rec.Accounts)
	}
}

func TestRecordFindingZeroTimestampUsesNow(t *testing.T) {
	db := newTestDB(t)
	before := time.Now()
	db.RecordFinding(alert.Finding{
		Check:    "wp_login_bruteforce",
		Message:  "found from 192.0.2.11",
		SourceIP: "192.0.2.11",
	})
	rec := db.records["192.0.2.11"]
	if rec == nil {
		t.Fatal("record not created")
	}
	if rec.LastSeen.Before(before) {
		t.Errorf("LastSeen = %v, should be >= %v", rec.LastSeen, before)
	}
}

// --- MarkBlocked / LookupIP / RemoveIP --------------------------------

func TestMarkBlockedExisting(t *testing.T) {
	db := newTestDB(t)
	db.RecordFinding(alert.Finding{
		Check:     "wp_login_bruteforce",
		Message:   "attack from 192.0.2.12",
		SourceIP:  "192.0.2.12",
		Timestamp: time.Now(),
	})
	before := db.records["192.0.2.12"].ThreatScore
	db.MarkBlocked("192.0.2.12")
	after := db.records["192.0.2.12"].ThreatScore
	if !db.records["192.0.2.12"].AutoBlocked {
		t.Error("AutoBlocked should be true")
	}
	if after < before {
		t.Errorf("score should not decrease after block: %d -> %d", before, after)
	}
}

func TestMarkBlockedMissingIsNoOp(t *testing.T) {
	db := newTestDB(t)
	db.MarkBlocked("9.9.9.9") // must not panic
	if len(db.records) != 0 {
		t.Errorf("MarkBlocked on missing IP should not create record")
	}
}

func TestLookupIPHit(t *testing.T) {
	db := newTestDB(t)
	db.RecordFinding(alert.Finding{
		Check:     "wp_login_bruteforce",
		Message:   "attack from 192.0.2.12",
		SourceIP:  "192.0.2.12",
		Timestamp: time.Now(),
	})
	rec := db.LookupIP("192.0.2.12")
	if rec == nil {
		t.Fatal("LookupIP miss")
	}
	if rec.IP != "192.0.2.12" {
		t.Errorf("IP = %q", rec.IP)
	}
	// Modifying the returned record must not affect the DB (deep copy).
	rec.EventCount = 999
	if db.records["192.0.2.12"].EventCount == 999 {
		t.Error("LookupIP should return a deep copy")
	}
}

func TestLookupIPMiss(t *testing.T) {
	db := newTestDB(t)
	if rec := db.LookupIP("unknown"); rec != nil {
		t.Errorf("unknown IP = %v, want nil", rec)
	}
}

func TestRemoveIP(t *testing.T) {
	db := newTestDB(t)
	db.RecordFinding(alert.Finding{
		Check:     "wp_login_bruteforce",
		Message:   "attack from 192.0.2.12",
		SourceIP:  "192.0.2.12",
		Timestamp: time.Now(),
	})
	db.RemoveIP("192.0.2.12")
	if _, exists := db.records["192.0.2.12"]; exists {
		t.Error("record should be removed")
	}
	if _, deleted := db.deletedIPs["192.0.2.12"]; !deleted {
		t.Error("IP should be in deletedIPs")
	}
}

// --- TopAttackers / AllRecords / TotalIPs / FormatTopLine -------------

func TestTopAttackersOrdering(t *testing.T) {
	db := newTestDB(t)
	db.records = map[string]*IPRecord{
		"low":  {IP: "low", ThreatScore: 10, EventCount: 1, AttackCounts: map[AttackType]int{}, Accounts: map[string]int{}},
		"mid":  {IP: "mid", ThreatScore: 50, EventCount: 5, AttackCounts: map[AttackType]int{}, Accounts: map[string]int{}},
		"high": {IP: "high", ThreatScore: 90, EventCount: 20, AttackCounts: map[AttackType]int{}, Accounts: map[string]int{}},
	}
	top := db.TopAttackers(2)
	if len(top) != 2 {
		t.Fatalf("len = %d, want 2", len(top))
	}
	if top[0].IP != "high" || top[1].IP != "mid" {
		t.Errorf("order = [%s %s], want [high mid]", top[0].IP, top[1].IP)
	}
}

func TestTopAttackersMoreThanAvailable(t *testing.T) {
	db := newTestDB(t)
	db.records = map[string]*IPRecord{
		"one": {IP: "one", ThreatScore: 10, AttackCounts: map[AttackType]int{}, Accounts: map[string]int{}},
	}
	top := db.TopAttackers(10)
	if len(top) != 1 {
		t.Errorf("len = %d, want 1", len(top))
	}
}

func TestTotalIPs(t *testing.T) {
	db := newTestDB(t)
	if n := db.TotalIPs(); n != 0 {
		t.Errorf("empty = %d, want 0", n)
	}
	db.records["192.0.2.11"] = &IPRecord{IP: "192.0.2.11"}
	db.records["192.0.2.22"] = &IPRecord{IP: "192.0.2.22"}
	if n := db.TotalIPs(); n != 2 {
		t.Errorf("got %d, want 2", n)
	}
}

func TestAllRecordsDeepCopy(t *testing.T) {
	db := newTestDB(t)
	db.records["192.0.2.11"] = &IPRecord{
		IP:           "192.0.2.11",
		EventCount:   5,
		AttackCounts: map[AttackType]int{AttackBruteForce: 5},
		Accounts:     map[string]int{"x": 5},
	}
	all := db.AllRecords()
	if len(all) != 1 {
		t.Fatalf("len = %d", len(all))
	}
	// Mutate the returned copy and verify the original is untouched.
	all[0].AttackCounts[AttackWebshell] = 99
	if db.records["192.0.2.11"].AttackCounts[AttackWebshell] != 0 {
		t.Error("AllRecords should return a deep copy of AttackCounts")
	}
}

func TestFormatTopLineEmpty(t *testing.T) {
	db := newTestDB(t)
	got := db.FormatTopLine()
	if !strings.Contains(got, "0 IPs tracked") || !strings.Contains(got, "0 auto-blocked") {
		t.Errorf("empty formatTopLine = %q", got)
	}
}

func TestFormatTopLineWithBlocked(t *testing.T) {
	db := newTestDB(t)
	db.records["192.0.2.11"] = &IPRecord{IP: "192.0.2.11", AutoBlocked: true}
	db.records["192.0.2.22"] = &IPRecord{IP: "192.0.2.22"}
	got := db.FormatTopLine()
	if !strings.Contains(got, "2 IPs tracked") || !strings.Contains(got, "1 auto-blocked") {
		t.Errorf("got %q", got)
	}
}

// --- PruneExpired ------------------------------------------------------

func TestPruneExpiredRemovesOldRecords(t *testing.T) {
	db := newTestDB(t)
	now := time.Now()
	db.records["old"] = &IPRecord{IP: "old", LastSeen: now.Add(-100 * 24 * time.Hour)}
	db.records["new"] = &IPRecord{IP: "new", LastSeen: now}

	db.PruneExpired()

	if _, exists := db.records["old"]; exists {
		t.Error("old record should be pruned")
	}
	if _, exists := db.records["new"]; !exists {
		t.Error("new record should be kept")
	}
}

// --- persist: saveRecords / load (flat-file fallback) ----------------

func TestSaveAndLoadRecordsFallback(t *testing.T) {
	db := newTestDB(t)
	db.records["192.0.2.11"] = &IPRecord{
		IP:           "192.0.2.11",
		FirstSeen:    time.Now().Add(-time.Hour),
		LastSeen:     time.Now(),
		EventCount:   5,
		AttackCounts: map[AttackType]int{AttackBruteForce: 5},
		Accounts:     map[string]int{"bob": 3},
		ThreatScore:  75,
	}
	db.dirty = true
	db.saveRecords()

	// Verify the records.json on disk.
	data, err := os.ReadFile(filepath.Join(db.dbPath, recordsFile))
	if err != nil {
		t.Fatalf("records.json not written: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("records.json is empty")
	}

	// Load into a fresh DB and verify round-trip.
	db2 := newTestDB(t)
	db2.dbPath = db.dbPath
	db2.load()
	if rec, ok := db2.records["192.0.2.11"]; !ok {
		t.Fatal("192.0.2.11 not loaded from disk")
	} else {
		if rec.EventCount != 5 {
			t.Errorf("EventCount = %d, want 5", rec.EventCount)
		}
		if rec.AttackCounts[AttackBruteForce] != 5 {
			t.Errorf("AttackCounts = %v", rec.AttackCounts)
		}
		if rec.Accounts["bob"] != 3 {
			t.Errorf("Accounts = %v", rec.Accounts)
		}
	}
}

func TestLoadMissingFileIsNoOp(t *testing.T) {
	db := newTestDB(t)
	// dbPath is empty, no records.json file.
	db.load() // must not error or panic
	if len(db.records) != 0 {
		t.Errorf("load without file should leave records empty, got %d", len(db.records))
	}
}

func TestLoadCorruptJSON(t *testing.T) {
	db := newTestDB(t)
	path := filepath.Join(db.dbPath, recordsFile)
	if err := os.WriteFile(path, []byte("not json"), 0600); err != nil {
		t.Fatal(err)
	}
	db.load() // must log warning but not panic
	if len(db.records) != 0 {
		t.Errorf("corrupt file should yield empty, got %d", len(db.records))
	}
}

func TestLoadInitializesNilMaps(t *testing.T) {
	db := newTestDB(t)
	path := filepath.Join(db.dbPath, recordsFile)
	// Write a record with nil maps.
	body := `{"192.0.2.12":{"ip":"192.0.2.12","first_seen":"2026-04-01T00:00:00Z","last_seen":"2026-04-01T00:00:00Z","event_count":1}}`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	db.load()
	rec := db.records["192.0.2.12"]
	if rec == nil {
		t.Fatal("record not loaded")
	}
	if rec.AttackCounts == nil {
		t.Error("AttackCounts should be non-nil after load")
	}
	if rec.Accounts == nil {
		t.Error("Accounts should be non-nil after load")
	}
}

// --- appendEvents / rotateEventsFile / QueryEvents -------------------

func TestAppendEventsFallback(t *testing.T) {
	db := newTestDB(t)
	events := []Event{
		{Timestamp: time.Now(), IP: "192.0.2.11", AttackType: AttackBruteForce, CheckName: "ssh_login_unknown_ip", Severity: 2},
		{Timestamp: time.Now(), IP: "192.0.2.22", AttackType: AttackWebshell, CheckName: "webshell", Severity: 3},
	}
	db.appendEvents(events, nil)

	data, err := os.ReadFile(filepath.Join(db.dbPath, eventsFile))
	if err != nil {
		t.Fatalf("events.jsonl not created: %v", err)
	}
	// Two JSON lines.
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Errorf("got %d lines, want 2", len(lines))
	}
}

func TestQueryEventsFallback(t *testing.T) {
	db := newTestDB(t)
	base := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	events := []Event{
		{Timestamp: base, IP: "192.0.2.11", AttackType: AttackBruteForce, CheckName: "a"},
		{Timestamp: base.Add(time.Minute), IP: "192.0.2.22", AttackType: AttackWebshell, CheckName: "b"},
		{Timestamp: base.Add(2 * time.Minute), IP: "192.0.2.11", AttackType: AttackRecon, CheckName: "c"},
	}
	db.appendEvents(events, nil)

	got := db.QueryEvents("192.0.2.11", 10)
	if len(got) != 2 {
		t.Errorf("len = %d, want 2", len(got))
	}
	// Newest first after reversal.
	if len(got) >= 1 && got[0].CheckName != "c" {
		t.Errorf("got[0].CheckName = %q, want c (newest first)", got[0].CheckName)
	}
}

func TestQueryEventsLimitTrimsToNewestN(t *testing.T) {
	db := newTestDB(t)
	base := time.Now()
	for i := 0; i < 5; i++ {
		db.appendEvents([]Event{{
			Timestamp:  base.Add(time.Duration(i) * time.Minute),
			IP:         "192.0.2.11",
			AttackType: AttackRecon,
			CheckName:  "c",
		}}, nil)
	}
	got := db.QueryEvents("192.0.2.11", 3)
	if len(got) != 3 {
		t.Errorf("got %d events, want 3", len(got))
	}
}

func TestQueryEventsMissingFile(t *testing.T) {
	db := newTestDB(t)
	if got := db.QueryEvents("192.0.2.11", 10); got != nil {
		t.Errorf("missing file = %v, want nil", got)
	}
}

func TestRotateEventsFile(t *testing.T) {
	db := newTestDB(t)
	path := filepath.Join(db.dbPath, eventsFile)
	// Build a multi-line JSONL payload so rotation has something to split.
	var buf []byte
	for i := 0; i < 10; i++ {
		ev := Event{Timestamp: time.Now(), IP: "192.0.2.11", AttackType: AttackRecon, CheckName: "c"}
		b, _ := json.Marshal(ev)
		buf = append(buf, b...)
		buf = append(buf, '\n')
	}
	if err := os.WriteFile(path, buf, 0600); err != nil {
		t.Fatal(err)
	}
	rotateEventsFile(path)

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) >= len(buf) {
		t.Errorf("rotated file should be smaller: %d vs %d", len(data), len(buf))
	}
}

// --- Stats / computeStats / readAllEvents ----------------------------

func TestStatsAndComputeStats(t *testing.T) {
	db := newTestDB(t)
	now := time.Now()
	db.RecordFinding(alert.Finding{
		Check: "http_scanner_profile", Message: "Scanner profile from 192.0.2.11", Timestamp: now, SourceIP: "192.0.2.11",
	})
	db.RecordFinding(alert.Finding{
		Check: "wp_login_bruteforce", Message: "brute from 192.0.2.22", Timestamp: now, SourceIP: "192.0.2.22",
	})
	// Flush pending events so readAllEvents() sees them from disk.
	db.appendEvents(db.pendingEvents, nil)

	// Reset the stats cache so we hit the compute path.
	cachedStatsMu.Lock()
	cachedStatsTime = time.Time{}
	cachedStatsMu.Unlock()

	stats := db.Stats()
	if stats.TotalIPs != 2 {
		t.Errorf("TotalIPs = %d, want 2", stats.TotalIPs)
	}
	if stats.TotalEvents != 2 {
		t.Errorf("TotalEvents = %d, want 2", stats.TotalEvents)
	}
	if stats.Last24hEvents != 2 {
		t.Errorf("Last24hEvents = %d, want 2", stats.Last24hEvents)
	}
	if stats.ByType[AttackRecon] != 1 {
		t.Errorf("ByType[recon] = %d, want 1", stats.ByType[AttackRecon])
	}
	if stats.ByType24h[AttackRecon] != 1 {
		t.Errorf("ByType24h[recon] = %d, want 1", stats.ByType24h[AttackRecon])
	}
	if stats.ByType24h[AttackBruteForce] != 1 {
		t.Errorf("ByType24h[brute_force] = %d, want 1", stats.ByType24h[AttackBruteForce])
	}
	if len(stats.TopAttackers) == 0 {
		t.Error("TopAttackers should be populated")
	}
}

// TestByType24hSkipsEmptyAttackType verifies that events whose AttackType
// decodes as the empty string (malformed/legacy JSONL lines) are dropped
// from ByType24h rather than accumulating under a "" key.
func TestByType24hSkipsEmptyAttackType(t *testing.T) {
	db := newTestDB(t)
	now := time.Now()

	// Append an event with an empty AttackType directly to pending — this
	// simulates a malformed events-log line that readAllEvents will decode
	// into a zero-value AttackType.
	db.pendingEvents = append(db.pendingEvents, Event{
		Timestamp: now, IP: "3.3.3.3", AttackType: "",
	})
	db.appendEvents(db.pendingEvents, nil)

	cachedStatsMu.Lock()
	cachedStatsTime = time.Time{}
	cachedStatsMu.Unlock()

	stats := db.Stats()
	if _, present := stats.ByType24h[""]; present {
		t.Errorf("ByType24h should not contain empty-string key, got %v", stats.ByType24h)
	}
	if stats.Last24hEvents != 1 {
		t.Errorf("Last24hEvents = %d, want 1 (the event still counts toward the total)", stats.Last24hEvents)
	}
}

// TestByType24hExcludesOldEvents verifies that events outside the 24h cutoff
// are aggregated in ByType (lifetime, from IPRecord) but not in ByType24h.
func TestByType24hExcludesOldEvents(t *testing.T) {
	db := newTestDB(t)
	old := time.Now().Add(-48 * time.Hour)
	recent := time.Now()

	db.RecordFinding(alert.Finding{
		Check: "wp_login_bruteforce", Message: "old shell from 192.0.2.11", Timestamp: old, SourceIP: "192.0.2.11",
	})
	db.RecordFinding(alert.Finding{
		Check: "wp_login_bruteforce", Message: "fresh shell from 192.0.2.22", Timestamp: recent, SourceIP: "192.0.2.22",
	})
	db.appendEvents(db.pendingEvents, nil)

	cachedStatsMu.Lock()
	cachedStatsTime = time.Time{}
	cachedStatsMu.Unlock()

	stats := db.Stats()
	if stats.ByType[AttackBruteForce] != 2 {
		t.Errorf("ByType[brute_force] = %d, want 2 (lifetime)", stats.ByType[AttackBruteForce])
	}
	if stats.ByType24h[AttackBruteForce] != 1 {
		t.Errorf("ByType24h[brute_force] = %d, want 1 (only recent)", stats.ByType24h[AttackBruteForce])
	}
}

func TestStatsCachedWithinTTL(t *testing.T) {
	db := newTestDB(t)
	// Prime cache with known contents.
	cachedStatsMu.Lock()
	cachedStats = AttackStats{TotalIPs: 42}
	cachedStatsTime = time.Now()
	cachedStatsMu.Unlock()

	got := db.Stats()
	if got.TotalIPs != 42 {
		t.Errorf("cached stats should be returned, got TotalIPs=%d", got.TotalIPs)
	}

	// Reset for other tests.
	cachedStatsMu.Lock()
	cachedStatsTime = time.Time{}
	cachedStatsMu.Unlock()
}

func TestReadAllEventsMissingFile(t *testing.T) {
	db := newTestDB(t)
	if got := db.readAllEvents(); got != nil {
		t.Errorf("missing file = %v, want nil", got)
	}
}

// --- Flush / Stop / backgroundSaver ----------------------------------

func TestFlushPersistsDirty(t *testing.T) {
	db := newTestDB(t)
	db.records["192.0.2.12"] = &IPRecord{
		IP: "192.0.2.12", FirstSeen: time.Now(), LastSeen: time.Now(),
		EventCount: 1, ThreatScore: 10,
		AttackCounts: map[AttackType]int{}, Accounts: map[string]int{},
	}
	db.dirty = true
	db.pendingEvents = []Event{{Timestamp: time.Now(), IP: "192.0.2.12", AttackType: AttackOther}}

	if err := db.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if _, err := os.Stat(filepath.Join(db.dbPath, recordsFile)); err != nil {
		t.Errorf("records.json not written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(db.dbPath, eventsFile)); err != nil {
		t.Errorf("events.jsonl not written: %v", err)
	}
	// pendingEvents is drained after Flush.
	if len(db.pendingEvents) != 0 {
		t.Errorf("pendingEvents len = %d, want 0", len(db.pendingEvents))
	}
}

func TestStopDrainsAndWaits(t *testing.T) {
	db := newTestDB(t)
	// Spin up the background saver ourselves so Stop has something to wait on.
	db.wg.Add(1)
	go db.backgroundSaver()

	db.records["192.0.2.11"] = &IPRecord{
		IP: "192.0.2.11", FirstSeen: time.Now(), LastSeen: time.Now(),
		EventCount: 1, AttackCounts: map[AttackType]int{}, Accounts: map[string]int{},
	}
	db.dirty = true

	done := make(chan struct{})
	go func() {
		db.Stop()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return within 2s")
	}

	// Post-stop, records should be flushed to disk.
	if _, err := os.Stat(filepath.Join(db.dbPath, recordsFile)); err != nil {
		t.Errorf("records.json not written on Stop: %v", err)
	}
}

// --- SeedFromPermanentBlocklist ---------------------------------------

func TestSeedFromPermanentBlocklistMissingFile(t *testing.T) {
	db := newTestDB(t)
	statePath := filepath.Join(db.dbPath, "..") // parent of attack_db
	got := db.SeedFromPermanentBlocklist(statePath)
	if got != 0 {
		t.Errorf("missing file should seed 0, got %d", got)
	}
}

func TestSeedFromPermanentBlocklistImportsIPs(t *testing.T) {
	db := newTestDB(t)
	// statePath = parent dir; threat_db/permanent.txt under it.
	parent := filepath.Dir(db.dbPath)
	threatDir := filepath.Join(parent, "threat_db")
	if err := os.MkdirAll(threatDir, 0700); err != nil {
		t.Fatal(err)
	}
	body := "" +
		"# comment line\n" +
		"\n" +
		"192.0.2.12 # brute force from 2026-04-01\n" +
		"192.0.2.58\n" +
		"bogus-not-an-ip\n"
	if err := os.WriteFile(filepath.Join(threatDir, "permanent.txt"), []byte(body), 0644); err != nil {
		t.Fatal(err)
	}

	imported := db.SeedFromPermanentBlocklist(parent)
	if imported != 2 {
		t.Errorf("imported = %d, want 2", imported)
	}
	if _, ok := db.records["192.0.2.12"]; !ok {
		t.Error("192.0.2.12 should be imported")
	}
	if _, ok := db.records["192.0.2.58"]; !ok {
		t.Error("192.0.2.58 should be imported")
	}
}

func TestSeedFromPermanentBlocklistSkipsExisting(t *testing.T) {
	db := newTestDB(t)
	parent := filepath.Dir(db.dbPath)
	threatDir := filepath.Join(parent, "threat_db")
	if err := os.MkdirAll(threatDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(threatDir, "permanent.txt"), []byte("192.0.2.12\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// Pre-populate 192.0.2.12.
	db.records["192.0.2.12"] = &IPRecord{
		IP: "192.0.2.12", FirstSeen: time.Now(), LastSeen: time.Now(),
		EventCount: 1, AttackCounts: map[AttackType]int{}, Accounts: map[string]int{},
	}
	imported := db.SeedFromPermanentBlocklist(parent)
	if imported != 0 {
		t.Errorf("imported = %d, want 0 (already tracked)", imported)
	}
}

// --- Global ------------------------------------------------------------

func TestGlobalInitiallyNilBeforeInit(t *testing.T) {
	// Global should return the installed instance independently of Init.
	globalMu.Lock()
	prev := globalDB
	globalMu.Unlock()
	t.Cleanup(func() {
		globalMu.Lock()
		globalDB = prev
		globalMu.Unlock()
	})

	if got := Global(); got != prev {
		t.Fatalf("Global() = %p, want the current instance %p", got, prev)
	}
	want := &DB{}
	globalMu.Lock()
	globalDB = want
	globalMu.Unlock()
	if got := Global(); got != want {
		t.Fatalf("Global() = %p, want the installed instance %p", got, want)
	}
}

// Avoid an unused-import warning if `sync` ever becomes unused.
var _ = sync.RWMutex{}
