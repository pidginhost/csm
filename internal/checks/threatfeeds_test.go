package checks

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// --- downloadFeed ------------------------------------------------------

func TestDownloadFeedParsesIPsAndCIDRs(t *testing.T) {
	body := `# comment line
; another comment
203.0.113.1
203.0.113.2  ; inline comment
198.51.100.0/24
2001:db8::1
invalid-entry
203.0.113.3 # inline hash
`
	client := newHandlerHTTPClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))

	ips, nets, err := downloadFeed(client, localHTTPTestURL)
	if err != nil {
		t.Fatalf("downloadFeed: %v", err)
	}

	wantIPs := map[string]bool{
		"203.0.113.1": true,
		"203.0.113.2": true,
		"203.0.113.3": true,
		"2001:db8::1": true,
	}
	if len(ips) != len(wantIPs) {
		t.Errorf("got %d IPs %v, want %d", len(ips), ips, len(wantIPs))
	}
	for _, ip := range ips {
		if !wantIPs[ip] {
			t.Errorf("unexpected IP %q", ip)
		}
	}

	if len(nets) != 1 {
		t.Fatalf("got %d CIDRs, want 1", len(nets))
	}
	if nets[0].String() != "198.51.100.0/24" {
		t.Errorf("CIDR = %q, want 198.51.100.0/24", nets[0].String())
	}
}

func TestDownloadFeedHTTPError(t *testing.T) {
	client := newHandlerHTTPClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))

	_, _, err := downloadFeed(client, localHTTPTestURL)
	if err == nil {
		t.Error("expected error for HTTP 500")
	}
}

func TestDownloadFeedNetworkError(t *testing.T) {
	_, _, err := downloadFeed(newFailingHTTPClient("forced feed transport failure"), localHTTPTestURL)
	if err == nil {
		t.Error("expected network error")
	}
}

func TestDownloadFeedEmptyBody(t *testing.T) {
	client := newHandlerHTTPClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	ips, nets, err := downloadFeed(client, localHTTPTestURL)
	if err != nil {
		t.Fatalf("downloadFeed: %v", err)
	}
	if len(ips) != 0 || len(nets) != 0 {
		t.Errorf("empty body should return no entries, got %d ips, %d nets", len(ips), len(nets))
	}
}

// --- saveLines / loadLines round-trip ---------------------------------

func TestSaveLoadLinesRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "feed.txt")

	input := []string{"203.0.113.5", "198.51.100.1", "203.0.113.1"}
	saveLines(path, input)

	got := loadLines(path)
	// saveLines sorts; loadLines preserves file order.
	want := []string{"198.51.100.1", "203.0.113.1", "203.0.113.5"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("index %d: got %q, want %q", i, got[i], want[i])
		}
	}
}

func TestLoadLinesMissingFile(t *testing.T) {
	got := loadLines(filepath.Join(t.TempDir(), "does-not-exist.txt"))
	if got != nil {
		t.Errorf("missing file should return nil, got %v", got)
	}
}

func TestLoadLinesSkipsCommentsAndBlanks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "feed.txt")
	content := "# header comment\n\n203.0.113.1\n  \n# another\n203.0.113.2\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}

	got := loadLines(path)
	if len(got) != 2 {
		t.Fatalf("got %d, want 2: %v", len(got), got)
	}
	if got[0] != "203.0.113.1" || got[1] != "203.0.113.2" {
		t.Errorf("unexpected contents: %v", got)
	}
}

// --- compactPermanentFile --------------------------------------------

func TestCompactPermanentFileDeduplicates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "permanent.txt")
	// 3 unique IPs, 8 lines total (5 duplicates to exceed the "not worth compacting" threshold)
	content := `# header
203.0.113.1 # reason one
203.0.113.1 # reason one dup
203.0.113.2 # reason two
203.0.113.1 # reason one dup again
203.0.113.2 # reason two dup
203.0.113.3 # reason three
203.0.113.1 # more dups
`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}

	unique := map[string]bool{
		"203.0.113.1": true,
		"203.0.113.2": true,
		"203.0.113.3": true,
	}
	compactPermanentFile(path, unique)

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read after compact: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	// header + 3 unique IPs = 4 lines
	if len(lines) != 4 {
		t.Errorf("got %d lines after compact, want 4: %v", len(lines), lines)
	}
	// Comment preserved
	if lines[0] != "# header" {
		t.Errorf("header dropped: %v", lines)
	}
	// First occurrence of each IP kept
	seen := make(map[string]bool)
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		ip := fields[0]
		if seen[ip] {
			t.Errorf("duplicate %q survived compaction", ip)
		}
		seen[ip] = true
	}
}

func TestCompactPermanentFileSkipsWhenNotWorth(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "permanent.txt")
	// 3 unique IPs, 4 lines → below compaction threshold (len(lines) <= len(uniqueIPs)+5)
	content := "203.0.113.1\n203.0.113.2\n203.0.113.3\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}
	before, _ := os.ReadFile(path)

	unique := map[string]bool{"203.0.113.1": true, "203.0.113.2": true, "203.0.113.3": true}
	compactPermanentFile(path, unique)

	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Errorf("file should be untouched when below threshold\nbefore=%q\nafter=%q", before, after)
	}
}

func TestCompactPermanentFileMissingFile(t *testing.T) {
	dir := t.TempDir()
	compactPermanentFile(filepath.Join(dir, "missing.txt"), map[string]bool{"203.0.113.4": true})

	// Nothing to compact: no blocklist and no temp file appear.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("compacting a missing file created %d entries, want 0", len(entries))
	}
}

// --- ThreatDB.Lookup --------------------------------------------------

func newTestThreatDB(t *testing.T) *ThreatDB {
	t.Helper()
	dir := t.TempDir()
	return &ThreatDB{
		badIPs:        make(map[string]string),
		badIPExpiry:   make(map[string]time.Time),
		whitelist:     make(map[string]bool),
		whitelistMeta: make(map[string]*whitelistEntry),
		dbPath:        dir,
	}
}

func TestThreatDBLookupExactMatch(t *testing.T) {
	db := newTestThreatDB(t)
	db.badIPs["203.0.113.5"] = "spamhaus-drop"

	source, ok := db.Lookup("203.0.113.5")
	if !ok || source != "spamhaus-drop" {
		t.Errorf("Lookup(hit) = (%q, %v), want (spamhaus-drop, true)", source, ok)
	}
}

func TestThreatDBLookupMiss(t *testing.T) {
	db := newTestThreatDB(t)
	_, ok := db.Lookup("203.0.113.99")
	if ok {
		t.Errorf("unknown IP should miss, got true")
	}
}

func TestThreatDBLookupWhitelistedOverride(t *testing.T) {
	db := newTestThreatDB(t)
	db.badIPs["203.0.113.5"] = "spamhaus-drop"
	db.whitelist["203.0.113.5"] = true

	_, ok := db.Lookup("203.0.113.5")
	if ok {
		t.Errorf("whitelisted IP should not match even if on blocklist")
	}
}

func TestThreatDBLookupCIDRMatch(t *testing.T) {
	db := newTestThreatDB(t)
	_, cidr, _ := net.ParseCIDR("198.51.100.0/24")
	db.badNets = []*net.IPNet{cidr}

	source, ok := db.Lookup("198.51.100.42")
	if !ok || source != "threat-feed-cidr" {
		t.Errorf("CIDR match = (%q, %v), want (threat-feed-cidr, true)", source, ok)
	}
}

func TestThreatDBLookupCIDRNonMatch(t *testing.T) {
	db := newTestThreatDB(t)
	_, cidr, _ := net.ParseCIDR("198.51.100.0/24")
	db.badNets = []*net.IPNet{cidr}

	_, ok := db.Lookup("203.0.113.1")
	if ok {
		t.Errorf("out-of-range IP should not match CIDR")
	}
}

func TestThreatDBLookupInvalidIP(t *testing.T) {
	db := newTestThreatDB(t)
	_, cidr, _ := net.ParseCIDR("198.51.100.0/24")
	db.badNets = []*net.IPNet{cidr}

	_, ok := db.Lookup("not-an-ip")
	if ok {
		t.Errorf("invalid IP string should not match anything")
	}
}

// --- AddPermanent / RemovePermanent (file fallback) -------------------

func TestThreatDBAddPermanentFileFallback(t *testing.T) {
	db := newTestThreatDB(t)

	db.AddPermanent("203.0.113.5", "bruteforce ssh")

	if src, ok := db.Lookup("203.0.113.5"); !ok || src != "bruteforce ssh" {
		t.Errorf("in-memory lookup after add = (%q, %v)", src, ok)
	}

	data, err := os.ReadFile(filepath.Join(db.dbPath, "permanent.txt"))
	if err != nil {
		t.Fatalf("permanent.txt not written: %v", err)
	}
	if !strings.Contains(string(data), "203.0.113.5") {
		t.Errorf("permanent.txt does not contain IP: %q", data)
	}
	if !strings.Contains(string(data), "bruteforce ssh") {
		t.Errorf("permanent.txt does not contain reason: %q", data)
	}
}

func TestThreatDBAddPermanentDedupesExisting(t *testing.T) {
	db := newTestThreatDB(t)
	db.AddPermanent("203.0.113.5", "first reason")
	db.AddPermanent("203.0.113.5", "second reason")

	data, _ := os.ReadFile(filepath.Join(db.dbPath, "permanent.txt"))
	// Dedup path returns before writing, so only the first AddPermanent
	// persists — file should contain a single line with the first reason.
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 {
		t.Errorf("expected 1 persisted line, got %d: %v", len(lines), lines)
	}
	// In-memory value should be updated to the latest reason, though.
	if src, _ := db.Lookup("203.0.113.5"); src != "second reason" {
		t.Errorf("in-memory reason = %q, want second reason", src)
	}
}

func TestThreatDBAddPermanentFileFallbackPersistsOverFeedEvidence(t *testing.T) {
	db := newTestThreatDB(t)
	ip := "203.0.113.55"
	db.badIPs[ip] = "cins-army"
	db.feedIPs = map[string]map[string]struct{}{
		"cins-army": {ip: {}},
	}

	db.AddPermanent(ip, "operator block")

	data, err := os.ReadFile(filepath.Join(db.dbPath, "permanent.txt"))
	if err != nil {
		t.Fatalf("permanent.txt not written: %v", err)
	}
	if !strings.Contains(string(data), ip) || !strings.Contains(string(data), "operator block") {
		t.Fatalf("permanent.txt missing operator override: %q", data)
	}

	db.RemovePermanent(ip)

	if src, ok := db.Lookup(ip); !ok || src != "cins-army" {
		t.Fatalf("feed evidence hidden after operator removal: (%q, %v)", src, ok)
	}
}

func TestThreatDBRemovePermanentFileFallback(t *testing.T) {
	db := newTestThreatDB(t)
	db.AddPermanent("203.0.113.5", "r1")
	db.AddPermanent("203.0.113.6", "r2")
	db.AddPermanent("203.0.113.7", "r3")

	db.RemovePermanent("203.0.113.6")

	// In-memory gone
	if _, ok := db.Lookup("203.0.113.6"); ok {
		t.Errorf("removed IP still in memory")
	}
	// File rewritten without the removed IP
	data, _ := os.ReadFile(filepath.Join(db.dbPath, "permanent.txt"))
	if strings.Contains(string(data), "203.0.113.6") {
		t.Errorf("removed IP still in file: %q", data)
	}
	if !strings.Contains(string(data), "203.0.113.5") || !strings.Contains(string(data), "203.0.113.7") {
		t.Errorf("surviving IPs missing from file: %q", data)
	}
}

func TestThreatDBRemovePermanentMissingFile(t *testing.T) {
	db := newTestThreatDB(t)
	// No file written; removing should be a no-op, not a panic.
	db.badIPs["203.0.113.5"] = "test"
	db.RemovePermanent("203.0.113.5")
	if _, ok := db.Lookup("203.0.113.5"); ok {
		t.Errorf("in-memory entry not removed")
	}
}

// --- Whitelist operations --------------------------------------------

func TestThreatDBAddWhitelistPermanent(t *testing.T) {
	db := newTestThreatDB(t)
	db.badIPs["203.0.113.5"] = "test"

	db.AddWhitelist("203.0.113.5")

	// Whitelist wins over badIPs — also AddWhitelist deletes from badIPs.
	if _, ok := db.Lookup("203.0.113.5"); ok {
		t.Errorf("whitelisted IP should not be reported as bad")
	}
	if db.badIPs["203.0.113.5"] != "" {
		t.Errorf("AddWhitelist did not delete from badIPs")
	}

	// Persisted to file.
	data, err := os.ReadFile(filepath.Join(db.dbPath, "whitelist.txt"))
	if err != nil {
		t.Fatalf("whitelist.txt not written: %v", err)
	}
	if !strings.Contains(string(data), "203.0.113.5 permanent") {
		t.Errorf("whitelist.txt missing expected line: %q", data)
	}
}

func TestThreatDBTempWhitelistTTL(t *testing.T) {
	db := newTestThreatDB(t)
	db.TempWhitelist("203.0.113.5", 1*time.Hour)

	entry := db.whitelistMeta["203.0.113.5"]
	if entry == nil {
		t.Fatal("TempWhitelist did not store metadata")
	}
	if entry.ExpiresAt.IsZero() {
		t.Error("TempWhitelist should set ExpiresAt")
	}
	if time.Until(entry.ExpiresAt) > 1*time.Hour+time.Minute {
		t.Errorf("expiry too far out: %v", entry.ExpiresAt)
	}

	// File encoded with expires=...
	data, _ := os.ReadFile(filepath.Join(db.dbPath, "whitelist.txt"))
	if !strings.Contains(string(data), "expires=") {
		t.Errorf("whitelist.txt should encode expires=: %q", data)
	}
}

func TestThreatDBRemoveWhitelist(t *testing.T) {
	db := newTestThreatDB(t)
	db.AddWhitelist("203.0.113.5")
	db.AddWhitelist("203.0.113.6")

	db.RemoveWhitelist("203.0.113.5")
	if db.whitelist["203.0.113.5"] {
		t.Error("removed IP still whitelisted in memory")
	}
	if !db.whitelist["203.0.113.6"] {
		t.Error("unrelated IP was also removed")
	}

	// File rewritten without the removed IP.
	data, _ := os.ReadFile(filepath.Join(db.dbPath, "whitelist.txt"))
	if strings.Contains(string(data), "203.0.113.5") {
		t.Errorf("removed IP still in file: %q", data)
	}
}

func TestThreatDBPruneExpiredWhitelist(t *testing.T) {
	db := newTestThreatDB(t)
	// Permanent entry — must survive.
	db.AddWhitelist("203.0.113.1")
	// Expired temp entry — must be pruned.
	db.whitelist["203.0.113.2"] = true
	db.whitelistMeta["203.0.113.2"] = &whitelistEntry{ExpiresAt: time.Now().Add(-1 * time.Minute)}
	// Future temp entry — must survive.
	db.whitelist["203.0.113.3"] = true
	db.whitelistMeta["203.0.113.3"] = &whitelistEntry{ExpiresAt: time.Now().Add(1 * time.Hour)}

	pruned := db.PruneExpiredWhitelist()
	if pruned != 1 {
		t.Errorf("pruned = %d, want 1", pruned)
	}
	if !db.whitelist["203.0.113.1"] {
		t.Error("permanent entry pruned by mistake")
	}
	if db.whitelist["203.0.113.2"] {
		t.Error("expired entry not pruned")
	}
	if !db.whitelist["203.0.113.3"] {
		t.Error("unexpired temp entry pruned by mistake")
	}
}

func TestThreatDBWhitelistEndRestoresFeedEvidence(t *testing.T) {
	const ip = "203.0.113.9"
	ends := map[string]func(*ThreatDB){
		"removed": func(db *ThreatDB) { db.RemoveWhitelist(ip) },
		"expired": func(db *ThreatDB) {
			db.whitelistMeta[ip].ExpiresAt = time.Now().Add(-time.Minute)
			db.PruneExpiredWhitelist()
		},
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			db := newTestThreatDB(t)
			db.feedIPs = map[string]map[string]struct{}{"spamhaus-drop": {ip: {}}}
			db.badIPs[ip] = "spamhaus-drop"

			db.TempWhitelist(ip, time.Hour)
			if _, ok := db.Lookup(ip); ok {
				t.Fatal("whitelisted address still flagged")
			}
			end(db)
			if source, ok := db.Lookup(ip); !ok || source != "spamhaus-drop" {
				t.Errorf("Lookup after the whitelist entry ended = (%q, %v), want the feed", source, ok)
			}
		})
	}
	t.Run("newer local evidence stays", func(t *testing.T) {
		db := newTestThreatDB(t)
		db.feedIPs = map[string]map[string]struct{}{"spamhaus-drop": {ip: {}}}
		db.AddWhitelist(ip)
		db.AddPermanent(ip, "operator block")
		db.RemoveWhitelist(ip)
		if source, _ := db.Lookup(ip); source != "operator block" {
			t.Errorf("source = %q, want the operator block", source)
		}
	})
}

func TestThreatDBPruneExpiredWhitelistNoop(t *testing.T) {
	db := newTestThreatDB(t)
	db.AddWhitelist("203.0.113.1")
	if got := db.PruneExpiredWhitelist(); got != 0 {
		t.Errorf("no expired entries should return 0, got %d", got)
	}
}

func TestThreatDBWhitelistedIPs(t *testing.T) {
	db := newTestThreatDB(t)
	db.AddWhitelist("203.0.113.3")
	db.AddWhitelist("203.0.113.1")
	db.TempWhitelist("203.0.113.2", 1*time.Hour)

	list := db.WhitelistedIPs()
	if len(list) != 3 {
		t.Fatalf("got %d, want 3", len(list))
	}
	// Sorted order
	want := []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"}
	for i, w := range want {
		if list[i].IP != w {
			t.Errorf("index %d: got %q, want %q", i, list[i].IP, w)
		}
	}
	// 203.0.113.2 is the temp one
	if list[1].Permanent {
		t.Errorf("index 1 should be temporary")
	}
	if list[1].ExpiresAt == nil {
		t.Errorf("temp entry should have ExpiresAt set")
	}
	if !list[0].Permanent || !list[2].Permanent {
		t.Errorf("permanent entries should be marked Permanent=true")
	}
}

// --- saveWhitelistFile / loadPersistedWhitelist round-trip ------------

func TestThreatDBWhitelistRoundTrip(t *testing.T) {
	dir := t.TempDir()
	db := &ThreatDB{
		badIPs:        make(map[string]string),
		whitelist:     make(map[string]bool),
		whitelistMeta: make(map[string]*whitelistEntry),
		dbPath:        dir,
	}
	db.AddWhitelist("203.0.113.1")
	db.TempWhitelist("203.0.113.2", 2*time.Hour)

	// Fresh DB reading the same file.
	db2 := &ThreatDB{
		badIPs:        make(map[string]string),
		whitelist:     make(map[string]bool),
		whitelistMeta: make(map[string]*whitelistEntry),
		dbPath:        dir,
	}
	db2.loadPersistedWhitelist()

	if !db2.whitelist["203.0.113.1"] {
		t.Error("permanent entry not reloaded")
	}
	if !db2.whitelist["203.0.113.2"] {
		t.Error("temp entry not reloaded")
	}
	if meta := db2.whitelistMeta["203.0.113.2"]; meta == nil || meta.ExpiresAt.IsZero() {
		t.Error("temp entry expiry not reloaded")
	}
	if meta := db2.whitelistMeta["203.0.113.1"]; meta == nil || !meta.ExpiresAt.IsZero() {
		t.Error("permanent entry should have zero ExpiresAt")
	}
}

func TestThreatDBLoadPersistedWhitelistSkipsExpired(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "whitelist.txt")
	// Write by hand: one permanent, one expired, one future.
	content := "203.0.113.1 permanent\n" +
		"203.0.113.2 expires=" + time.Now().Add(-1*time.Hour).Format(time.RFC3339) + "\n" +
		"203.0.113.3 expires=" + time.Now().Add(1*time.Hour).Format(time.RFC3339) + "\n" +
		"# comment\n" +
		"\n" +
		"not-an-ip\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}

	db := &ThreatDB{
		badIPs:    make(map[string]string),
		whitelist: make(map[string]bool),
		dbPath:    dir,
	}
	db.loadPersistedWhitelist()

	if !db.whitelist["203.0.113.1"] {
		t.Error("permanent entry not loaded")
	}
	if db.whitelist["203.0.113.2"] {
		t.Error("expired entry should have been skipped")
	}
	if !db.whitelist["203.0.113.3"] {
		t.Error("future entry not loaded")
	}
	if db.whitelist["not-an-ip"] {
		t.Error("invalid IP should be skipped")
	}
}

func TestThreatDBLoadPersistedWhitelistMissingFile(t *testing.T) {
	db := &ThreatDB{
		badIPs:    make(map[string]string),
		whitelist: make(map[string]bool),
		dbPath:    t.TempDir(),
	}
	// Should not panic.
	db.loadPersistedWhitelist()
	if len(db.whitelist) != 0 {
		t.Errorf("empty load should leave whitelist empty, got %v", db.whitelist)
	}
}

// --- Count / Stats / FeedsStale ---------------------------------------

func TestThreatDBCount(t *testing.T) {
	db := newTestThreatDB(t)
	db.badIPs["203.0.113.1"] = "a"
	db.badIPs["203.0.113.2"] = "b"
	_, cidr, _ := net.ParseCIDR("198.51.100.0/24")
	db.badNets = []*net.IPNet{cidr}

	if got := db.Count(); got != 3 {
		t.Errorf("Count = %d, want 3", got)
	}
}

func TestThreatDBStats(t *testing.T) {
	db := newTestThreatDB(t)
	db.badIPs["203.0.113.1"] = "a"
	db.whitelist["203.0.113.9"] = true
	db.PermanentCount = 5
	db.FeedIPCount = 100
	db.FeedNetCount = 20
	db.LastFeedUpdate = time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)

	s := db.Stats()
	if s["permanent_ips"].(int) != 5 {
		t.Errorf("permanent_ips = %v", s["permanent_ips"])
	}
	if s["feed_ips"].(int) != 100 {
		t.Errorf("feed_ips = %v", s["feed_ips"])
	}
	if s["feed_cidrs"].(int) != 20 {
		t.Errorf("feed_cidrs = %v", s["feed_cidrs"])
	}
	if s["total"].(int) != 1 {
		t.Errorf("total = %v", s["total"])
	}
	if s["whitelist"].(int) != 1 {
		t.Errorf("whitelist = %v", s["whitelist"])
	}
	if got, _ := s["last_update"].(time.Time); !got.Equal(db.LastFeedUpdate) {
		t.Errorf("last_update = %v", s["last_update"])
	}
}

func TestThreatDBFeedsStaleZeroTime(t *testing.T) {
	db := newTestThreatDB(t)
	// Both zero → stale.
	if !db.FeedsStale() {
		t.Error("uninitialized feeds should be stale")
	}
}

func TestThreatDBFeedsStaleRecent(t *testing.T) {
	db := newTestThreatDB(t)
	db.LastUpdated = time.Now().Add(-1 * time.Hour)
	if db.FeedsStale() {
		t.Error("recently updated feeds should not be stale")
	}
}

func TestThreatDBFeedsStaleOldLastUpdated(t *testing.T) {
	db := newTestThreatDB(t)
	db.LastUpdated = time.Now().Add(-8 * 24 * time.Hour)
	if !db.FeedsStale() {
		t.Error("8-day-old feeds should be stale")
	}
}

func TestThreatDBFeedsStaleLegacyLastUpdate(t *testing.T) {
	db := newTestThreatDB(t)
	// LastUpdated zero, lastUpdate recent → not stale.
	db.lastUpdate = time.Now().Add(-1 * time.Hour)
	if db.FeedsStale() {
		t.Error("recent lastUpdate should not be stale when LastUpdated is zero")
	}
}

// --- loadPermanentBlocklist -------------------------------------------

func TestThreatDBLoadPermanentBlocklistFileFallback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "permanent.txt")
	content := "# header\n" +
		"203.0.113.1 # reason one\n" +
		"203.0.113.2 # reason two\n" +
		"203.0.113.1 # dup dropped\n" +
		"\n" +
		"not-an-ip\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}

	db := &ThreatDB{
		badIPs:    make(map[string]string),
		whitelist: make(map[string]bool),
		dbPath:    dir,
	}
	db.loadPermanentBlocklist()

	if db.badIPs["203.0.113.1"] != "permanent-blocklist" {
		t.Errorf("first IP not loaded as permanent-blocklist, got %q", db.badIPs["203.0.113.1"])
	}
	if db.badIPs["203.0.113.2"] != "permanent-blocklist" {
		t.Errorf("second IP not loaded")
	}
	if db.PermanentCount != 2 {
		t.Errorf("PermanentCount = %d, want 2", db.PermanentCount)
	}
}

func TestThreatDBLoadPermanentBlocklistMissingFile(t *testing.T) {
	db := &ThreatDB{
		badIPs: make(map[string]string),
		dbPath: t.TempDir(),
	}
	db.loadPermanentBlocklist()
	if db.PermanentCount != 0 {
		t.Errorf("PermanentCount should be 0 for missing file, got %d", db.PermanentCount)
	}
}

// --- loadFeedCache ----------------------------------------------------

func TestThreatDBLoadFeedCacheReadsTimestampAndFeeds(t *testing.T) {
	dir := t.TempDir()
	ts := time.Date(2026, 4, 10, 9, 0, 0, 0, time.UTC).Format(time.RFC3339)
	if err := os.WriteFile(filepath.Join(dir, "last_update"), []byte(ts), 0600); err != nil {
		t.Fatalf("write last_update: %v", err)
	}
	// Write a cache file for the first real feed name so loadFeedCache picks it
	// up. The cache must hold at least the feed's minimum entry count, or the
	// loader treats it as a truncated write and ignores it.
	feedName := threatFeeds[0].name
	lines := make([]string, 0, feedMinEntries[feedName])
	for i := 0; i < feedMinEntries[feedName]; i++ {
		lines = append(lines, fmt.Sprintf("203.0.113.%d", i))
	}
	saveLines(filepath.Join(dir, feedName+".txt"), lines)

	db := &ThreatDB{
		badIPs: make(map[string]string),
		dbPath: dir,
	}
	db.loadFeedCache()

	if db.LastUpdated.IsZero() {
		t.Error("LastUpdated not set from last_update file")
	}
	if src, ok := db.badIPs["203.0.113.5"]; !ok || src != feedName {
		t.Errorf("feed IP not loaded with source %q, got %q", feedName, src)
	}
	if db.FeedIPCount != len(lines) {
		t.Errorf("FeedIPCount = %d, want %d", db.FeedIPCount, len(lines))
	}
}

func TestThreatDBLoadFeedCacheEmptyDir(t *testing.T) {
	// No last_update, no cache files — should not panic, leave zeros.
	db := &ThreatDB{
		badIPs: make(map[string]string),
		dbPath: t.TempDir(),
	}
	db.loadFeedCache()
	if !db.LastUpdated.IsZero() {
		t.Error("LastUpdated should remain zero")
	}
	if db.FeedIPCount != 0 {
		t.Errorf("FeedIPCount = %d, want 0", db.FeedIPCount)
	}
}

// --- UpdateFeeds failure resilience + cache persistence ----------------

// fakeFeedHandler serves per-path feed bodies. Paths without a body return
// HTTP 500 so tests can simulate individual feed outages between update
// rounds by deleting map entries.
type fakeFeedHandler struct {
	body map[string]string
}

func (h *fakeFeedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, ok := h.body[r.URL.Path]
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_, _ = w.Write([]byte(body))
}

// setTestThreatFeeds swaps the package feed list for two local test feeds.
// Neither has a feedMinEntries threshold, so any entry count validates.
func setTestThreatFeeds(t *testing.T) {
	t.Helper()
	old := threatFeeds
	threatFeeds = []struct {
		name string
		url  string
	}{
		{"feed-a", "http://feeds.csm.test/a"},
		{"feed-b", "http://feeds.csm.test/b"},
	}
	t.Cleanup(func() { threatFeeds = old })
}

// rewindFeedUpdateWindow backdates lastUpdate past the 20h skip window so a
// test can run UpdateFeeds again immediately.
func rewindFeedUpdateWindow(db *ThreatDB) time.Time {
	rewound := time.Now().Add(-21 * time.Hour)
	db.mu.Lock()
	db.lastUpdate = rewound
	db.mu.Unlock()
	return rewound
}

func TestUpdateFeedsFailedFeedKeepsPreviousData(t *testing.T) {
	setTestThreatFeeds(t)
	handler := &fakeFeedHandler{body: map[string]string{
		"/a": "203.0.113.10\n198.51.100.0/24\n",
		"/b": "203.0.113.20\n192.0.2.0/26\n",
	}}
	withDefaultHTTPTransport(t, handler)

	db := newTestThreatDB(t)
	if err := db.UpdateFeeds(); err != nil {
		t.Fatalf("round 1 UpdateFeeds: %v", err)
	}
	if _, ok := db.Lookup("203.0.113.10"); !ok {
		t.Fatal("round 1: feed-a IP not loaded")
	}

	// Round 2: feed-a is down, feed-b serves fresh data.
	rewindFeedUpdateWindow(db)
	delete(handler.body, "/a")
	handler.body["/b"] = "203.0.113.21\n192.0.2.64/26\n"
	if err := db.UpdateFeeds(); err != nil {
		t.Fatalf("round 2 UpdateFeeds: %v", err)
	}

	// feed-a coverage must survive its outage.
	if src, ok := db.Lookup("203.0.113.10"); !ok || src != "feed-a" {
		t.Errorf("failed feed's IP lost: (%q, %v), want (feed-a, true)", src, ok)
	}
	if _, ok := db.Lookup("198.51.100.42"); !ok {
		t.Error("failed feed's CIDR lost")
	}
	// feed-b must be fully replaced by its fresh download.
	if _, ok := db.Lookup("203.0.113.20"); ok {
		t.Error("successful feed's stale IP not replaced")
	}
	if src, ok := db.Lookup("203.0.113.21"); !ok || src != "feed-b" {
		t.Errorf("successful feed's fresh IP missing: (%q, %v)", src, ok)
	}
	if _, ok := db.Lookup("192.0.2.1"); ok {
		t.Error("successful feed's stale CIDR not replaced")
	}
	if _, ok := db.Lookup("192.0.2.70"); !ok {
		t.Error("successful feed's fresh CIDR missing")
	}
}

func TestUpdateFeedsRetriesAfterClockMovesBeforeLastRefresh(t *testing.T) {
	setTestThreatFeeds(t)
	calls := 0
	withDefaultHTTPTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte("203.0.113.10\n"))
	}))

	db := newTestThreatDB(t)
	db.lastUpdate = time.Now().Add(24 * time.Hour)
	if err := db.UpdateFeeds(); err != nil {
		t.Fatalf("UpdateFeeds: %v", err)
	}
	if calls != len(threatFeeds) {
		t.Fatalf("feed calls = %d, want %d after backward clock step", calls, len(threatFeeds))
	}
	if db.lastUpdate.After(time.Now().Add(time.Minute)) {
		t.Fatalf("lastUpdate remained in the future after refresh: %v", db.lastUpdate)
	}
}

func TestUpdateFeedsAllFailedRetainsDataAndRetries(t *testing.T) {
	setTestThreatFeeds(t)
	handler := &fakeFeedHandler{body: map[string]string{
		"/a": "203.0.113.10\n198.51.100.0/24\n",
		"/b": "203.0.113.20\n",
	}}
	withDefaultHTTPTransport(t, handler)

	db := newTestThreatDB(t)
	if err := db.UpdateFeeds(); err != nil {
		t.Fatalf("round 1 UpdateFeeds: %v", err)
	}
	tsBefore, _ := os.ReadFile(filepath.Join(db.dbPath, "last_update"))

	// Round 2: total outage.
	rewound := rewindFeedUpdateWindow(db)
	delete(handler.body, "/a")
	delete(handler.body, "/b")
	if err := db.UpdateFeeds(); err == nil {
		t.Error("expected error when every feed fails")
	}

	// Previous data fully intact.
	if _, ok := db.Lookup("203.0.113.10"); !ok {
		t.Error("feed-a IP lost after total feed outage")
	}
	if _, ok := db.Lookup("198.51.100.42"); !ok {
		t.Error("feed-a CIDR lost after total feed outage")
	}
	if _, ok := db.Lookup("203.0.113.20"); !ok {
		t.Error("feed-b IP lost after total feed outage")
	}

	// lastUpdate must not advance: the next cycle has to retry.
	db.mu.RLock()
	after := db.lastUpdate
	db.mu.RUnlock()
	if !after.Equal(rewound) {
		t.Errorf("lastUpdate advanced on total failure: %v -> %v", rewound, after)
	}
	tsAfter, _ := os.ReadFile(filepath.Join(db.dbPath, "last_update"))
	if string(tsBefore) != string(tsAfter) {
		t.Errorf("last_update file rewritten on total failure: %q -> %q", tsBefore, tsAfter)
	}

	// Round 3: feeds recover; the retry must not sit in the 20h skip window.
	handler.body["/a"] = "203.0.113.11\n"
	handler.body["/b"] = "203.0.113.21\n"
	if err := db.UpdateFeeds(); err != nil {
		t.Fatalf("round 3 UpdateFeeds: %v", err)
	}
	if _, ok := db.Lookup("203.0.113.11"); !ok {
		t.Error("retry after outage did not refresh feed data (update was skipped)")
	}
}

func TestUpdateFeedsOverlappingIPSurvivesLaterFeedDrop(t *testing.T) {
	setTestThreatFeeds(t)
	handler := &fakeFeedHandler{body: map[string]string{
		"/a": "203.0.113.10\n",
		"/b": "203.0.113.99\n",
	}}
	withDefaultHTTPTransport(t, handler)

	db := newTestThreatDB(t)
	if err := db.UpdateFeeds(); err != nil {
		t.Fatalf("round 1 UpdateFeeds: %v", err)
	}

	// Round 2: feed-b is down while feed-a starts carrying feed-b's IP.
	rewindFeedUpdateWindow(db)
	handler.body["/a"] = "203.0.113.10\n203.0.113.99\n"
	delete(handler.body, "/b")
	if err := db.UpdateFeeds(); err != nil {
		t.Fatalf("round 2 UpdateFeeds: %v", err)
	}
	if _, ok := db.Lookup("203.0.113.99"); !ok {
		t.Fatal("overlapping IP missing after feed-a picked it up")
	}

	// Round 3: feed-b recovers without that IP while feed-a is down. The
	// address must stay blocked from feed-a's last successful refresh.
	rewindFeedUpdateWindow(db)
	delete(handler.body, "/a")
	handler.body["/b"] = "203.0.113.20\n"
	if err := db.UpdateFeeds(); err != nil {
		t.Fatalf("round 3 UpdateFeeds: %v", err)
	}
	if src, ok := db.Lookup("203.0.113.99"); !ok || src != "feed-a" {
		t.Errorf("overlapping IP lost after feed-b dropped it: (%q, %v)", src, ok)
	}
}

func TestFeedCacheNetsSurviveRestart(t *testing.T) {
	setTestThreatFeeds(t)
	handler := &fakeFeedHandler{body: map[string]string{
		"/a": "203.0.113.10\n198.51.100.0/24\n2001:db8:bad::/48\n",
		"/b": "203.0.113.20\n",
	}}
	withDefaultHTTPTransport(t, handler)

	dir := t.TempDir()
	db := &ThreatDB{badIPs: make(map[string]string), whitelist: make(map[string]bool), dbPath: dir}
	if err := db.UpdateFeeds(); err != nil {
		t.Fatalf("UpdateFeeds: %v", err)
	}

	// Simulate a daemon restart: fresh DB loading the same cache directory.
	db2 := &ThreatDB{badIPs: make(map[string]string), whitelist: make(map[string]bool), dbPath: dir}
	db2.loadFeedCache()

	if src, ok := db2.Lookup("203.0.113.10"); !ok || src != "feed-a" {
		t.Errorf("cached IP not reloaded: (%q, %v)", src, ok)
	}
	if _, ok := db2.Lookup("198.51.100.42"); !ok {
		t.Error("cached IPv4 CIDR not reloaded after restart")
	}
	if _, ok := db2.Lookup("2001:db8:bad::1"); !ok {
		t.Error("cached IPv6 CIDR not reloaded after restart")
	}
	if db2.FeedNetCount != 2 {
		t.Errorf("FeedNetCount = %d, want 2", db2.FeedNetCount)
	}
	if db2.FeedIPCount != 2 {
		t.Errorf("FeedIPCount = %d, want 2", db2.FeedIPCount)
	}
	if _, ok := db2.badIPs["198.51.100.0/24"]; ok {
		t.Error("CIDR line leaked into badIPs as literal key")
	}

	// A feed outage after restart must still retain the cache-loaded nets.
	rewindFeedUpdateWindow(db2)
	delete(handler.body, "/a")
	if err := db2.UpdateFeeds(); err != nil {
		t.Fatalf("post-restart UpdateFeeds: %v", err)
	}
	if _, ok := db2.Lookup("198.51.100.42"); !ok {
		t.Error("cache-loaded CIDR lost when its feed failed post-restart")
	}
}

func TestLoadFeedCacheLegacyIPOnlyFile(t *testing.T) {
	setTestThreatFeeds(t)
	dir := t.TempDir()
	// Old-format cache: plain IP lines only, no CIDR entries.
	saveLines(filepath.Join(dir, "feed-a.txt"), []string{"203.0.113.50", "203.0.113.51"})

	db := &ThreatDB{badIPs: make(map[string]string), dbPath: dir}
	db.loadFeedCache()

	if src, ok := db.Lookup("203.0.113.50"); !ok || src != "feed-a" {
		t.Errorf("legacy cached IP not loaded: (%q, %v)", src, ok)
	}
	if db.FeedIPCount != 2 {
		t.Errorf("FeedIPCount = %d, want 2", db.FeedIPCount)
	}
	if db.FeedNetCount != 0 || len(db.badNets) != 0 {
		t.Errorf("legacy cache should produce no nets, got count=%d nets=%v", db.FeedNetCount, db.badNets)
	}
}
