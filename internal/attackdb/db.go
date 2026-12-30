package attackdb

import (
	"bufio"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
)

// AttackType categorises observed attacks for grouping and scoring.
type AttackType string

const (
	AttackBruteForce  AttackType = "brute_force"
	AttackWAFBlock    AttackType = "waf_block"
	AttackWebshell    AttackType = "webshell"
	AttackPhishing    AttackType = "phishing"
	AttackC2          AttackType = "c2"
	AttackRecon       AttackType = "recon"
	AttackSPAM        AttackType = "spam"
	AttackCPanelLogin AttackType = "cpanel_login"
	AttackFileUpload  AttackType = "file_upload"

	// AttackAuthSuccess marks an event that followed a SUCCESSFUL
	// authentication. Recorded for correlation; carries no score.
	AttackAuthSuccess AttackType = "auth_success"
	AttackReputation  AttackType = "reputation"
	AttackOther       AttackType = "other"
)

// attackTypeLabels is how the Web UI names each attack type.
var attackTypeLabels = map[AttackType]string{
	AttackBruteForce:  "Brute Force",
	AttackWAFBlock:    "WAF Block",
	AttackWebshell:    "Web Shell",
	AttackPhishing:    "Phishing",
	AttackC2:          "C2 Communication",
	AttackRecon:       "Reconnaissance",
	AttackSPAM:        "Spam",
	AttackCPanelLogin: "cPanel Login",
	AttackFileUpload:  "File Upload",
	AttackAuthSuccess: "Authenticated Activity",
	AttackReputation:  "Known Malicious IP",
	AttackOther:       "Other",
}

// AttackTypeLabels returns the display label of every attack type, keyed
// by the type's string value.
func AttackTypeLabels() map[string]string {
	out := make(map[string]string, len(attackTypeLabels))
	for typ, label := range attackTypeLabels {
		out[string(typ)] = label
	}
	return out
}

// checkToAttack maps alert.Finding.Check values to attack types.
var checkToAttack = map[string]AttackType{
	// Brute force
	"wp_login_bruteforce":       AttackBruteForce,
	"xmlrpc_abuse":              AttackBruteForce,
	"ftp_bruteforce":            AttackBruteForce,
	"ssh_login_unknown_ip":      AttackBruteForce,
	"webmail_bruteforce":        AttackBruteForce,
	"api_auth_failure":          AttackBruteForce,
	"api_auth_failure_realtime": AttackBruteForce,
	"ftp_auth_failure_realtime": AttackBruteForce,
	"credential_stuffing":       AttackBruteForce,
	"pam_bruteforce":            AttackBruteForce,
	"smtp_bruteforce":           AttackBruteForce,
	"smtp_probe_abuse":          AttackBruteForce,
	"smtp_subnet_spray":         AttackBruteForce,
	"mail_bruteforce":           AttackBruteForce,
	"mail_subnet_spray":         AttackBruteForce,
	"mail_account_compromised":  AttackBruteForce,
	"stalwart_ban":              AttackBruteForce,
	"admin_panel_bruteforce":    AttackBruteForce,

	// File, process, outbound-connection and mail-volume findings carry no
	// attacker source address (their producers set no SourceIP), so they
	// are not mapped: records are keyed on the structured source only.

	// Recon
	"wp_user_enumeration": AttackRecon,
	// HTTP-layer abuse from a single source IP: URL enumeration, request and
	// comment floods, and scanner UA spoofing. Recorded so repeat offenders build
	// local reputation; recon-classed (volume-scored, no brute-force bonus).
	// "http_distributed_flood" is intentionally excluded: it is an aggregate
	// per-vhost finding with no single source IP, so RecordFinding has nothing
	// to attribute it to.
	"http_scanner_profile":        AttackRecon,
	"http_request_flood":          AttackRecon,
	"http_claimed_bot_unverified": AttackRecon,
	"http_ua_spoof":               AttackRecon,
	"wp_comment_flood":            AttackRecon,

	// WAF: only the escalation, raised once a source has earned a block. The
	// single denies and their summaries describe the same requests, and
	// denies also reach ordinary visitors, so counting them would score one
	// piece of traffic twice and customers as attackers.
	"modsec_block_escalation":     AttackWAFBlock,
	"modsec_csm_block_escalation": AttackWAFBlock,

	// cPanel/webmail login
	// Successful, post-authentication events. They are RECORDED, because they
	// are evidence when correlated with other findings on the same account,
	// but they carry no attack weight: scoring them made an account owner an
	// attacker for using cPanel, FTP or File Manager normally. One successful
	// File Manager upload alone added 20 points that never decayed, and the
	// resulting score fed the reputation path that kept re-blocking the owner.
	"cpanel_login":                AttackAuthSuccess,
	"cpanel_login_realtime":       AttackAuthSuccess,
	"webmail_login_realtime":      AttackAuthSuccess,
	"ftp_login":                   AttackAuthSuccess,
	"pam_login":                   AttackAuthSuccess,
	"cpanel_file_upload_realtime": AttackAuthSuccess,
	// cpanel_multi_ip_login names its addresses only in Details, so it has no
	// source to key on.

	// Reputation - known malicious IPs from threat database
	"ip_reputation": AttackReputation,
	// NOTE: "local_threat_score" is intentionally excluded - it is a derived
	// finding, not a raw attack. Recording it would create a feedback loop
	// that inflates EventCount by +1 every 10-minute cycle.
}

// MappedChecks lists every check name the attack database records, sorted.
// The slice is the caller's own copy.
func MappedChecks() []string {
	out := make([]string, 0, len(checkToAttack))
	for name := range checkToAttack {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// AttackTypeFor reports the attack type a check name records under, and
// whether the name is mapped at all.
func AttackTypeFor(check string) (AttackType, bool) {
	kind, ok := checkToAttack[config.CanonicalCheckName(check)]
	return kind, ok
}

// Event is a single observed attack incident.
type Event struct {
	Timestamp  time.Time  `json:"ts"`
	IP         string     `json:"ip"`
	AttackType AttackType `json:"type"`
	CheckName  string     `json:"check"`
	Severity   int        `json:"sev"`
	Account    string     `json:"account,omitempty"`
	Message    string     `json:"msg,omitempty"`
}

// IPRecord is the per-IP aggregated intelligence record.
type IPRecord struct {
	IP                  string             `json:"ip"`
	FirstSeen           time.Time          `json:"first_seen"`
	LastSeen            time.Time          `json:"last_seen"`
	EventCount          int                `json:"event_count"`
	AttackCounts        map[AttackType]int `json:"attack_counts"`
	Accounts            map[string]int     `json:"accounts"`
	AuthSuccessAccounts map[string]int     `json:"auth_success_accounts,omitempty"`
	ThreatScore         int                `json:"threat_score"`
	AutoBlocked         bool               `json:"auto_blocked"`
	Mail                *MailEvidence      `json:"mail,omitempty"`
	// SpamNetwork names the /64 record a lookup took the spam evidence from.
	// Only LookupIP sets it; it is never stored.
	SpamNetwork string `json:"spam_network,omitempty"`
	// Log positions belong to persisted state, never to the Threat API.
	wafObservations map[string]time.Time
}

// DB is the in-memory attack database backed by JSON files.
type DB struct {
	flushMu          sync.Mutex
	mu               sync.RWMutex
	records          map[string]*IPRecord
	pendingWAF       map[string]*pendingWAF
	deletedIPs       map[string]struct{}
	dirtyIPs         map[string]struct{}
	pendingEvents    []Event
	eventHealthOnce  sync.Once
	eventQueue       *eventQueue
	openEvents       func(string) (io.WriteCloser, error)
	recordHealthOnce sync.Once
	recordQueue      *recordQueue
	saveRecord       func(*store.IPRecordTx, store.IPRecord) error
	deleteRecord     func(*store.IPRecordTx, string) error
	updateRecords    func(*store.DB, func(*store.IPRecordTx) error) error
	writeRecords     func(string, []byte) error
	dbPath           string
	dirty            bool
	stopCh           chan struct{}
	wg               sync.WaitGroup

	// Spam-evidence budget, under mu. mailOnlyCount is never below the number
	// of mail-only records. It also counts records with temporary login
	// protection; mailAuthTimes indexes their clocks. Operator removals leave
	// both counts too high until a pass, a load or a prune recounts.
	mailBudget       int
	mailAuthTimes    []time.Time
	mailOnlyCount    int
	mailEvicted      int
	mailEvictPending int          // evicted since the last report
	mailEvictReport  time.Time    // when an eviction was last reported
	mailEvictNetwork netip.Prefix // most crowded covering network when the last evicting pass began
	mailEvictCrowd   int          // mail-only records it held
}

// markDirtyLocked records that ip's record changed and must be persisted on the
// next flush. The caller must hold db.mu. dirty stays as the flush gate so
// Flush keeps its existing "anything to write?" check.
func (db *DB) markDirtyLocked(ip string) {
	if db.dirtyIPs == nil {
		db.dirtyIPs = make(map[string]struct{})
	}
	db.dirtyIPs[ip] = struct{}{}
	db.dirty = true
	db.queueRecordLocked(ip)
}

func (db *DB) markDeletedLocked(ip string) {
	if db.deletedIPs == nil {
		db.deletedIPs = make(map[string]struct{})
	}
	db.deletedIPs[ip] = struct{}{}
	delete(db.dirtyIPs, ip)
	db.dirty = true
	db.queueRecordLocked(ip)
}

var (
	globalDB   *DB
	globalMu   sync.Mutex
	dbInitOnce sync.Once
)

// Init initializes the global attack database.
func Init(statePath string) *DB {
	dbInitOnce.Do(func() {
		dbPath := statePath + "/attack_db"
		_ = os.MkdirAll(dbPath, 0700)

		db := &DB{
			records:    make(map[string]*IPRecord),
			deletedIPs: make(map[string]struct{}),
			dbPath:     dbPath,
			stopCh:     make(chan struct{}),
		}
		db.SetMailBudget(DefaultMailBudget)
		db.load()
		db.pruneExpired()

		// Background saver - flush dirty records every 30 seconds
		db.wg.Add(1)
		go db.backgroundSaver()

		globalDB = db
	})
	return globalDB
}

// SeedFromPermanentBlocklist imports IPs from the threat DB permanent blocklist
// into the attack database. These are IPs that already attacked and were auto-blocked.
// Only imports IPs not already in the attack DB.
func (db *DB) SeedFromPermanentBlocklist(statePath string) int {
	path := statePath + "/threat_db/permanent.txt"
	// #nosec G304 -- fixed filename under operator-configured statePath.
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer func() { _ = f.Close() }()

	imported := 0
	now := time.Now()
	scanner := bufio.NewScanner(f)
	db.mu.Lock()
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		ip := fields[0]
		if net.ParseIP(ip) == nil {
			continue
		}
		if _, exists := db.records[ip]; exists {
			continue // already tracked
		}

		// Extract reason from comment: "1.2.3.4 # reason [date]"
		reason := "auto-blocked (historical)"
		if idx := strings.Index(line, "# "); idx > 0 {
			reason = strings.TrimSpace(line[idx+2:])
		}

		db.records[ip] = &IPRecord{
			IP:           ip,
			FirstSeen:    now,
			LastSeen:     now,
			EventCount:   1,
			AttackCounts: map[AttackType]int{AttackOther: 1},
			Accounts:     make(map[string]int),
			AutoBlocked:  true,
		}
		db.records[ip].ThreatScore = ComputeScore(db.records[ip])

		db.queueEventLocked(Event{
			Timestamp:  now,
			IP:         ip,
			AttackType: AttackOther,
			CheckName:  "permanent_blocklist_import",
			Severity:   2,
			Message:    truncate(reason, 200),
		})
		delete(db.deletedIPs, ip)
		db.markDirtyLocked(ip)
		imported++
	}
	db.mu.Unlock()
	return imported
}

// Global returns the global attack database instance.
func Global() *DB {
	globalMu.Lock()
	defer globalMu.Unlock()
	return globalDB
}

// SetGlobal overrides the global attack database. Mirrors
// store.SetGlobal: production wires globalDB exactly once via Init;
// tests use this to install a pre-seeded DB without touching the
// sync.Once-guarded Init path.
func SetGlobal(db *DB) {
	globalMu.Lock()
	globalDB = db
	globalMu.Unlock()
}

// NewForTest builds a bare in-memory DB pre-populated with the given
// records. No backgroundSaver is started (no goroutines to clean up),
// no disk path is configured. Reserved for unit tests; production
// wiring stays on Init. Records are deep-copied so a later mutation
// to the caller's map (including its nested AttackCounts / Accounts
// maps) cannot bleed into the DB.
func NewForTest(records map[string]*IPRecord) *DB {
	db := &DB{
		records:    make(map[string]*IPRecord, len(records)),
		deletedIPs: make(map[string]struct{}),
		stopCh:     make(chan struct{}),
	}
	for k, v := range records {
		db.records[k] = cloneIPRecord(v)
	}
	db.recountMailOnlyLocked()
	return db
}

// A parked finding may predate the restart even without a backlog stamp.
// Reading a delayed log must not refresh its evidence either.
func wafObservationKey(f alert.Finding, now time.Time) string {
	if f.ScanCarryForward {
		return ""
	}
	for _, at := range []time.Time{f.Timestamp, f.LogReplayAt, f.Observation.ObservedAt} {
		if !at.IsZero() && (at.After(now) || now.Sub(at) >= admission.RootFreshness) {
			return ""
		}
	}
	// The watcher can read the same record again with a new receipt time.
	// An undated live line has no cursor, but retains its ID when parked.
	if o := f.Observation; o.Stream != "" && o.Cursor != "" {
		return o.Stream + "/" + o.Cursor
	}
	return alert.FindingID(f)
}

// RecordFinding records an attack event from a finding.
// Fire-and-forget: never blocks, never panics.
func (db *DB) RecordFinding(f alert.Finding) {
	// FTP file lines, resolving-mode journal entries and haproxy's rewritten
	// log can name an attacker-chosen address. Alert history retains them, but
	// local reputation must not turn them into evidence against that address.
	switch f.Observation.Producer {
	case "ftp_log", "ftp_scan", "haproxy_rewritten":
		return
	}
	attackType, ok := AttackTypeFor(f.Check)
	if !ok {
		return // not an attack-related check
	}

	ip := extractFindingIP(f)
	if ip == "" {
		return
	}

	// A mail compromise advisory describes a successful login. Keep its
	// history without treating the address as a brute-force source.
	if config.CanonicalCheckName(f.Check) == "mail_account_compromised" && f.Severity != alert.Critical {
		attackType = AttackAuthSuccess
	}
	var account, wafKey string
	if attackType == AttackWAFBlock {
		now := time.Now()
		if f.Timestamp.IsZero() {
			f.Timestamp = now
		}
		wafKey = wafObservationKey(f, now)
		if wafKey == "" {
			return
		}
		// Only the site lookup can name a target. Raw request fields in
		// Details can contain account labels and home paths.
		account = strings.TrimSpace(f.TenantID)
	} else {
		account = extractFindingAccount(f)
	}
	// Attribute the original finding, then redact before truncation can remove
	// the service tag or other context needed to recognize a credential.
	f = alert.SanitizeFinding(f)

	event := Event{
		Timestamp:  f.Timestamp,
		IP:         ip,
		AttackType: attackType,
		CheckName:  f.Check,
		Severity:   int(f.Severity),
		Account:    account,
		Message:    truncate(f.Message, 200),
	}

	at := f.Timestamp
	if at.IsZero() {
		at = time.Now()
	}

	db.mu.Lock()
	rec, exists := db.records[ip]
	if !exists {
		rec = &IPRecord{
			IP:           ip,
			AttackCounts: make(map[AttackType]int),
			Accounts:     make(map[string]int),
		}
		db.records[ip] = rec
	}
	if wafKey != "" {
		if _, seen := rec.wafObservations[wafKey]; seen {
			db.mu.Unlock()
			return
		}
		if rec.wafObservations == nil {
			rec.wafObservations = make(map[string]time.Time)
		}
		rec.wafObservations[wafKey] = at
	}
	// An event takes a record out of the mail-only records for good.
	db.uncountMailLocked(rec)
	if wafKey != "" {
		if pending := db.pendingWAF[ip]; pending != nil && pending.blocked {
			rec.AutoBlocked = true
			pending.blocked = false
		}
	}
	// Pending and live batches can arrive in either order after restart.
	if rec.FirstSeen.IsZero() || at.Before(rec.FirstSeen) {
		rec.FirstSeen = at
	}
	if at.After(rec.LastSeen) {
		rec.LastSeen = at
	}
	rec.EventCount++
	rec.AttackCounts[attackType]++
	if attackType == AttackBruteForce {
		recordMailAuthLocked(rec, f.Check, at)
	}
	if account != "" {
		rec.Accounts[account]++
		if attackType == AttackAuthSuccess {
			if rec.AuthSuccessAccounts == nil {
				rec.AuthSuccessAccounts = make(map[string]int)
			}
			rec.AuthSuccessAccounts[account]++
		}
	}
	rec.ThreatScore = ComputeScore(rec)
	db.queueEventLocked(event)
	delete(db.deletedIPs, ip)
	db.markDirtyLocked(ip)
	db.mu.Unlock()
}

type pendingWAF struct {
	readers int
	blocked bool
}

// TrackWAFBlock keeps an applied block until peer verification finishes,
// without creating a record for an unverified address. Live dispatch and
// startup replay can be verifying the same address at the same time.
// Call the returned function after recording or rejecting the observation.
func (db *DB) TrackWAFBlock(source string) func() {
	ip := normalizeRecordIP(source)
	db.mu.Lock()
	if db.pendingWAF == nil {
		db.pendingWAF = make(map[string]*pendingWAF)
	}
	p := db.pendingWAF[ip]
	if p == nil {
		p = new(pendingWAF)
		db.pendingWAF[ip] = p
	}
	p.readers++
	db.mu.Unlock()
	return func() {
		db.mu.Lock()
		p.readers--
		if p.readers == 0 {
			delete(db.pendingWAF, ip)
		}
		db.mu.Unlock()
	}
}

// MarkBlocked reports whether an existing IP record now carries the block.
// A pending WAF observation may still be rejected without creating a record.
func (db *DB) MarkBlocked(ip string) bool {
	db.mu.Lock()
	rec := db.records[ip]
	if rec == nil {
		if pending := db.pendingWAF[ip]; pending != nil {
			pending.blocked = true
		}
	} else if !rec.AutoBlocked {
		db.uncountMailLocked(rec)
		rec.AutoBlocked = true
		rec.ThreatScore = ComputeScore(rec)
		delete(db.deletedIPs, ip)
		db.markDirtyLocked(ip)
	}
	db.mu.Unlock()
	return rec != nil
}

// LookupIP returns a copy of the record stored under ip, or nil if there is
// none. An IPv6 address also reads the spam evidence of its /64 record: the
// result carries whichever of the two scores higher now, the network's on a
// tie, and SpamNetwork names the network when its evidence was used.
func (db *DB) LookupIP(ip string) *IPRecord {
	db.mu.RLock()
	defer db.mu.RUnlock()
	var out *IPRecord
	if rec, ok := db.records[ip]; ok {
		out = cloneIPRecord(rec)
	}
	key := mailRecordKey(ip)
	if key == ip {
		return out
	}
	network, ok := db.records[key]
	if !ok || network.Mail == nil {
		return out
	}
	if out == nil {
		out = &IPRecord{
			IP: ip, FirstSeen: network.FirstSeen, LastSeen: network.LastSeen,
			AttackCounts: make(map[AttackType]int), Accounts: make(map[string]int),
		}
	} else if now := time.Now(); SpamScore(network.Mail, now) < SpamScore(out.Mail, now) {
		// Evidence an earlier release stored for this one address is stronger.
		return out
	}
	// Only the spam fields move: login attacks are counted per address.
	m := out.mail()
	authAttacks, lastAuthAttack := m.AuthAttacks, m.LastAuthAttack
	*m = *network.Mail
	m.AuthAttacks, m.LastAuthAttack = authAttacks, lastAuthAttack
	out.SpamNetwork = key
	return out
}

// TopAttackers returns the top N IPs by threat score.
func (db *DB) TopAttackers(n int) []*IPRecord {
	db.mu.RLock()
	defer db.mu.RUnlock()

	all := make([]*IPRecord, 0, len(db.records))
	for _, rec := range db.records {
		all = append(all, cloneIPRecord(rec))
	}

	// Sort by threat score descending, then event count
	sortRecords(all)

	if n > len(all) {
		n = len(all)
	}
	return all[:n]
}

// Flush saves all pending data to disk. Called on daemon shutdown.
func (db *DB) Flush() error {
	// Keep snapshots and disk writes in the same order. A command can flush
	// alongside the background saver; an older write must not undo its delete.
	db.flushMu.Lock()
	defer db.flushMu.Unlock()

	db.mu.Lock()
	events := db.pendingEvents
	eventBatch := db.eventHealth().detach()
	db.pendingEvents = nil
	dirty := db.dirty
	db.dirty = false
	db.mu.Unlock()

	if len(events) > 0 {
		db.appendEvents(events, eventBatch)
	}
	if dirty {
		db.saveRecords()
	}
	return nil
}

// Stop stops the background saver and flushes.
func (db *DB) Stop() {
	close(db.stopCh)
	db.wg.Wait()
	_ = db.Flush()
}

func (db *DB) backgroundSaver() {
	defer db.wg.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-db.stopCh:
			return
		case <-ticker.C:
			_ = db.Flush()
		}
	}
}

// extractFindingIP is the attacker address of a finding: its structured
// source only. Message text can name a connection's destination, a process
// name or a file path an attacker chose, none of which attacked the host.
func extractFindingIP(f alert.Finding) string {
	return normalizeRecordIP(f.SourceIP)
}

func normalizeRecordIP(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.Trim(raw, "[]")
	ip := net.ParseIP(raw)
	if ip == nil {
		return ""
	}
	return ip.String()
}

func extractFindingAccount(f alert.Finding) string {
	// SSH tenants already reflect the authenticated hosting-account lookup.
	// Raw log details can contain a client-chosen certificate ID.
	if config.CanonicalCheckName(f.Check) == "ssh_login_unknown_ip" {
		return strings.TrimSpace(f.TenantID)
	}
	mailbox := strings.TrimSpace(f.Mailbox)
	domain := strings.TrimSpace(f.Domain)
	if mailbox != "" {
		if strings.Contains(mailbox, "@") || domain == "" {
			return mailbox
		}
		return mailbox + "@" + strings.ToLower(domain)
	}
	if tenant := strings.TrimSpace(f.TenantID); tenant != "" {
		return tenant
	}
	if path := filepath.Clean(f.FilePath); filepath.IsAbs(path) {
		if m := homeAccountPath.FindStringSubmatch(path); m != nil && strings.HasPrefix(path, m[0]) {
			return m[1]
		}
	}
	return extractAccount(f.Message, f.Details)
}

// extractAccount tries to pull a cPanel account name from message or details.
func extractAccount(message, details string) string {
	// Check details first: "Account: username"
	for _, text := range []string{details, message} {
		if idx := strings.Index(text, "Account: "); idx >= 0 {
			rest := text[idx+9:]
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				return fields[0]
			}
		}
	}
	for _, text := range []string{message, details} {
		if m := homeAccountPath.FindStringSubmatch(text); m != nil {
			return m[1]
		}
	}
	return ""
}

// A finding can outlive its account's partition. Parse the recorded path
// without consulting the current registry.
var homeAccountPath = regexp.MustCompile(`/home[0-9]*/([a-zA-Z0-9_-][a-zA-Z0-9_.-]*)/`)

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// RemoveIP removes an IP from the attack database entirely.
func (db *DB) RemoveIP(ip string) {
	db.mu.Lock()
	delete(db.records, ip)
	db.markDeletedLocked(ip)
	db.mu.Unlock()
}

// ForgetIP atomically removes all scoring records for a parsed IP, including
// legacy imports stored under equivalent spellings. Event history is retained.
// The returned records are detached, so later findings cannot change them.
// An IPv6 address also takes its /64 spam record: that evidence cannot be
// split per address.
func (db *DB) ForgetIP(ip net.IP) []*IPRecord {
	// Empty IP slices also equal a failed parse of a network key.
	if ip.To16() == nil {
		return nil
	}
	network := mailRecordKey(ip.String())
	db.mu.Lock()
	defer db.mu.Unlock()
	var removed []*IPRecord
	for key, rec := range db.records {
		if key == network || ip.Equal(net.ParseIP(key)) {
			removed = append(removed, rec)
			delete(db.records, key)
			db.markDeletedLocked(key)
		}
	}
	return removed
}

// mailMassFloor is the decayed mass below which mail evidence counts as gone.
const mailMassFloor = 0.01

// PruneExpired removes records older than 90 days, and records kept only for
// spam evidence once that evidence has decayed away.
func (db *DB) PruneExpired() {
	db.pruneExpired()
}

func (db *DB) pruneExpired() {
	db.pruneExpiredAt(time.Now())
}

func (db *DB) pruneExpiredAt(now time.Time) {
	cutoff := now.Add(-90 * 24 * time.Hour)
	replayCutoff := now.Add(-admission.RootFreshness)
	db.mu.Lock()
	for ip, rec := range db.records {
		expired := rec.LastSeen.Before(cutoff)
		if !expired && mailOnly(rec, now) {
			// Match scoring's missing-clock behavior without changing stored evidence.
			m := *rec.Mail
			decayTo(&m, now)
			// Ham holds the record too: it keeps later spam from listing the sender.
			expired = m.SpamMass < mailMassFloor && m.HamMass < mailMassFloor
		}
		if expired {
			delete(db.records, ip)
			db.markDeletedLocked(ip)
			continue
		}
		// Once a replay is too old to score, keep only the aggregate.
		if n := len(rec.wafObservations); n > 0 {
			maps.DeleteFunc(rec.wafObservations, func(_ string, at time.Time) bool { return !at.After(replayCutoff) })
			if len(rec.wafObservations) == 0 {
				rec.wafObservations = nil
			}
			if len(rec.wafObservations) != n {
				db.markDirtyLocked(ip)
			}
		}
	}
	db.recountMailOnlyLocked()
	db.mu.Unlock()
}

// TotalIPs returns the number of tracked IPs.
func (db *DB) TotalIPs() int {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return len(db.records)
}

// AllRecords returns a deep-copy snapshot of all records.
func (db *DB) AllRecords() []*IPRecord {
	db.mu.RLock()
	defer db.mu.RUnlock()
	result := make([]*IPRecord, 0, len(db.records))
	for _, rec := range db.records {
		result = append(result, cloneIPRecord(rec))
	}
	return result
}

// FormatTopLine returns a summary string for stderr logging.
func (db *DB) FormatTopLine() string {
	db.mu.RLock()
	defer db.mu.RUnlock()
	now := time.Now()
	cutoff24h := now.Add(-24 * time.Hour)
	total := len(db.records)
	blocked, mailOnlyIPs, mailOnlyNew := 0, 0, 0
	for _, r := range db.records {
		if r.AutoBlocked {
			blocked++
		}
		if mailOnly(r, now) {
			mailOnlyIPs++
			if r.FirstSeen.After(cutoff24h) {
				mailOnlyNew++
			}
		}
	}
	return fmt.Sprintf("%d IPs tracked, %d auto-blocked, %d spam evidence only (%d new in 24h)", total, blocked, mailOnlyIPs, mailOnlyNew)
}

// Snapshots must detach all count maps from concurrent recording.
func cloneIPRecord(rec *IPRecord) *IPRecord {
	cp := *rec
	cp.AttackCounts = maps.Clone(rec.AttackCounts)
	cp.Accounts = maps.Clone(rec.Accounts)
	if cp.AttackCounts == nil {
		cp.AttackCounts = make(map[AttackType]int)
	}
	if cp.Accounts == nil {
		cp.Accounts = make(map[string]int)
	}
	cp.AuthSuccessAccounts = maps.Clone(rec.AuthSuccessAccounts)
	cp.wafObservations = maps.Clone(rec.wafObservations)
	if rec.Mail != nil {
		m := *rec.Mail
		cp.Mail = &m
	}
	return &cp
}
