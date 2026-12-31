package daemon

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/eximlog"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/store"
)

// --- Retrospective scan for cloud-relay credential abuse -----------------
//
// The realtime watcher in cloud_relay.go only catches traffic arriving
// AFTER CSM starts. A credential-abuse spam run can go for weeks before
// an operator notices (a real incident saw 230 outbound sends from one
// compromised account over 20 days before being flagged). This scanner replays
// the last N hours of exim_mainlog through the same rule, so on CSM
// startup any in-progress or recent compromise is surfaced immediately.
//
// Runs once at daemon startup. Not part of the tiered-check registry
// because it is purely an event-log replay; the realtime watcher owns
// live state thereafter.

// Memory caps for the retro scan. A compromised account or a crafted log
// can otherwise grow byUser without bound. The thresholds are set well
// above the volume detector (cloudRelayHighVolumeEvents=15 in a 60-min
// window) so legitimate detection is unaffected; the caps only kick in
// for pathological volumes that would balloon memory.
const (
	cloudRelayScanMaxEventsPerUser = 5000
	cloudRelayScanMaxUsers         = 10000
)

// CloudRelayScanPath is the log file path scanned at startup. Exported
// via var (not const) for tests.
var CloudRelayScanPath = platform.EximMainLog

// ScanEximHistoryForCloudRelay replays the tail of exim_mainlog for the
// last `lookback` duration and returns a finding per mailbox that
// exceeds the cloud-relay thresholds. Safe to call from goroutines.
//
// The scanner respects EmailProtection.HighVolumeSenders and the
// detector-scoped EmailProtection.CloudRelay.AllowUsers / .AllowDomains
// allowlists, mirrors the realtime detector's thresholds exactly, and
// uses a per-user persistent marker in the global store to avoid
// re-emitting the same finding on successive restarts.
func ScanEximHistoryForCloudRelay(cfg *config.Config, logPath string, now time.Time, lookback time.Duration) []alert.Finding {
	started := time.Now()
	if logPath == "" {
		logPath = CloudRelayScanPath
	}
	// #nosec G304 -- logPath is operator-configured / hardcoded to cPanel default.
	f, err := os.Open(logPath)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	// A record is named by the file and its offset and bytes, as the realtime
	// watcher names the same line.
	var stream string
	if info, statErr := f.Stat(); statErr == nil {
		if id := fileID(info); id.known {
			stream = alert.FileStream(id.dev, id.ino)
		}
	}

	byUser := make(map[string]*cloudRelayScanAccumulator)
	scan := cloudRelayScan{since: now.Add(-lookback), now: now, started: started, byUser: byUser, releases: make(map[string]cloudRelayCutoff)}

	// Use bufio.Reader rather than bufio.Scanner: an exim line can
	// occasionally exceed whatever fixed Scanner buffer we set (e.g.
	// a spam run with a huge Base64 subject). Scanner returns an
	// ErrTooLong which aborts the whole loop — missing every later
	// compromise event. Reader.ReadString lets us skip oversized
	// lines and keep going.
	reader := bufio.NewReaderSize(f, 256*1024)
	var offset int64
	for {
		line, rerr := reader.ReadString('\n')
		if len(line) > 0 {
			lineStart := offset
			offset += int64(len(line))
			// A line without its newline may still be written: no record yet.
			ref := ""
			if line[len(line)-1] == '\n' {
				line = line[:len(line)-1]
				ref = stream
			}
			scan.record(line, cfg, cloudRelayRecord{stream: ref, offset: lineStart})
		}
		if rerr == nil {
			continue
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if errors.Is(rerr, bufio.ErrBufferFull) {
			// Line longer than 256 KB — drain it and move on.
			// Real exim acceptance lines are well under 10 KB;
			// anything longer is almost certainly a pathological
			// subject we can't usefully parse anyway.
			if drainErr := drainUntilNewline(reader); drainErr != nil {
				break
			}
			continue
		}
		// Any other I/O error: stop cleanly, don't panic.
		break
	}

	users := make([]string, 0, len(byUser))
	for u := range byUser {
		users = append(users, u)
	}
	sort.Strings(users) // stable finding order

	var findings []alert.Finding
	for _, user := range users {
		acc := byUser[user]
		acc.flush()
		if !acc.reportable {
			continue
		}
		maxSends, maxDistinctIPs, fireAt, peakPTR := acc.bestSends, acc.bestDistinctIPs, acc.bestAt, acc.bestPTR

		// Persistent dedup: skip if we've already fired for this user
		// and no new event has landed since then.
		if alreadyReportedRetro(user, acc.latestEvent, now) {
			continue
		}
		sourceIP := acc.sourceIP

		msg := fmt.Sprintf(
			"RETRO: account %s sent %d authenticated messages from %d cloud-provider IPs (peak 60-min burst) in the last %d hours - credentials compromised - from %s",
			user, maxSends, maxDistinctIPs, int(lookback.Hours()), sourceIP,
		)
		details := fmt.Sprintf(
			"Retrospective exim_mainlog scan at %s found a cloud-relay pattern:\n"+
				"  user: %s\n"+
				"  total cloud-PTR sends (%dh): %d\n"+
				"  peak 60-min window: %d sends / %d distinct IPs ending at %s\n"+
				"  peak PTR: %s\n"+
				"  distinct source IPs observed: %s\n\n"+
				"Outgoing mail hold and source-IP blocking follow the configured "+
				"auto-response and dry-run settings. The other IPs are context: older "+
				"rented addresses tend to be recycled, and one that only sent after the "+
				"burst may be legitimate.",
			now.Format("2006-01-02 15:04:05"),
			user,
			int(lookback.Hours()),
			acc.total,
			maxSends, maxDistinctIPs, fireAt.Format("2006-01-02 15:04:05"),
			peakPTR,
			strings.Join(acc.recentIPs, ", "),
		)

		mailbox, domain, _ := splitMailAccount(user)
		findings = append(findings, alert.Finding{
			Severity:  alert.Critical,
			Check:     "email_cloud_relay_abuse",
			Message:   msg,
			Details:   truncateDaemon(details, 900),
			Timestamp: now,
			SourceIP:  sourceIP,
			// Exim's H=... [ip] of the authenticated session.
			Attribution: admission.AttributionPeer,
			// The record behind sourceIP.
			Observation:    acc.source,
			LastSendAt:     acc.latestEvent,
			MailReleaseKey: acc.release,
			Mailbox:        mailbox,
			Domain:         domain,
		})
		stampMailAccountOwner(findings[len(findings)-1:], user)

		markReportedRetro(user, acc.latestEvent)
	}

	return findings
}

// processCloudRelayScanLine parses a single exim log line and, if it is
// an authenticated cloud-PTR acceptance within the lookback window,
// records it under the AUTH user in `byUser`.
func processCloudRelayScanLine(line string, cfg *config.Config, since time.Time, byUser map[string]*cloudRelayScanAccumulator) {
	now := time.Now()
	scan := cloudRelayScan{since: since, now: now, started: now, byUser: byUser, releases: make(map[string]cloudRelayCutoff)}
	scan.record(line, cfg, cloudRelayRecord{})
}

type cloudRelayScan struct {
	since, now time.Time
	started    time.Time
	byUser     map[string]*cloudRelayScanAccumulator
	releases   map[string]cloudRelayCutoff
}

type cloudRelayCutoff struct {
	release *time.Time
	through time.Time
	// If we cannot date the release, a burst from before the suspension
	// can still be reported alone. Never mix it with the next window.
	splitAt time.Time
}

func (scan cloudRelayScan) record(line string, cfg *config.Config, rec cloudRelayRecord) {
	if !strings.Contains(line, " <= ") || !strings.Contains(line, "A=dovecot_") {
		return
	}
	// A stamp without a zone is in the zone of the caller's clock.
	ts, ok := eximlog.LineTime(line, scan.since.Location())
	if !ok || ts.Before(scan.since) || ts.After(scan.now) {
		return
	}
	user := extractAuthUser(line)
	if user == "" || isHighVolumeSender(user, cfg.EmailProtection.HighVolumeSenders) {
		return
	}
	if isCloudRelayAllowed(user, cfg.EmailProtection.CloudRelay.AllowUsers, cfg.EmailProtection.CloudRelay.AllowDomains) {
		return
	}
	ptr := extractEximHostname(line)
	if !isCloudProviderPTR(ptr) {
		return
	}
	ip := eximlog.ClientIP(line)
	if ip == "" {
		return
	}

	byUser := scan.byUser
	acc, exists := byUser[user]
	if !exists {
		cutoff := scan.mailboxRelease(user)
		if !ts.After(cutoff.through) {
			return
		}
		if len(byUser) >= cloudRelayScanMaxUsers {
			pruneCloudRelayScanUsers(byUser, ts)
		}
		if len(byUser) >= cloudRelayScanMaxUsers {
			evictOldestCloudRelayScanUser(byUser)
		}
		if len(byUser) >= cloudRelayScanMaxUsers {
			return
		}
		acc = newCloudRelayScanAccumulator()
		acc.cloudRelayCutoff = cutoff
		byUser[strings.Clone(user)] = acc
	} else if !ts.After(acc.through) {
		return
	}
	if acc.splitAt.After(acc.through) && ts.After(acc.splitAt) {
		cutoff := cloudRelayCutoff{release: acc.release, through: acc.splitAt}
		if acc.total > 0 {
			*acc = *newCloudRelayScanAccumulator()
		}
		acc.cloudRelayCutoff = cutoff
	}
	// Concurrent deliveries can reach the log out of timestamp order.
	// Keep each cursor with its event without retaining the whole line.
	event := cloudRelayScanEvent{at: ts, ip: strings.Clone(ip), ptr: strings.Clone(ptr), stream: rec.stream}
	if rec.stream != "" {
		event.cursor = alert.RecordCursor(rec.offset, line)
	}
	acc.total++
	if ts.After(acc.latestEvent) {
		acc.latestEvent = ts
	}
	acc.pending = append(acc.pending, event)
	if len(acc.pending) == cloudRelayScanMaxEventsPerUser {
		acc.flush()
	}
}

// A status request can take seconds. Cache the cutoff we actually checked
// for all spellings, not an answer to apply to later suspensions.
func (scan cloudRelayScan) mailboxRelease(user string) cloudRelayCutoff {
	db := store.Global()
	if db == nil {
		return cloudRelayCutoff{}
	}
	backend := activeMailBackend
	id := store.MailboxSuspensionID(backend.name(), user)
	if cutoff, ok := scan.releases[id]; ok {
		return cutoff
	}
	release := mailLogRelease(db, user)
	rec, through := release.record, release.through(scan.now)
	cutoff := cloudRelayCutoff{through: through}
	suspended := usableReleaseTime(rec.SuspendedAt, scan.now)
	open := rec.ID != "" && rec.ReleasedAt == nil && rec.ReleasedBy == ""
	if open {
		live, err := backend.active([]store.MailboxSuspension{rec})
		if still, known := live[rec.ID]; err == nil && known && !still {
			release.record.ReleasedBy = releasedOutsideCSM
			cutoff.through = maxTime(through, suspended)
		} else {
			// A hold can be lifted between this check and the response.
			cutoff.splitAt = suspended
		}
	} else if rec.ReleasedAt != nil && rec.ReleasedAt.After(scan.now) {
		// A release completed during a slow scan can be newer than the
		// log window without being a future date from a clock step.
		if rec.ReleasedBy != releasedOutsideCSM && !rec.ReleasedAt.Before(scan.started) && !rec.ReleasedAt.After(time.Now()) {
			cutoff.through = *rec.ReleasedAt
		} else {
			cutoff.splitAt = suspended
		}
	}
	cutoff.release = release.key()
	// Always keep status replies. Their number is bounded by the stored
	// open suspensions, independent of how many names appear in the log.
	if open || (rec.ID != "" || !through.IsZero()) && len(scan.releases) < cloudRelayScanMaxUsers {
		scan.releases[id] = cutoff
	}
	return cutoff
}

// cloudRelayRecord is where a mainlog line sits: the file's stream, empty for
// a line that may still be written, and the line's start offset.
type cloudRelayRecord struct {
	stream string
	offset int64
}

// drainUntilNewline reads from reader and discards bytes until a newline
// is consumed or EOF is hit. Returns io.EOF if the reader is exhausted.
func drainUntilNewline(reader *bufio.Reader) error {
	for {
		_, err := reader.ReadSlice('\n')
		if err == nil {
			return nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			// Still inside the oversized line — keep draining.
			continue
		}
		return err
	}
}

// cloudRelayScanEvent is a single timestamped cloud-PTR AUTH send
// replayed from the log.
type cloudRelayScanEvent struct {
	at             time.Time
	ip             string
	ptr            string
	stream, cursor string
}

type cloudRelayScanAccumulator struct {
	cloudRelayCutoff
	pending     []cloudRelayScanEvent
	events      []cloudRelayScanEvent
	ipCounts    map[string]int
	recentIPs   []string
	total       int
	latestEvent time.Time
	// The strongest window over a threshold; zero without one.
	bestSends       int
	bestDistinctIPs int
	bestAt          time.Time
	bestPTR         string
	reportable      bool
	// Remember up to the per-user cap of burst addresses. Only these are named as
	// the attacker: a later sender can be the customer's own server.
	burstIPs   map[string]struct{}
	burstOrder []string
	sourceAt   time.Time
	// The newest send from one of them, and its record; zero without one.
	sourceIP string
	source   alert.Observation
	// lastOver says that the previous send's window was over a threshold.
	lastOver bool
}

func newCloudRelayScanAccumulator() *cloudRelayScanAccumulator {
	return &cloudRelayScanAccumulator{
		ipCounts: make(map[string]int),
		burstIPs: make(map[string]struct{}),
	}
}

func (acc *cloudRelayScanAccumulator) flush() {
	if len(acc.pending) == 0 {
		return
	}
	// A batch boundary can split concurrent arrivals. Merge the previous
	// hour back in when the batches overlap, keeping file order for ties.
	if n := len(acc.events); n > 0 && slices.ContainsFunc(acc.pending, func(e cloudRelayScanEvent) bool {
		return e.at.Before(acc.events[n-1].at)
	}) {
		acc.pending = append(acc.events, acc.pending...)
		acc.events = nil
		clear(acc.ipCounts)
		acc.lastOver = false
	}
	slices.SortStableFunc(acc.pending, func(a, b cloudRelayScanEvent) int {
		return a.at.Compare(b.at)
	})
	for _, event := range acc.pending {
		acc.record(event)
	}
	acc.pending = nil
}

func (acc *cloudRelayScanAccumulator) record(event cloudRelayScanEvent) {
	acc.rememberRecentIP(event.ip)

	cutoff := event.at.Add(-cloudRelayWindow_)
	drop := 0
	for drop < len(acc.events) && !acc.events[drop].at.After(cutoff) {
		acc.removeWindowIP(acc.events[drop].ip)
		drop++
	}
	if drop > 0 {
		clear(acc.events[:drop])
		acc.events = acc.events[drop:]
	}
	if len(acc.events) >= cloudRelayScanMaxEventsPerUser {
		acc.removeWindowIP(acc.events[0].ip)
		var zero cloudRelayScanEvent
		acc.events[0] = zero
		acc.events = acc.events[1:]
	}

	acc.events = append(acc.events, event)
	acc.ipCounts[event.ip]++

	sends := len(acc.events)
	distinctIPs := len(acc.ipCounts)
	over := sends >= cloudRelayHighVolumeEvents || sends >= cloudRelayMinEvents && distinctIPs >= cloudRelayMinDistinctIP
	if over {
		acc.reportable = true
		if !acc.lastOver {
			// Before crossing the limit the window is short.
			for _, e := range acc.events {
				acc.rememberBurstIP(e.ip)
			}
		} else {
			acc.rememberBurstIP(event.ip)
		}
		if sends > acc.bestSends || (sends == acc.bestSends && distinctIPs > acc.bestDistinctIPs) {
			acc.bestSends = sends
			acc.bestDistinctIPs = distinctIPs
			acc.bestAt = event.at
			acc.bestPTR = event.ptr
		}
	}
	acc.lastOver = over
	if _, ok := acc.burstIPs[event.ip]; !ok || event.at.Before(acc.sourceAt) {
		return
	}
	acc.sourceIP, acc.sourceAt, acc.source = event.ip, event.at, alert.Observation{}
	if event.stream != "" {
		acc.source = alert.Observation{Producer: string(checkpolicy.ProducerEximHistory), Stream: event.stream,
			Cursor: event.cursor, ObservedAt: event.at.UTC()}
	}
}

func (acc *cloudRelayScanAccumulator) rememberBurstIP(ip string) {
	if _, ok := acc.burstIPs[ip]; ok {
		return
	}
	if len(acc.burstOrder) == cloudRelayScanMaxEventsPerUser {
		delete(acc.burstIPs, acc.burstOrder[0])
		acc.burstOrder = acc.burstOrder[1:]
	}
	acc.burstIPs[ip] = struct{}{}
	acc.burstOrder = append(acc.burstOrder, ip)
}

func (acc *cloudRelayScanAccumulator) removeWindowIP(ip string) {
	count := acc.ipCounts[ip]
	if count <= 1 {
		delete(acc.ipCounts, ip)
		return
	}
	acc.ipCounts[ip] = count - 1
}

func (acc *cloudRelayScanAccumulator) rememberRecentIP(ip string) {
	if ip == "" {
		return
	}
	for i, existing := range acc.recentIPs {
		if existing != ip {
			continue
		}
		copy(acc.recentIPs[1:i+1], acc.recentIPs[:i])
		acc.recentIPs[0] = ip
		return
	}
	acc.recentIPs = append(acc.recentIPs, "")
	copy(acc.recentIPs[1:], acc.recentIPs[:len(acc.recentIPs)-1])
	acc.recentIPs[0] = ip
	if len(acc.recentIPs) > 10 {
		acc.recentIPs = acc.recentIPs[:10]
	}
}

func pruneCloudRelayScanUsers(byUser map[string]*cloudRelayScanAccumulator, now time.Time) {
	cutoff := now.Add(-cloudRelayWindow_)
	for user, acc := range byUser {
		// Do not evict a burst still waiting to be counted.
		if acc != nil && !acc.reportable && acc.total >= cloudRelayMinEvents && len(acc.pending) > 0 {
			acc.flush()
		}
		if acc == nil || (!acc.reportable && acc.latestEvent.Before(cutoff)) {
			delete(byUser, user)
		}
	}
}

func evictOldestCloudRelayScanUser(byUser map[string]*cloudRelayScanAccumulator) {
	var oldestUser string
	var oldestSeen time.Time
	for user, acc := range byUser {
		if acc == nil {
			delete(byUser, user)
			return
		}
		if acc.reportable {
			continue
		}
		if oldestUser == "" || acc.latestEvent.Before(oldestSeen) {
			oldestUser = user
			oldestSeen = acc.latestEvent
		}
	}
	if oldestUser != "" {
		delete(byUser, oldestUser)
	}
}

// maxCloudRelayBurst finds the strongest 60-min window in a sorted event
// list. Returns (sends, distinctIPs, peakEnd, peakPTR), where peakEnd is
// the timestamp of the LAST event in the best window so operators see
// when the burst peaked, not when it started.
func maxCloudRelayBurst(events []cloudRelayScanEvent) (int, int, time.Time, string) {
	if len(events) == 0 {
		return 0, 0, time.Time{}, ""
	}
	bestSends, bestDistinct := 0, 0
	var bestAt time.Time
	var bestPTR string
	left := 0
	ipCounts := make(map[string]int)
	for right, event := range events {
		ipCounts[event.ip]++
		for event.at.Sub(events[left].at) >= cloudRelayWindow_ {
			leftIP := events[left].ip
			if ipCounts[leftIP] <= 1 {
				delete(ipCounts, leftIP)
			} else {
				ipCounts[leftIP]--
			}
			left++
		}
		sends := right - left + 1
		distinct := len(ipCounts)
		// "Best" = highest send count; tie-break by distinct IPs.
		if sends > bestSends || (sends == bestSends && distinct > bestDistinct) {
			bestSends = sends
			bestDistinct = distinct
			bestAt = event.at
			bestPTR = event.ptr
		}
	}
	return bestSends, bestDistinct, bestAt, bestPTR
}

// alreadyReportedRetro returns true when the latest event for this user
// is older than or equal to the persisted marker (meaning: nothing new
// since we last alerted).
func alreadyReportedRetro(user string, latestEvent, now time.Time) bool {
	db := store.Global()
	if db == nil {
		return false
	}
	raw := db.GetMetaString("cloudrelay_retro:" + user)
	if raw == "" {
		return false
	}
	prev, err := time.Parse(time.RFC3339, raw)
	if err != nil || prev.After(now) {
		return false
	}
	return !latestEvent.After(prev)
}

// extractSenderFromCloudRelayMessage pulls the sender mailbox out of a
// finding message emitted by ScanEximHistoryForCloudRelay. Returns ""
// when the message is not from this check (defensive — never panics on
// unexpected input).
func extractSenderFromCloudRelayMessage(msg string) string {
	const marker = "account "
	idx := strings.Index(msg, marker)
	if idx < 0 {
		return ""
	}
	rest := msg[idx+len(marker):]
	sp := strings.IndexByte(rest, ' ')
	if sp <= 0 {
		return ""
	}
	candidate := rest[:sp]
	if !strings.Contains(candidate, "@") {
		return ""
	}
	return candidate
}

func markReportedRetro(user string, latestEvent time.Time) {
	db := store.Global()
	if db == nil {
		return
	}
	_ = db.SetMetaString("cloudrelay_retro:"+user, latestEvent.Format(time.RFC3339Nano))
}
