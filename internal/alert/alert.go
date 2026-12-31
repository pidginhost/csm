package alert

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/admission"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/metrics"
	"github.com/pidginhost/csm/internal/processctx"
	"github.com/pidginhost/csm/internal/queuehealth"
	"github.com/pidginhost/csm/internal/redact"
)

const alertDispatchFailuresMetric = "csm_alert_dispatch_failures_total"

// alertDispatchFailures counts individual channel send failures (email,
// webhook, phpanel) so an operator can see when alerts are silently failing
// to deliver instead of the daemon looking healthy while findings never
// reach anyone.
var alertDispatchFailures = metrics.NewCounter(
	alertDispatchFailuresMetric,
	"Alert deliveries that failed (email/webhook/phpanel). Sustained growth means findings are being detected but not reaching operators -- check SMTP/webhook reachability and credentials.",
)

func init() {
	metrics.MustRegister(alertDispatchFailuresMetric, alertDispatchFailures)
}

func addDispatchError(errs *[]error, err error) {
	*errs = append(*errs, err)
	alertDispatchFailures.Inc()
}

// Severity levels for findings.
type Severity int

const (
	Warning  Severity = iota
	High     Severity = iota
	Critical Severity = iota
)

func (s Severity) String() string {
	switch s {
	case Warning:
		return "WARNING"
	case High:
		return "HIGH"
	case Critical:
		return "CRITICAL"
	}
	return "UNKNOWN"
}

// Finding represents a single security check result.
type Finding struct {
	// An audit row can carry redacted text or a pseudonymized ID. Hashing
	// its display fields again would break links to recorded actions.
	recordedID  string
	queueTicket queuehealth.Ticket
	Severity    Severity `json:"severity"`
	// DemotedFrom retains the severity an automatically demoted finding came
	// from, so a later positive re-check can restore it. It is deliberately not
	// part of Key(): a finding's identity must not change when its severity
	// does, or every dismissal and dedup entry keyed to it would be orphaned.
	DemotedFrom Severity `json:"demoted_from,omitempty"`
	Check       string   `json:"check"`
	Message     string   `json:"message"`
	Details     string   `json:"details,omitempty"`
	// Context is background an operator needs beside the finding, such as the
	// ModSecurity state of the account it concerns. It is outside Key,
	// Fingerprint and every other identity on purpose: the background can
	// change while the condition stays the same, and that change must not
	// re-alert or undo a dismissal. Renderers show it after Details.
	Context string `json:"context,omitempty"`
	// CoverageScope identifies a scanner-owned unit that can be retired after
	// complete coverage. An empty legacy scope requires whole-check completion,
	// unless the scanner lists the empty scope as completed.
	// It is opaque, contains no credentials, and does not change dedup identity.
	CoverageScope string `json:"coverage_scope,omitempty"`
	// DedupKey, when set, pins the finding's dedup identity (Key and
	// Fingerprint) regardless of Message/Details content. For findings whose
	// details embed volatile values (pids, byte counts) that would otherwise
	// mint a new identity for the same ongoing condition on every scan.
	DedupKey    string `json:"dedup_key,omitempty"`
	FilePath    string `json:"file_path,omitempty"`
	ProcessInfo string `json:"process_info,omitempty"` // "pid=N cmd=name uid=N" from fanotify
	PID         int    `json:"pid,omitempty"`          // structured PID for auto-response
	// Program is the executable a process finding is about, as a path on this
	// host. Suppression path rules match it, because the account that started
	// the process wrote the command line quoted in Details. Empty when it is
	// unknown or the path may name another file for the process. It takes no
	// part in the finding's identity.
	Program string `json:"program,omitempty"`

	// Content fingerprint for re-verifiable content findings (PHP heuristics,
	// signature, YARA). Set at emit time by content-family checks; empty for
	// all other finding kinds and for findings emitted before this field
	// existed. The re-verification re-check uses it to tell a superseded-
	// heuristic false positive (identical bytes, current logic no longer
	// flags) from a file edited after detection (never auto-cleared).
	// site_dropped sets it to a digest of the sites a shared row stands for,
	// so a dismissal covers only those.
	ContentSHA256 string `json:"content_sha256,omitempty"`
	// DetectLogic is the checks.ContentDetectionVersion() token in effect when
	// this content finding was emitted. Optional; used for sweep gating and
	// audit explainability.
	DetectLogic string `json:"detect_logic,omitempty"`
	// ScanCarryForward marks an unchanged snapshot re-emitted only because the
	// current scan could not examine its path. This internal provenance survives
	// pending replay but is not part of the public finding contract.
	ScanCarryForward bool `json:"-"`
	// A later observation in the same batch can replace the rewrite's
	// evidence. Keep its original time for the delivery receipt.
	FileRewriteAt time.Time `json:"-"`
	// A parked rewrite may already have reached history at shutdown.
	RewriteHistorySaved bool `json:"-"`
	// ScanSiteHomes maps the canonical CMS roots in this report to their
	// verified homes. Only the scan merging unread aliases needs this map.
	ScanSiteHomes map[string]string `json:"-"`
	// AutoFileResponseEvaluated records process-local delivery provenance.
	// A detector or scan already considered automatic file remediation, so
	// the alert dispatcher must not retry it, including a refused attempt.
	// New detections and findings read from storage get a fresh evaluation.
	AutoFileResponseEvaluated bool `json:"-"`
	// RealtimeFileResponse shares a single attempt across findings from one
	// file event. A later write at the same path gets its own decision.
	RealtimeFileResponse *atomic.Bool `json:"-"`
	// FileResponseIdentity pins asynchronous content analysis to the inspected
	// file version. A replacement must not receive the older file's response.
	FileResponseIdentity string `json:"-"`
	// Site is the web site the file was in when the scan reported it, for a
	// site only the web server configuration names. Storage-only: the public
	// JSON leaves it out, and it takes no part in the finding's identity.
	Site *SiteBinding `json:"-"`
	// ScanQuarantineRefusal is local to the account scan. Its report can
	// include another owner's site or one that moved and came back.
	ScanQuarantineRefusal string `json:"-"`
	// ScanFileIdentity is the file and content a scan judged, without times.
	// Quarantine outside the fix roots and for a YARA match compares it.
	ScanFileIdentity string `json:"-"`
	// A partial YARA read also binds the bytes the rule actually saw.
	// Keep only their fingerprint while the finding waits for the batch.
	YARAWindowSize   int    `json:"-"`
	YARAWindowSHA256 string `json:"-"`
	// RuleMayQuarantine says the YARA rule behind this finding may act on the
	// file by itself. It is local to the scan that saw the rule: a stored or
	// replayed finding can name a rule that has changed since.
	RuleMayQuarantine bool `json:"-"`
	// LogReplayAt dates a line read after restart. Queued responses must
	// check its age again even after the readers have gone live.
	LogReplayAt time.Time `json:"-"`
	// AutoIPResponseEvaluated records that challenge routing and IP blocking
	// already considered the finding in this process, so a later pass over
	// the same finding neither acts again nor reaches admission twice.
	AutoIPResponseEvaluated bool `json:"-"`
	// AutoProcessResponseEvaluated records that automatic process termination
	// already considered the finding in this process, so alert delivery does
	// not signal the process again, including after a refused attempt.
	AutoProcessResponseEvaluated bool `json:"-"`
	// Dispatch and the responders receive different copies. A dry run
	// leaves the next live response due even after the alert is delivered.
	AutoResponsePreviewed *atomic.Bool `json:"-"`
	// WriterChain lists, writer first, the processes that wrote back a file
	// CSM had removed, named when the write was seen. Process-local: a
	// finding replayed after a restart never signals a stale PID.
	WriterChain []int `json:"-"`
	// WriterObservedAt binds those PIDs to the event, not the later finding
	// timestamp. A replacement born while analysis runs is not the writer.
	WriterObservedAt time.Time `json:"-"`
	// LastSendAt is the newest cloud send a mail log replay counted. It dates the
	// mailbox response, and can be later than the send SourceIP comes from.
	LastSendAt time.Time `json:"-"`
	// MailReleaseKey identifies the release the scan already considered.
	// For an outside release only the suspension time is known at scan time.
	MailReleaseKey *time.Time `json:"-"`

	// PHP-relay structured fields (Stage 1 email_php_relay_abuse). All optional;
	// zero values mean "this finding does not carry that dimension".
	Path      string   `json:"path,omitempty"`       // path1 trigger label: "header" | "volume" | "volume_account" | "fanout" | "baseline" | "reputation"
	MsgIDs    []string `json:"msg_ids,omitempty"`    // sample of in-flight msgIDs (auto-action acts on the live snapshot, not this list)
	ScriptKey string   `json:"script_key,omitempty"` // host:path from X-PHP-Script, or account:user when a message has several
	SourceIP  string   `json:"source_ip,omitempty"`  // IP after "for " in X-PHP-Script
	CPUser    string   `json:"cp_user,omitempty"`    // cPanel user from spool -H line 2

	// RelayFromNetwork keeps SMTP findings advisory, including after a
	// restart. CPUser names Exim itself for these messages.
	RelayFromNetwork bool `json:"relay_from_network,omitempty"`

	// RelayTotal is the trigger count for the PHP-relay path that fired
	// (qualifying/volume/fanout/account-window count). RelayBreakdown lists
	// the scripts that contributed, with per-script hit counts and a sample
	// subject. Both optional; volume_account carries RelayTotal with no
	// breakdown (account log-tail path has no trustworthy script key).
	RelayTotal     int              `json:"relay_total,omitempty"`
	RelayBreakdown []RelayScriptHit `json:"relay_breakdown,omitempty"`

	// Tenant context (added v2.12.0). Optional - populated when the check
	// has enough info to attribute the finding to a specific tenant within
	// a multi-tenant host. Empty strings render as omitted JSON keys so
	// existing webhook consumers see no diff.
	TenantID string `json:"tenant_id,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Mailbox  string `json:"mailbox,omitempty"`
	// LoginAccount retains the authenticated login name independently of
	// truncated log details and the hosting tenant that owns the account.
	// Internal-only: customer history reads it, the public Finding JSON
	// does not carry it.
	LoginAccount string `json:"-"`
	// BruteForced marks a mail login that followed at least the brute-force
	// threshold of failures on its mailbox: guessed, not mistyped.
	BruteForced bool `json:"-"`
	// CompromiseSign marks a mail login below Critical that still counts as
	// one sign of mailbox compromise: a few failures, then success, from an
	// address without standing. Internal-only like BruteForced.
	CompromiseSign bool `json:"-"`
	// SprayTargets carries the per-account targets for aggregate auth
	// findings. It is internal-only so API payloads keep the public Finding
	// contract while the incident correlator can count distinct targets.
	SprayTargets []string `json:"-"`
	// CIDRs carries the offending subnets of a subnet-scoped finding: the
	// collapsed subnets of a distributed crawl. The subnet auto-response
	// reads this, never the Message/Details text.
	CIDRs []string `json:"cidrs,omitempty"`
	// SprayConstituents lists the addresses a subnet spray counted and the
	// line that last named each. Internal-only like SprayTargets.
	SprayConstituents []SprayConstituent `json:"-"`
	// Intel names the threat intelligence a reputation finding rests on and
	// when that claim lapses. Internal-only like Claims.
	Intel *admission.IntelRef `json:"-"`
	// MailLoginFailure marks an address finding raised because the address
	// failed mailbox logins when its check name does not say so, as for a
	// reputation match. Incidents file it as mailbox brute force.
	// Internal-only like Intel.
	MailLoginFailure bool `json:"-"`
	// BlockTTL is the finding's own auto-block length; set only by spray block verdicts.
	BlockTTL time.Duration `json:"-"`
	// SprayBreadthOnly distinguishes a first breadth or missing-name
	// verdict from an independent brute-force, repeat or compromise block.
	SprayBreadthOnly bool `json:"-"`
	// Cause names the finding a derived finding was made from, such as the
	// database finding behind a session-attacker block. Internal-only.
	Cause *Cause `json:"-"`
	// Claims say which account a finding concerns and where each value came
	// from, as the producer read it. Admission resolves the owner from them,
	// so a producer records only what it read, never a guess.
	Claims []admission.Claim `json:"-"`
	// Attribution is how the parser read SourceIP. The parser
	// that read the address sets it; a response path never does. Unknown
	// never authorizes an admission response.
	Attribution admission.Attribution `json:"-"`
	// ProxiedClient marks an address only a trusted proxy's forwarded header
	// named: no record counted for it came from the address itself, so a
	// firewall block cannot reach it. A count that mixes direct records is
	// not one.
	ProxiedClient bool `json:"-"`
	// DeferredLog marks a finding returned while reading a later line.
	// Keep the original observation even if that line had no position.
	DeferredLog bool `json:"-"`
	// Observation is where the finding was read; zero when the producer has
	// no position for it. Internal-only like Claims.
	Observation Observation `json:"-"`

	// Process context (Phase 1 process-ancestry enrichment). Optional.
	// Populated by exec/connection live monitors when cache or enricher
	// has data. Omitted from JSON when nil so existing webhook consumers
	// see no diff.
	Process *processctx.ProcessContext `json:"process,omitempty"`

	Timestamp time.Time `json:"timestamp"`
	// FirstSeen is when this condition was first observed, as opposed to
	// when it was last reported. The latest-state merge carries it across
	// re-reports; a scan that finds the same condition again refreshes
	// Timestamp but not this. Correlation reads it so a months-old finding
	// re-emitted by every scan cannot keep re-entering a recent-activity
	// window. Zero on findings that never went through the merge, and on
	// rows stored before the field existed; callers fall back to Timestamp.
	FirstSeen time.Time `json:"first_seen,omitzero"`

	// Full-scan quarantine outcome (Phase 2). Set ONLY on findings produced by a
	// `--full --quarantine` job; empty for all report-only findings so existing
	// consumers see no JSON diff.
	RemediationStatus string `json:"remediation_status,omitempty"` // "quarantined" | "cleaned" | "left_for_review" | "failed"
	RemediationDetail string `json:"remediation_detail,omitempty"` // action description or error
}

// SiteBinding identifies the web site directory a finding or a quarantined
// file was in. It is evidence, never authority: an action must find the same
// directory with the same owner again.
type SiteBinding struct {
	Root string `json:"root"`
	Dev  uint64 `json:"dev"`
	Ino  uint64 `json:"ino"`
	UID  uint32 `json:"uid"`
}

// RelayScriptHit is one script's contribution to a PHP-relay finding.
type RelayScriptHit struct {
	ScriptKey     string    `json:"script_key"` // see Finding.ScriptKey
	Hits          int       `json:"hits"`       // messages counted in the path window
	LastSeen      time.Time `json:"last_seen"`
	SampleSubject string    `json:"sample_subject,omitempty"` // attacker-controlled; render escaped
}

func (f Finding) String() string {
	ts := f.Timestamp.Format("2006-01-02 15:04:05")
	s := fmt.Sprintf("[%s] %s - %s", f.Severity, f.Check, f.Message)
	if f.Details != "" {
		s += "\n  " + strings.ReplaceAll(f.Details, "\n", "\n  ")
	}
	if f.Context != "" {
		s += "\n  " + strings.ReplaceAll(f.Context, "\n", "\n  ")
	}
	if f.ProcessInfo != "" {
		s += fmt.Sprintf("\n  Process: %s", f.ProcessInfo)
	}
	s += fmt.Sprintf("\n  Time: %s", ts)
	return s
}

// Key returns a unique key for deduplication.
func (f Finding) Key() string {
	if f.DedupKey != "" {
		// The producer limits these reminders to one per rolling hour.
		// Keep a receipt for replays without silencing the next reminder.
		if f.Check == "auto_response_paused" && f.DedupKey == "suppressions" {
			return fmt.Sprintf("dedup:%s:%s:%d", f.Check, f.DedupKey, f.Timestamp.Truncate(time.Hour).Unix())
		}
		// Keep explicit identities in a leading namespace. Putting the marker
		// after Check would still collide with an ordinary finding from that
		// check whose Message happens to start with "dedup:".
		return fmt.Sprintf("dedup:%s:%s", f.Check, f.DedupKey)
	}
	if key := f.sourceIPKey(); key != "" {
		return key
	}
	if f.Details == "" {
		return fmt.Sprintf("%s:%s", f.Check, f.Message)
	}
	h := sha256.Sum256([]byte(f.Details))
	return fmt.Sprintf("%s:%s:%x", f.Check, f.Message, h[:4])
}

// Fingerprint returns the content hash used by alert-state deduplication.
func (f Finding) Fingerprint() string {
	if f.DedupKey != "" {
		h := sha256.Sum256([]byte(f.Key()))
		return fmt.Sprintf("%x", h[:8])
	}
	if key := f.sourceIPKey(); key != "" {
		h := sha256.Sum256([]byte(key))
		return fmt.Sprintf("%x", h[:8])
	}
	h := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s", f.Check, f.Message, f.Details)))
	return fmt.Sprintf("%x", h[:8])
}

func (f Finding) sourceIPKey() string {
	severityScoped := false
	switch f.Check {
	case "admin_panel_bruteforce", "wp_login_bruteforce", "wp_user_enumeration", "wp_comment_flood", "xmlrpc_abuse",
		"http_request_flood", "http_scanner_profile", "http_claimed_bot_unverified", "http_ua_spoof",
		"ftp_bruteforce":
	case "php_shield_webshell", "php_shield_block", "php_shield_eval":
		// One scanner sweeping a shared host hits every account in the same
		// second, which produced one alert per site instead of one per scanner.
		// The collapse is per severity: the same check name carries both the
		// Warning "observed a parameter" and the Critical "blocked a webshell",
		// and a block from an address that was merely observed earlier is a new
		// event, not a repeat, or it is never alerted, stored or correlated.
		severityScoped = true
	default:
		return ""
	}

	ip := normalizeFindingIP(f.SourceIP)
	if ip == "" {
		ip = sourceIPFromFindingMessage(f.Message)
	}
	if ip == "" {
		return ""
	}
	if severityScoped {
		return fmt.Sprintf("%s:ip:%s:%s", f.Check, ip, f.Severity)
	}
	return fmt.Sprintf("%s:ip:%s", f.Check, ip)
}

func normalizeFindingIP(raw string) string {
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

func sourceIPFromFindingMessage(msg string) string {
	for _, sep := range []string{" from ", ": "} {
		idx := strings.LastIndex(msg, sep)
		if idx < 0 {
			continue
		}
		rest := msg[idx+len(sep):]
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		candidate := strings.TrimRight(fields[0], ",:;)([]")
		if ip := normalizeFindingIP(candidate); ip != "" {
			return ip
		}
	}
	return ""
}

// SplitEmail returns (localpart, domain) from an email address. Returns
// ("", "") when the input doesn't look like an email.
func SplitEmail(addr string) (localpart, domain string) {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 {
		return "", ""
	}
	return addr[:at], addr[at+1:]
}

// Deduplicate keeps the first finding per key.
func Deduplicate(findings []Finding) []Finding {
	seen := make(map[string]bool)
	var result []Finding
	for _, f := range findings {
		key := f.Key()
		if !seen[key] {
			seen[key] = true
			result = append(result, f)
		}
	}
	return result
}

// FormatAlert formats a list of findings into a human-readable alert body.
// Sensitive data (passwords, tokens) is redacted before sending.
func FormatAlert(hostname string, findings []Finding) string {
	return formatAlert(hostname, findings, nil)
}

func formatAlert(hostname string, findings []Finding, onFinding func(index, end int)) string {
	var b strings.Builder

	critCount := 0
	highCount := 0
	warnCount := 0
	for _, f := range findings {
		switch f.Severity {
		case Critical:
			critCount++
		case High:
			highCount++
		case Warning:
			warnCount++
		}
	}

	fmt.Fprintf(&b, "SECURITY ALERT - %s\n", hostname)
	fmt.Fprintf(&b, "Timestamp: %s\n", time.Now().Format("2006-01-02 15:04:05 MST"))
	fmt.Fprintf(&b, "Findings: %d critical, %d high, %d warning\n", critCount, highCount, warnCount)
	b.WriteString(strings.Repeat("─", 60) + "\n\n")

	for _, sev := range []Severity{Critical, High, Warning} {
		for i, f := range findings {
			if f.Severity == sev {
				b.WriteString(SanitizeFinding(f).String())
				if onFinding != nil {
					onFinding(i, b.Len())
				}
				b.WriteString("\n\n")
			}
		}
	}

	b.WriteString(strings.Repeat("─", 60) + "\n")
	b.WriteString("CSM - Continuous Security Monitor\n")

	return b.String()
}

// SanitizeFinding returns a copy with recognized credentials redacted from
// Message, Details and Context. Call it at output and persistence boundaries
// so detection and identity calculations can still use the original finding.
// Other fields are unchanged; nested data is not modified.
func SanitizeFinding(f Finding) Finding {
	f.Message = redactSensitive(f.Message)
	f.Details = redactSensitive(f.Details)
	f.Context = redactSensitive(f.Context)
	return f
}

// RedactCommandLine masks credentials in a command line or text quoting one.
func RedactCommandLine(s string) string { return redact.CommandLine(s) }

// redactSensitive replaces password values and tokens in text with [REDACTED].
func redactSensitive(s string) string {
	if s == "" {
		return s
	}

	s = redactCredentialFields(s)

	// Normalize command-line text first: NUL-delimited arguments can expose
	// session keywords once the argument separators become spaces.
	s = RedactCommandLine(s)

	// Gate each log line separately: a finding can also contain unrelated
	// prose with NEW/PURGE and colons whose evidence must survive.
	var lines strings.Builder
	for line := range strings.SplitAfterSeq(s, "\n") {
		lines.WriteString(redactSessionLogLine(line))
	}

	return lines.String()
}

// Scan the original text once so every field is covered without searching
// replacement markers or changing byte offsets. Log envelopes can quote a whole
// request, so command-line tokenization alone cannot find these nested fields.
func redactCredentialFields(s string) string {
	lower := lowerASCII(s)
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		prefixLen := 0
		for _, prefix := range []string{
			"password=", "pass=", "passwd=", "new_password=",
			"old_password=", "confirmpassword=", "token_value=", "api_token=",
		} {
			if strings.HasPrefix(lower[i:], prefix) {
				prefixLen = len(prefix)
				break
			}
		}
		if prefixLen == 0 {
			i++
			continue
		}
		start := i + prefixLen
		end := start
		var quote byte
		if end < len(s) && (s[end] == '\'' || s[end] == '"') {
			quote = s[end]
			end++
		}
		for end < len(s) {
			c := s[end]
			if c == '\\' && end+1 < len(s) {
				end += 2
				continue
			}
			if quote != 0 {
				end++
				if c == quote {
					quote = 0
				}
				continue
			}
			if strings.ContainsRune(" &\t\n\r\v\f\x00\"',", rune(c)) {
				break
			}
			end++
		}
		if end > start && s[start:end] != redact.Token {
			b.WriteString(s[last:start])
			b.WriteString(redact.Token)
			last = end
		}
		i = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// Credential names are ASCII. Unicode case folding can change byte lengths
// (including invalid UTF-8 from logs), invalidating offsets into the input.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func redactSessionLogLine(s string) string {
	if !containsSessionLogTag(s) {
		return s
	}
	// Scan the original text only, keeping replacements out of the search.
	// Account names survive; only the credential after the colon is masked.
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); i++ {
		keywordLen := 0
		switch {
		case strings.HasPrefix(s[i:], " NEW "):
			keywordLen = len(" NEW ")
		case strings.HasPrefix(s[i:], " PURGE "):
			keywordLen = len(" PURGE ")
		default:
			continue
		}
		fieldStart := i + keywordLen
		fieldEnd := fieldStart
		for fieldEnd < len(s) && !strings.ContainsRune(" \t\n\r", rune(s[fieldEnd])) {
			fieldEnd++
		}
		colon := strings.IndexByte(s[fieldStart:fieldEnd], ':')
		// Keep the keyword's trailing space searchable: the malformed field
		// may itself be NEW or PURGE, followed by a valid account:session.
		i = fieldStart - 2
		if colon < 0 {
			continue
		}
		tokenStart := fieldStart + colon + 1
		if tokenStart == fieldEnd {
			continue
		}
		if s[tokenStart:fieldEnd] != redact.Token {
			b.WriteString(s[last:tokenStart])
			b.WriteString(redact.Token)
			last = fieldEnd
		}
		i = fieldEnd - 1
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// cPanel session logs use both frontend service names and the shared server
// daemon name. DAV and security purge logs also carry account:session pairs.
func containsSessionLogTag(s string) bool {
	for _, tag := range []string{"[cpaneld]", "[webmaild]", "[whostmgr]", "[whostmgrd]", "[cpsrvd]", "[cpdavd]", "[security]"} {
		if strings.Contains(s, tag) {
			return true
		}
	}
	return false
}

func filterChecks(findings []Finding, disabledChecks []string) []Finding {
	if len(findings) == 0 || len(disabledChecks) == 0 {
		return findings
	}

	disabled := make(map[string]bool, len(disabledChecks))
	for _, check := range disabledChecks {
		check = config.CanonicalCheckName(strings.TrimSpace(check))
		if check != "" {
			disabled[check] = true
		}
	}
	if len(disabled) == 0 {
		return findings
	}

	filtered := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if !disabled[config.CanonicalCheckName(f.Check)] {
			filtered = append(filtered, f)
		}
	}
	return filtered
}

func buildSubject(hostname string, findings []Finding) string {
	subject := fmt.Sprintf("[CSM] %s - %d security finding(s)", hostname, len(findings))
	for _, f := range findings {
		if f.Severity == Critical {
			return fmt.Sprintf("[CSM] CRITICAL - %s - %d finding(s)", hostname, len(findings))
		}
	}
	return subject
}

// rateLimitState tracks alerts sent per hour.
type rateLimitState struct {
	Hour  string `json:"hour"`
	Count int    `json:"count"`
}

// FindingBus is set by the daemon at startup to the broadcast.Bus that
// passive observers (e.g. SSE subscribers) drain. nil-safe: Dispatch
// only publishes if non-nil. Importing the broadcast package directly
// would create an import cycle (broadcast imports alert), so this is
// declared as an interface satisfied by *broadcast.Bus.
var FindingBus interface {
	Publish(Finding)
}

// ReportHook, when set by the daemon at startup, is called once per
// deduplicated finding so the abuse reporter can consider it for submission to
// a central abuse database or collector. It must not block. Declared as a func
// to avoid an import cycle (the reporting package imports alert for the
// Finding type).
//
// Install or clear it with SetReportHook so Dispatch reads a consistent value.
var ReportHook func(Finding)

var reportHookMu sync.RWMutex

// SetReportHook installs or clears the abuse-reporting hook used by Dispatch.
func SetReportHook(h func(Finding)) {
	reportHookMu.Lock()
	ReportHook = h
	reportHookMu.Unlock()
}

func currentReportHook() func(Finding) {
	reportHookMu.RLock()
	h := ReportHook
	reportHookMu.RUnlock()
	return h
}

// A muted log replay can be absent from both filtered sets. Audit sources
// and delivery retries can include old findings, so neither belongs here.
func reportFindings(now time.Time, responses, findings []Finding) {
	hook := currentReportHook()
	if hook == nil {
		return
	}
	seen := make(map[string]bool, len(responses))
	for _, batch := range [][]Finding{responses, findings} {
		for _, f := range batch {
			key := f.Key()
			if seen[key] {
				continue
			}
			seen[key] = true
			if f.Timestamp.IsZero() {
				f.Timestamp = now
			}
			callReportHook(hook, f)
		}
	}
}

func callReportHook(hook func(Finding), f Finding) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintln(os.Stderr, "alert: report hook panic")
		}
	}()
	hook(f)
}

// CentralHook, when set by the daemon, is called once per deduplicated finding
// so the central-intel consumer can escalate (challenge/block) when the
// finding's IP is in the verified central scored-set. A finding firing on an IP
// is the node's own local signal, so this is the local-corroboration path.
// Must not block. Install or clear with SetCentralHook.
var CentralHook func(Finding)

var centralHookMu sync.RWMutex

// SetCentralHook installs or clears the central-intel hook used by Dispatch.
func SetCentralHook(h func(Finding)) {
	centralHookMu.Lock()
	CentralHook = h
	centralHookMu.Unlock()
}

func currentCentralHook() func(Finding) {
	centralHookMu.RLock()
	h := CentralHook
	centralHookMu.RUnlock()
	return h
}

func callCentralHook(f Finding) {
	h := currentCentralHook()
	if h == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintln(os.Stderr, "alert: central hook panic")
		}
	}()
	h(f)
}

// summaryHook receives the summary-class findings of every dispatch. Install
// or clear it with SetSummaryHook.
var (
	summaryHookMu sync.RWMutex
	summaryHook   func(cfg *config.Config, summary []Finding)
)

// SetSummaryHook installs or clears the receiver of summary-class findings.
// Each dispatch calls it once, with no alert lock held, with the
// summary-class part of the findings it would otherwise notify, deduplicated
// by Key. That includes checks muted by alerts.email.disabled_checks, but not
// audit-only sources or findings the notification filter removed. It must
// not block. A dispatch with no hook installed, as in a CLI scan, leaves
// summary-class findings to audit, history and the data streams.
func SetSummaryHook(h func(cfg *config.Config, summary []Finding)) {
	summaryHookMu.Lock()
	summaryHook = h
	summaryHookMu.Unlock()
}

// callSummaryHook reports a panicking hook as a delivery failure: the
// summary lost those findings, and some callers only log dispatch errors.
func callSummaryHook(cfg *config.Config, summary []Finding) (err error) {
	summaryHookMu.RLock()
	h := summaryHook
	summaryHookMu.RUnlock()
	if h == nil {
		return nil
	}
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintln(os.Stderr, "alert: summary hook panic")
			err = errors.New("summary: hook panicked")
		}
	}()
	h(cfg, summary)
	return nil
}

type rateLimitKey struct {
	StatePath string
	Hour      string
}

type rateLimitReservation struct {
	key    rateLimitKey
	active bool
}

var (
	rateLimitMu      sync.Mutex
	rateLimitPending = make(map[rateLimitKey]int)
	// rateLimitNow is the hourly budget's clock, read under rateLimitMu.
	rateLimitNow = time.Now
)

// SetRateLimitClockForTest pins the clock that picks the hourly budget, so a
// test cannot straddle an hour boundary.
func SetRateLimitClockForTest(now func() time.Time) (restore func()) {
	rateLimitMu.Lock()
	defer rateLimitMu.Unlock()
	previous := rateLimitNow
	rateLimitNow = now
	return func() {
		rateLimitMu.Lock()
		defer rateLimitMu.Unlock()
		rateLimitNow = previous
	}
}

// reserveRateLimit reports whether the per-hour alert budget can absorb
// another send without committing the slot. The in-memory reservation
// prevents concurrent dispatches from all taking the same final slot while
// the outbound channel is still blocked on SMTP or webhook I/O.
func reserveRateLimit(statePath string, maxPerHour int) (*rateLimitReservation, bool) {
	rateLimitMu.Lock()
	defer rateLimitMu.Unlock()

	if maxPerHour <= 0 {
		return nil, false
	}

	currentHour := rateLimitNow().Format("2006-01-02T15")
	rlPath := filepath.Join(statePath, "ratelimit.json")

	var rl rateLimitState
	// #nosec G304 -- filepath.Join(statePath, "ratelimit.json"); statePath from operator config.
	data, err := os.ReadFile(rlPath)
	if err == nil {
		_ = json.Unmarshal(data, &rl)
	}
	count := 0
	if rl.Hour != currentHour {
		count = 0
	} else {
		count = rl.Count
	}

	key := rateLimitKey{StatePath: statePath, Hour: currentHour}
	if count+rateLimitPending[key] >= maxPerHour {
		return nil, false
	}
	rateLimitPending[key]++
	return &rateLimitReservation{key: key, active: true}, true
}

func releaseRateLimit(reservation *rateLimitReservation) {
	if reservation == nil {
		return
	}
	rateLimitMu.Lock()
	defer rateLimitMu.Unlock()
	releaseRateLimitLocked(reservation)
}

func releaseRateLimitLocked(reservation *rateLimitReservation) {
	if reservation == nil || !reservation.active {
		return
	}
	if pending := rateLimitPending[reservation.key]; pending <= 1 {
		delete(rateLimitPending, reservation.key)
	} else {
		rateLimitPending[reservation.key] = pending - 1
	}
	reservation.active = false
}

// commitRateLimit records one successful dispatch toward the hourly
// budget. Logs the WriteFile error so a disk-full or perm regression
// surfaces in the daemon log instead of silently letting the counter
// drift from the on-disk record.
func commitRateLimit(statePath string, reservation *rateLimitReservation) {
	rateLimitMu.Lock()
	defer rateLimitMu.Unlock()

	releaseRateLimitLocked(reservation)

	currentHour := rateLimitNow().Format("2006-01-02T15")
	rlPath := filepath.Join(statePath, "ratelimit.json")

	var rl rateLimitState
	// #nosec G304 -- filepath.Join under operator-configured statePath.
	if data, err := os.ReadFile(rlPath); err == nil {
		_ = json.Unmarshal(data, &rl)
	}
	if rl.Hour != currentHour {
		rl = rateLimitState{Hour: currentHour}
	}
	rl.Count++
	newData, err := json.Marshal(rl)
	if err != nil {
		fmt.Fprintf(os.Stderr, "alert: rate-limit marshal failed: %v\n", err)
		return
	}
	if err := os.WriteFile(rlPath, newData, 0600); err != nil {
		fmt.Fprintf(os.Stderr, "alert: rate-limit write failed for %s: %v\n", rlPath, err)
	}
}

// checkRateLimit returns true if we can send more alerts this hour.
//
// Deprecated: kept for callers that expect the check-and-increment pattern.
// New code should use reserveRateLimit and commitRateLimit so a failed
// dispatch does not consume the operator's budget.
func checkRateLimit(statePath string, maxPerHour int) bool {
	rateLimitMu.Lock()
	defer rateLimitMu.Unlock()

	rlPath := filepath.Join(statePath, "ratelimit.json")

	currentHour := rateLimitNow().Format("2006-01-02T15")

	var rl rateLimitState
	// #nosec G304 -- filepath.Join(statePath, "ratelimit.json"); statePath from operator config.
	data, err := os.ReadFile(rlPath)
	if err == nil {
		_ = json.Unmarshal(data, &rl)
	}

	// Reset if new hour
	if rl.Hour != currentHour {
		rl = rateLimitState{Hour: currentHour, Count: 0}
	}

	if rl.Count >= maxPerHour {
		return false
	}

	rl.Count++
	newData, _ := json.Marshal(rl)
	_ = os.WriteFile(rlPath, newData, 0600)

	return true
}

func formatDispatchErrors(errs []error) error {
	if len(errs) == 0 {
		return nil
	}
	msgs := make([]string, len(errs))
	for i, e := range errs {
		msgs[i] = e.Error()
	}
	return fmt.Errorf("alert dispatch errors: %s", strings.Join(msgs, "; "))
}

// FillTimestamps stamps now on every finding that carries no Timestamp.
// Realtime producers build findings without one; a zero time sorts before
// every real event in a SIEM and makes the audit finding id collide across
// occurrences, so each sink boundary fills it in.
func FillTimestamps(findings []Finding, now time.Time) {
	for i := range findings {
		if findings[i].Timestamp.IsZero() {
			findings[i].Timestamp = now
		}
	}
}

// Dispatch sends alerts via all configured channels without modifying findings.
func Dispatch(cfg *config.Config, findings []Finding) error {
	return DispatchWithSources(cfg, findings, nil)
}

// DispatchWithSources audits source observations even when notification policy
// filters them out. Only findings reach notification channels and observers;
// sources add audit records without changing alert or auto-response policy.
// Both inputs remain caller-owned and must already carry the times used by
// actions that reference them. Missing times are filled on copies for ad-hoc use.
func DispatchWithSources(cfg *config.Config, findings, sources []Finding) error {
	return DispatchWithEnforcement(cfg, findings, sources, findings)
}

// DispatchNotices delivers notices whose producer already bounds their rate.
// They keep their severity and notification settings, but do not spend or
// wait on the routine alert budget.
func DispatchNotices(cfg *config.Config, findings []Finding) error {
	return DispatchNoticesWithNotificationFilter(cfg, findings, nil)
}

// DispatchNoticesWithNotificationFilter applies operator notification policy
// without hiding notices from audit, phpanel or SSE, or spending the routine
// alert budget.
func DispatchNoticesWithNotificationFilter(cfg *config.Config, findings []Finding, filter func([]Finding) []Finding) error {
	return dispatchWithSources(cfg, findings, nil, findings, nil, DispatchFilters{Notifications: filter}, false, nil)
}

// DispatchWithEnforcement gives central IP enforcement its own finding set.
// Reporting sees both sets, including findings muted by suppression rules.
func DispatchWithEnforcement(cfg *config.Config, findings, sources, enforcement []Finding) error {
	return DispatchWithNotificationFilter(cfg, findings, sources, enforcement, nil, nil, nil)
}

// RepeatGate holds back findings alert email and the generic webhook already
// delivered with the same content. *state.Store implements it; alert cannot
// import state.
type RepeatGate interface {
	// The returned callback must be called once, including on failed or
	// capped sends, with only the successfully delivered findings.
	BeginDelivery([]Finding) ([]Finding, func([]Finding))
}

// DispatchWithNotificationFilter keeps operator policy separate from the
// phpanel and SSE data streams. Notification observers, audit sources and
// central enforcement retain their independent policy boundaries. Delivery
// candidates may include reobserved findings whose history reminder is not due.
// A non-nil gate sends each candidate once per content to email and the generic
// webhook; candidates alone do not repeat observers or enforcement.
// Nil candidates reuse the findings and their filtered notification set.
func DispatchWithNotificationFilter(cfg *config.Config, findings, sources, enforcement, candidates []Finding, filter func([]Finding) []Finding, gate RepeatGate) error {
	return dispatchWithSources(cfg, findings, sources, enforcement, candidates, DispatchFilters{Notifications: filter}, true, gate)
}

// DispatchFilters separates operator notification policy from the decision
// to act on a finding. Neither filter limits abuse reporting.
type DispatchFilters struct {
	Notifications func([]Finding) []Finding
	Enforcement   func([]Finding) []Finding
}

// Dispatch applies Enforcement to responses and Notifications to findings
// and delivery candidates. Both filters must leave their inputs unchanged.
func (filters DispatchFilters) Dispatch(cfg *config.Config, findings, sources, responses, candidates []Finding, gate RepeatGate) error {
	return dispatchWithSources(cfg, findings, sources, responses, candidates, filters, true, gate)
}

func dispatchWithSources(cfg *config.Config, findings, sources, responses, candidates []Finding, filters DispatchFilters, routineBudget bool, gate RepeatGate) error {
	// Deduplicate owns a copy, so stamping cannot race with callers sharing
	// the input or pin a reused unstamped finding to its first dispatch time.
	findings = Deduplicate(findings)
	now := auditNow()
	FillTimestamps(findings, now)
	sources = append([]Finding(nil), sources...)
	FillTimestamps(sources, now)
	notifications := findings
	if filters.Notifications != nil {
		notifications = filters.Notifications(findings)
		// Audit every observation, while registered notification observers
		// retain the same suppression policy as operator notifications.
		sources = append(sources, findings...)
	}

	// Audit log captures every (deduplicated) finding before the class
	// split and the rate limiter, so SIEMs see the complete picture even
	// when email/webhook are throttled or a handled attack goes to the
	// summary instead of the operator-facing channels.
	emitAuditWithSources(cfg, notifications, sources)
	// Every observation, audit sources included, may prove a response
	// applied. Only the delivery set below is classified and summarized.
	evidence := slices.Concat(sources, findings, candidates)
	// The central-intel consumer escalates findings whose IP is in the
	// verified central scored-set.
	enforcement := responses
	if filters.Enforcement != nil {
		enforcement = filters.Enforcement(responses)
	}
	enforcement = Deduplicate(enforcement)
	FillTimestamps(enforcement, now)
	for _, f := range enforcement {
		callCentralHook(f)
	}
	reportFindings(now, responses, findings)
	if len(findings) == 0 && len(candidates) == 0 {
		return nil
	}

	// Publish to passive observers (e.g. SSE subscribers) immediately after
	// auditing, before rate-limit and webhook delivery, so subscribers see
	// the complete picture even when operator-facing channels are throttled.
	if FindingBus != nil {
		for _, f := range findings {
			FindingBus.Publish(f)
		}
	}

	var errs []error

	// Phpanel consumes this webhook as a signed data-plane stream. Send the
	// full deduplicated stream before operator notification suppression and
	// rate limiting, otherwise fleet correlation can miss attacker spread.
	phpanelWebhook := cfg.Alerts.Webhook.Enabled && cfg.Alerts.Webhook.Type == "phpanel"
	if phpanelWebhook {
		if err := enqueuePhpanelFindings(cfg, findings); err != nil {
			addDispatchError(&errs, err)
		}
	}

	findings = notifications
	if candidates != nil {
		findings = Deduplicate(candidates)
		FillTimestamps(findings, now)
		if filters.Notifications != nil {
			findings = filters.Notifications(findings)
		}
	}

	// Summary-class findings report attacks CSM already handled. They leave
	// before disabled_checks, the repeat gate and the hourly cap and go to
	// the summary, muted checks included, so muting never hides activity.
	// Each delivery finding is classified on its own fields: an older audit
	// copy of the same key must not decide the class of an escalated one.
	var summary []Finding
	findings, summary = splitByClass(cfg, findings, evidence)
	if len(summary) > 0 {
		if err := callSummaryHook(cfg, summary); err != nil {
			addDispatchError(&errs, err)
		}
	}

	if len(findings) == 0 {
		return formatDispatchErrors(errs)
	}

	emailFindings := []Finding(nil)
	if cfg.Alerts.Email.Enabled {
		// A delayed or replayed outage finding must not report its own delivery failure.
		emailFindings = filterChecks(findings, append(slices.Clip(cfg.Alerts.Email.DisabledChecks), "alert_email_failed"))
	}

	webhookFindings := []Finding(nil)
	if cfg.Alerts.Webhook.Enabled && !phpanelWebhook {
		webhookFindings = findings
	}

	// The gate runs before the budget so a delivered finding neither spends
	// nor waits on the hourly cap.
	var delivered []Finding
	if gate != nil && (len(emailFindings) > 0 || len(webhookFindings) > 0) {
		eligible, finish := gate.BeginDelivery(Deduplicate(append(append([]Finding(nil), emailFindings...), webhookFindings...)))
		defer func() { finish(Deduplicate(delivered)) }()
		undelivered := make(map[string]bool)
		for _, f := range eligible {
			undelivered[f.Key()] = true
		}
		emailFindings = findingsWithKeys(emailFindings, undelivered)
		webhookFindings = findingsWithKeys(webhookFindings, undelivered)
	}

	// Only routine findings spend the hourly budget. Urgent ones always go
	// out, but they never carry routine findings from the same batch past the
	// cap with them.
	var reservation *rateLimitReservation
	if routineBudget && (hasRoutineFinding(emailFindings) || hasRoutineFinding(webhookFindings)) {
		var ok bool
		reservation, ok = reserveRateLimit(cfg.StatePath, cfg.Alerts.MaxPerHour)
		if ok {
			defer releaseRateLimit(reservation)
		} else {
			fmt.Fprintf(os.Stderr, "Alert rate limit reached (%d/hour), skipping non-critical alert dispatch\n", cfg.Alerts.MaxPerHour)
			emailFindings = urgentFindings(emailFindings)
			webhookFindings = urgentFindings(webhookFindings)
		}
	}

	if len(emailFindings) == 0 && len(webhookFindings) == 0 {
		return formatDispatchErrors(errs)
	}

	routineDispatched := false

	if len(emailFindings) > 0 {
		subject := buildSubject(cfg.Hostname, emailFindings)
		body := FormatAlert(cfg.Hostname, emailFindings)
		if err := SendEmail(cfg, subject, body); err != nil {
			addDispatchError(&errs, fmt.Errorf("email: %w", err))
		} else {
			delivered = append(delivered, emailFindings...)
			routineDispatched = routineDispatched || hasRoutineFinding(emailFindings)
		}
	}

	if len(webhookFindings) > 0 {
		sent, err := sendWebhookFindings(cfg, webhookFindings)
		if err != nil {
			addDispatchError(&errs, fmt.Errorf("webhook: %w", err))
		}
		delivered = append(delivered, sent...)
		routineDispatched = routineDispatched || hasRoutineFinding(sent)
	}

	// An urgent-only email can succeed while the webhook carrying the routine
	// findings fails. Spend the slot only if routine findings were delivered.
	if routineDispatched && reservation != nil {
		commitRateLimit(cfg.StatePath, reservation)
	}

	return formatDispatchErrors(errs)
}

// bypassesRateLimit reports whether a finding is delivered regardless of the
// hourly budget. Reputation delivery is check-keyed: its surface-based severity
// is presentation metadata and must not make sightings that previously
// bypassed the budget disappear.
func bypassesRateLimit(f Finding) bool {
	return f.Severity == Critical || f.Check == "ip_reputation"
}

func findingsWithKeys(findings []Finding, keys map[string]bool) []Finding {
	var out []Finding
	for _, f := range findings {
		if keys[f.Key()] {
			out = append(out, f)
		}
	}
	return out
}

func hasRoutineFinding(findings []Finding) bool {
	for _, f := range findings {
		if !bypassesRateLimit(f) {
			return true
		}
	}
	return false
}

func urgentFindings(findings []Finding) []Finding {
	var out []Finding
	for _, f := range findings {
		if bypassesRateLimit(f) {
			out = append(out, f)
		}
	}
	return out
}

// SendHeartbeat pings a dead man's switch URL.
func SendHeartbeat(cfg *config.Config) {
	if !cfg.Alerts.Heartbeat.Enabled || cfg.Alerts.Heartbeat.URL == "" {
		return
	}
	client := httpClient(10 * time.Second)
	resp, err := client.Get(cfg.Alerts.Heartbeat.URL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Heartbeat failed: %v\n", withoutURL(err))
		return
	}
	defer closeWebhookResponseBody(resp)
}
