// Package control defines the wire protocol between the CSM daemon and
// its local command-line client. The daemon listens on a Unix socket and
// accepts one line-framed JSON request per connection, replying with one
// line-framed JSON response. All types defined here are stable enough to
// be imported by both sides.
package control

import (
	"encoding/json"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/health"
	"github.com/pidginhost/csm/internal/incident"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/store"
)

// DefaultSocketPath is the Unix socket the daemon binds and the client
// dials. It sits next to pam.sock under /var/run/csm so both follow the
// same directory permissions established by the daemon at startup.
const DefaultSocketPath = "/var/run/csm/control.sock"

// Command names. Use constants so typos fail at compile time.
const (
	CmdTierRun         = "tier.run"
	CmdStatus          = "status"
	CmdHistoryRead     = "history.read"
	CmdRulesReload     = "rules.reload"
	CmdGeoIPReload     = "geoip.reload"
	CmdBotRangesReload = "botranges.reload"

	// Phase 2 additions.
	CmdBaseline               = "baseline"
	CmdFirewallStatus         = "firewall.status"
	CmdFirewallState          = "firewall.state"
	CmdFirewallPorts          = "firewall.ports"
	CmdFirewallGrep           = "firewall.grep"
	CmdFirewallAudit          = "firewall.audit"
	CmdFirewallBlock          = "firewall.block"
	CmdFirewallUnblock        = "firewall.unblock"
	CmdFirewallAllow          = "firewall.allow"
	CmdFirewallRemoveAllow    = "firewall.remove_allow"
	CmdFirewallAllowPort      = "firewall.allow_port"
	CmdFirewallRemovePort     = "firewall.remove_port"
	CmdFirewallTempBan        = "firewall.tempban"
	CmdFirewallTempAllow      = "firewall.tempallow"
	CmdFirewallDenySubnet     = "firewall.deny_subnet"
	CmdFirewallRemoveSubnet   = "firewall.remove_subnet"
	CmdFirewallDenyFile       = "firewall.deny_file"
	CmdFirewallAllowFile      = "firewall.allow_file"
	CmdFirewallFlush          = "firewall.flush"
	CmdFirewallRestart        = "firewall.restart"
	CmdFirewallApplyConfirmed = "firewall.apply_confirmed"
	CmdFirewallConfirm        = "firewall.confirm"
	// CmdFirewallActions lists the firewall changes without a settled outcome.
	CmdFirewallActions = "firewall.actions"

	CmdFirewallRollbackStatus = "firewall.rollback_status"
	CmdFirewallRollbackRevert = "firewall.rollback_revert"
	CmdFirewallRollbackOK     = "firewall.rollback_confirm"

	// Backup / restore. Export runs through the daemon (live read of
	// bbolt). Import does not -- it requires a stopped daemon, so the
	// CLI opens the archive and target paths directly.
	CmdStoreExport = "store.export"

	// Audit-log backfill. Streams every finding from the history
	// bucket newer than the supplied cutoff so SIEM operators can
	// seed their pipeline with prior findings the first time they
	// enable audit_log:.
	CmdHistorySince = "history.since"

	CmdPHPRelayStatus       = "phprelay.status"
	CmdPHPRelayIgnoreScript = "phprelay.ignore_script"
	CmdPHPRelayUnignore     = "phprelay.unignore"
	CmdPHPRelayIgnoreList   = "phprelay.ignore_list"
	CmdPHPRelayDryRun       = "phprelay.dry_run"
	CmdPHPRelayThaw         = "phprelay.thaw"

	// Clears one address's accumulated local threat-scoring state. Kept
	// separate from the firewall commands: it changes no block, allow or
	// whitelist entry, only the attack record that ranks the address.
	CmdThreatForget = "threat.forget"

	// CmdAntispamLearn submits one operator file to the antispam learner,
	// as spam or to forget what it taught.
	CmdAntispamLearn = "antispam.learn"
	// CmdAntispamLearnStatus reads recorded outcomes of operator learning
	// requests, or lists the unfinished ones.
	CmdAntispamLearnStatus = "antispam.learn_status"
	// CmdAntispamLearnFresh moves the learning state aside and empties the
	// learning ledger, refused while learning is enabled.
	CmdAntispamLearnFresh = "antispam.learn_fresh_namespace"

	// Phase 2 incident correlation.
	CmdIncidentsList       = "incidents.list"
	CmdIncidentsShow       = "incidents.show"
	CmdIncidentsStatus     = "incidents.status"
	CmdIncidentsBulkStatus = "incidents.bulk_status"

	// CmdActionShow reads one admitted candidate and its attempts from the
	// admission ledger by candidate or action ID, or one firewall change
	// from the firewall journal.
	CmdActionShow = "action.show"
	// CmdActionUndo undoes one change recorded in the firewall journal.
	CmdActionUndo = "action.undo"

	// Full-scan job commands (uncapped-full-scan feature).
	CmdScanEnqueue = "scan.enqueue"
	CmdScanStatus  = "scan.status"
	CmdScanReport  = "scan.report"
	CmdScanCancel  = "scan.cancel"

	// Web UI two-factor enrollment. The begin result is the only place a
	// TOTP secret leaves the daemon, so nothing may log these payloads.
	CmdWebUIMFABegin   = "webui.mfa.begin"
	CmdWebUIMFAConfirm = "webui.mfa.confirm"
	CmdWebUIMFARemove  = "webui.mfa.remove"
	CmdWebUIMFAList    = "webui.mfa.list"
)

// Request is the single JSON object the client sends per connection.
// Args is a raw message so each command defines its own typed payload
// without forcing the transport layer to know about every command.
type Request struct {
	Cmd  string          `json:"cmd"`
	Args json.RawMessage `json:"args,omitempty"`
}

// Response is the single JSON object the daemon returns per connection.
// Ok=false means the request did not run to completion; inspect Error.
// Ok=true means the handler ran and Result holds the typed payload.
type Response struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// TierRunArgs carries parameters for CmdTierRun.
// Tier is one of "critical", "deep", or "all". Alerts=true feeds the
// daemon's normal alert pipeline; false means "scan and report counts
// only" (used by the CLI's dry-run `check-*` commands when they migrate).
type TierRunArgs struct {
	Tier   string `json:"tier"`
	Alerts bool   `json:"alerts"`
}

// TierRunResult summarises what the tier run produced. Findings is only
// populated when TierRunArgs.Alerts was false (the dry-run `csm check*`
// path) so live tier runs do not pay the marshalling cost for the
// no-op case.
type TierRunResult struct {
	Findings    int             `json:"findings"`
	NewFindings int             `json:"new_findings"`
	ElapsedMs   int64           `json:"elapsed_ms"`
	FindingList []alert.Finding `json:"finding_list,omitempty"`
	// BlockListError means the saved blocks were unknown to the run, so no
	// alert was muted because its address is already blocked.
	BlockListError string `json:"block_list_error,omitempty"`
}

// StatusResult mirrors what `csm status` historically printed plus the
// extended health.Snapshot fields used by `csm status --json`. The
// pre-existing fields stay in place; any new client should prefer
// reading Snapshot directly.
type StatusResult struct {
	Version        string `json:"version"`
	UptimeSec      int64  `json:"uptime_sec"`
	LatestScanTime string `json:"latest_scan_time,omitempty"`
	LatestFindings int    `json:"latest_findings"`
	HistoryCount   int    `json:"history_count"`
	DroppedAlerts  int64  `json:"dropped_alerts"`

	// Snapshot is the full health view added in v2.12.0. Older clients
	// that only knew the six legacy fields above will simply ignore it.
	Snapshot *health.Snapshot `json:"snapshot,omitempty"`
}

// HistoryReadArgs carries parameters for CmdHistoryRead.
type HistoryReadArgs struct {
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}

// HistoryReadResult holds a page of historical findings, newest-first.
type HistoryReadResult struct {
	Findings []alert.Finding `json:"findings"`
	Total    int             `json:"total"`
}

// BaselineArgs carries parameters for CmdBaseline.
// Confirm mirrors the CLI's --confirm flag: required when existing
// history would be wiped.
type BaselineArgs struct {
	Confirm bool `json:"confirm"`
}

// BaselineResult reports what a fresh baseline wrote.
type BaselineResult struct {
	Findings       int    `json:"findings"`
	HistoryCleared int    `json:"history_cleared"`
	BinaryHash     string `json:"binary_hash"`
	ConfigHash     string `json:"config_hash"`
	// NeedsConfirm=true means the daemon refused because Confirm was
	// false and HistoryCleared would have been non-zero. The other
	// fields are populated so the CLI can print the same warning as
	// today without a second round trip.
	NeedsConfirm bool `json:"needs_confirm,omitempty"`
}

// FirewallIPArgs is shared by block / unblock / allow / remove-style
// commands that take a single IP and an optional reason. Timeout is
// consumed by tempban/tempallow and MUST parse via time.ParseDuration
// (e.g. "24h", "1h30m", "5m"); empty means permanent. Invalid strings
// are rejected by the handler with a parse error.
type FirewallIPArgs struct {
	IP      string `json:"ip"`
	Reason  string `json:"reason,omitempty"`
	Timeout string `json:"timeout,omitempty"`
}

// FirewallPortArgs covers allow-port / remove-port.
type FirewallPortArgs struct {
	IP     string `json:"ip"`
	Port   int    `json:"port"`
	Proto  string `json:"proto,omitempty"` // "tcp" or "udp"; empty = tcp
	Reason string `json:"reason,omitempty"`
}

// FirewallSubnetArgs covers deny-subnet / remove-subnet.
type FirewallSubnetArgs struct {
	CIDR   string `json:"cidr"`
	Reason string `json:"reason,omitempty"`
}

// FirewallFileArgs carries a batch of IPs for deny-file / allow-file.
// The client reads the file locally and sends the contents over the
// socket so the daemon does not need to open arbitrary paths.
type FirewallFileArgs struct {
	IPs    []string `json:"ips"`
	Reason string   `json:"reason,omitempty"`
}

// FirewallGrepArgs matches the CLI's positional pattern.
type FirewallGrepArgs struct {
	Pattern string `json:"pattern"`
}

// FirewallAuditArgs matches the CLI's optional limit. Limit=0 means
// "use the handler default" (currently 50 lines, matching the old CLI).
type FirewallAuditArgs struct {
	Limit int `json:"limit"`
}

// FirewallApplyConfirmedArgs mirrors the CLI's minutes argument.
type FirewallApplyConfirmedArgs struct {
	Minutes int `json:"minutes"`
}

// FirewallAckResult is the minimal ack returned by mutating firewall
// commands that do not need to report state back (block, allow, etc).
// Message is a short human-readable string the CLI can print verbatim.
type FirewallAckResult struct {
	Message string `json:"message"`
}

// ThreatForgetResult reports what clearing an address's scoring state
// actually removed. Found distinguishes "cleared a stale record" from
// "there was nothing to clear", which the operator cannot otherwise tell
// apart and which decides whether the alert will stop.
// If legacy spellings created multiple records for the same address, Events
// is their total event count and Score is the highest removed record's score.
// Network is the /64 whose spam evidence went with an IPv6 address.
type ThreatForgetResult struct {
	IP      string `json:"ip"`
	Found   bool   `json:"found"`
	Score   int    `json:"score"`
	Events  int    `json:"events"`
	Network string `json:"network,omitempty"`
	Message string `json:"message"`
}

// Web UI MFA error texts. The CLI asks for the code again only on
// WebUIMFAErrBadCode, so the daemon and the CLI share these strings.
const (
	WebUIMFAErrExpired         = "enrollment expired or unknown; run csm webui mfa enroll again"
	WebUIMFAErrBadCode         = "code did not match; check the device clock and enter the current code"
	WebUIMFAErrAlreadyEnrolled = "already enrolled; enroll again with --replace to change device"
)

// WebUIMFABeginArgs starts enrolling the admin token Name. Replace keeps an
// existing enrollment active until the new one is confirmed.
type WebUIMFABeginArgs struct {
	Name    string `json:"name"`
	Replace bool   `json:"replace,omitempty"`
}

// WebUIMFABeginResult carries the new secret as unpadded base32 and its
// otpauth URI. ID names the pending enrollment for confirm.
type WebUIMFABeginResult struct {
	ID     string `json:"id"`
	Secret string `json:"secret"`
	URI    string `json:"uri"`
}

// WebUIMFAConfirmArgs activates a pending enrollment with the app's code.
type WebUIMFAConfirmArgs struct {
	ID   string `json:"id"`
	Code string `json:"code"`
}

// WebUIMFAConfirmResult names the enrolled token and how many of its
// browser sessions were logged out.
type WebUIMFAConfirmResult struct {
	Name            string `json:"name"`
	SessionsRevoked int    `json:"sessions_revoked"`
}

// WebUIMFARemoveArgs names the token whose enrollment to delete.
type WebUIMFARemoveArgs struct {
	Name string `json:"name"`
}

// WebUIMFARemoveResult reports whether an enrollment existed and how many
// browser sessions were logged out with it.
type WebUIMFARemoveResult struct {
	Removed         bool `json:"removed"`
	SessionsRevoked int  `json:"sessions_revoked"`
}

// WebUIMFAListed is one enrollment, without its secret. Unusable marks an
// enrollment whose stored secret is unreadable, so its logins always fail.
type WebUIMFAListed struct {
	Name       string    `json:"name"`
	EnrolledAt time.Time `json:"enrolled_at"`
	Unusable   bool      `json:"unusable,omitempty"`
}

// WebUIMFAListResult lists enrollments. LoadError is set when the
// enrollments could not be read and every admin login is refused.
type WebUIMFAListResult struct {
	Enrolled   []WebUIMFAListed `json:"enrolled"`
	RequireMFA bool             `json:"require_mfa"`
	LoadError  string           `json:"load_error,omitempty"`
}

// AntispamLearnArgs carries one file for CmdAntispamLearn. The snapshot
// travels as bytes, never a path the daemon would open. RequestID is
// random per file and reused only by transport retries; SnapshotSHA binds
// it to the bytes. Name is the file's basename, for the action record.
type AntispamLearnArgs struct {
	Action      string `json:"action"`
	RequestID   string `json:"request_id"`
	Name        string `json:"name"`
	SnapshotSHA string `json:"snapshot_sha"`
	Snapshot    []byte `json:"snapshot"`
}

// AntispamLearnCluster is one cluster's result; ClusterID 0 is a part that
// resolved to no cluster (a skip).
type AntispamLearnCluster struct {
	ClusterID uint64 `json:"cluster_id,omitempty"`
	Result    string `json:"result"`
}

// AntispamLearnResult is the outcome of one file. ExitOK is false for any
// skipped, failed, partial or pending file.
type AntispamLearnResult struct {
	RequestID string                 `json:"request_id"`
	Clusters  []AntispamLearnCluster `json:"clusters,omitempty"`
	Digests   []string               `json:"digests,omitempty"`
	Outcome   string                 `json:"outcome"`
	ExitOK    bool                   `json:"exit_ok"`
}

// AntispamLearnStatusArgs names request IDs; none lists every unfinished
// request.
type AntispamLearnStatusArgs struct {
	RequestIDs []string `json:"request_ids,omitempty"`
}

// AntispamLearnStatusCluster is one cluster's recorded result; Phase is set
// while its publication is unfinished.
type AntispamLearnStatusCluster struct {
	ClusterID uint64 `json:"cluster_id,omitempty"`
	Result    string `json:"result"`
	Phase     string `json:"phase,omitempty"`
}

// AntispamLearnStatus is what the daemon recorded for one request ID.
type AntispamLearnStatus struct {
	RequestID string                       `json:"request_id"`
	Action    string                       `json:"action,omitempty"`
	Found     bool                         `json:"found"`
	Done      bool                         `json:"done"`
	ExitOK    bool                         `json:"exit_ok"`
	Outcome   string                       `json:"outcome,omitempty"`
	Digests   []string                     `json:"digests,omitempty"`
	Clusters  []AntispamLearnStatusCluster `json:"clusters,omitempty"`
}

// AntispamLearnStatusResult answers CmdAntispamLearnStatus.
type AntispamLearnStatusResult struct {
	Requests []AntispamLearnStatus `json:"requests"`
}

// AntispamLearnFreshResult answers CmdAntispamLearnFresh: where the old
// learning directory went, empty when there was none.
type AntispamLearnFreshResult struct {
	Archived string `json:"archived,omitempty"`
}

// FirewallRollbackStatus reports the pending tentative-apply state for
// the firewall settings section. Pending=false means nothing in flight;
// the other fields are zero in that case.
type FirewallRollbackStatus struct {
	Pending          bool   `json:"pending"`
	AppliedAtRFC3339 string `json:"applied_at,omitempty"`
	ExpiresAtRFC3339 string `json:"expires_at,omitempty"`
	SecondsRemaining int64  `json:"seconds_remaining,omitempty"`
	AppliedBy        string `json:"applied_by,omitempty"`
	PrevHash         string `json:"prev_hash,omitempty"`
	NewHash          string `json:"new_hash,omitempty"`
}

// FirewallStateResult is every saved firewall row, for a command that cannot
// open the database because the daemon has it. StatePath says whose rows
// they are. Fresh means this host never saved any.
type FirewallStateResult struct {
	StatePath string                 `json:"state_path"`
	Fresh     bool                   `json:"fresh,omitempty"`
	State     firewall.FirewallState `json:"state"`
}

// FirewallStatusResult mirrors what `csm firewall status` prints.
// Fields match the CLI output one-to-one so the client can format
// identically without calling firewall.LoadState itself.
type FirewallStatusResult struct {
	Enabled bool `json:"enabled"`
	// RulesLeft: the firewall is off but an earlier run's rules still
	// enforce. RulesLeftError says why the daemon could not tell.
	RulesLeft      bool   `json:"rules_left,omitempty"`
	RulesLeftError string `json:"rules_left_error,omitempty"`
	// StateError means the saved block and allow counts are unknown.
	StateError      string                 `json:"state_error,omitempty"`
	TCPIn           []string               `json:"tcp_in"`
	TCPOut          []string               `json:"tcp_out"`
	UDPIn           []string               `json:"udp_in"`
	UDPOut          []string               `json:"udp_out"`
	Restricted      []string               `json:"restricted"`
	PassiveFTPStart int                    `json:"passive_ftp_start"`
	PassiveFTPEnd   int                    `json:"passive_ftp_end"`
	TCPOutAllow     []string               `json:"tcp_out_allow,omitempty"`
	ProtocolAllow   []string               `json:"protocol_allow,omitempty"`
	TCPInAllow      []string               `json:"tcp_in_allow,omitempty"`
	InfraIPCount    int                    `json:"infra_ip_count"`
	BlockedCount    int                    `json:"blocked_count"`
	BlockedNetCount int                    `json:"blocked_net_count"`
	AllowedCount    int                    `json:"allowed_count"`
	SYNFlood        bool                   `json:"syn_flood"`
	ConnRateLimit   int                    `json:"conn_rate_limit"`
	LogDropped      bool                   `json:"log_dropped"`
	LogRate         int                    `json:"log_rate"`
	RecentBlocked   []FirewallBlockedEntry `json:"recent_blocked,omitempty"`
}

// FirewallBlockedEntry is one entry in FirewallStatusResult.RecentBlocked.
type FirewallBlockedEntry struct {
	IP        string `json:"ip"`
	Reason    string `json:"reason"`
	BlockedAt string `json:"blocked_at"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

// FirewallListResult is returned by ports / grep / audit: a freeform
// line-based payload the CLI prints verbatim.
type FirewallListResult struct {
	Lines []string `json:"lines"`
}

// SupportBundleExportName is the fixed basename for a daemon-staged diagnostic export.
const SupportBundleExportName = "store-export.tar.zst"

// StoreExportArgs configures CmdStoreExport. Ordinary exports use an absolute
// destination. A support bundle leaves it empty so an older daemon fails closed.
type StoreExportArgs struct {
	DstPath string `json:"dst_path"`
	// Stage asks the daemon to write the archive under its own state
	// directory (the one place its sandbox guarantees writable) instead of
	// DstPath; the result's Path names the staged file for the CLI to move.
	Stage bool `json:"stage,omitempty"`
	// A digest requests a staged diagnostics export using the collector's redaction set.
	SupportRedactionSHA256 string `json:"support_redaction_sha256,omitempty"`
}

// HistorySinceArgs configures CmdHistorySince. Since is RFC 3339; an
// empty value yields nothing (caller mistake, not "everything", to
// avoid accidental whole-DB dumps over the socket).
type HistorySinceArgs struct {
	Since string `json:"since"`
}

// HistorySinceResult holds every finding newer than Since, oldest
// first so a downstream JSONL writer produces chronologically-sorted
// lines.
type HistorySinceResult struct {
	Findings []alert.Finding `json:"findings"`
}

// StoreExportResult summarises a successful export.
type StoreExportResult struct {
	Path          string `json:"path"`
	Bytes         int64  `json:"bytes"`
	ArchiveSHA256 string `json:"archive_sha256"`
	BboltSHA256   string `json:"bbolt_sha256"`
}

// PHPRelayStatusRequest carries no parameters.
type PHPRelayStatusRequest struct{}

// PHPRelayStatusResponse summarises the running detector state.
type PHPRelayStatusResponse struct {
	Enabled               bool           `json:"enabled"`
	Platform              string         `json:"platform"`
	DryRun                bool           `json:"dry_run"`
	EffectiveAccountLimit int            `json:"effective_account_limit"`
	ScriptsTracked        int            `json:"scripts_tracked"`
	IPsTracked            int            `json:"ips_tracked"`
	AccountsTracked       int            `json:"accounts_tracked"`
	MsgIDIndexSize        int            `json:"msgid_index_size"`
	IgnoresActive         int            `json:"ignores_active"`
	RecentFindings        map[string]int `json:"recent_findings"` // path -> count last 1h
}

type PHPRelayIgnoreScriptRequest struct {
	ScriptKey string `json:"script_key"`
	ForHours  int    `json:"for_hours"` // 0 -> default 7d (168h)
	Persist   bool   `json:"persist"`
	Reason    string `json:"reason"`
	AddedBy   string `json:"added_by"`
}

type PHPRelayIgnoreScriptResponse struct {
	ExpiresAt time.Time `json:"expires_at"`
}

type PHPRelayUnignoreRequest struct {
	ScriptKey string `json:"script_key"`
	Persist   bool   `json:"persist"`
}

type PHPRelayIgnoreEntry struct {
	ScriptKey string    `json:"script_key"`
	ExpiresAt time.Time `json:"expires_at"`
	AddedBy   string    `json:"added_by"`
	Reason    string    `json:"reason"`
}

type PHPRelayIgnoreListResponse struct {
	Entries []PHPRelayIgnoreEntry `json:"entries"`
}

type PHPRelayDryRunRequest struct {
	Mode    string `json:"mode"` // "on" | "off" | "reset"
	Persist bool   `json:"persist"`
}

type PHPRelayDryRunResponse struct {
	Effective bool   `json:"effective"`
	Source    string `json:"source"` // "runtime" | "bbolt" | "csm.yaml"
}

type PHPRelayThawRequest struct {
	MsgID string `json:"msg_id"`
	By    string `json:"by"`
}

type PHPRelayThawResponse struct {
	Stderr string `json:"stderr,omitempty"`
}

// ActionUndoArgs names the firewall change CmdActionUndo undoes.
type ActionUndoArgs struct {
	ID string `json:"id"`
}

// ActionShowArgs names the candidate or action CmdActionShow reads.
type ActionShowArgs struct {
	ID string `json:"id"`
}

// IncidentShowArgs targets a single incident by id.
type IncidentShowArgs struct {
	ID string `json:"id"`
}

// IncidentListArgs pages CmdIncidentsList. All=true returns every
// matching incident and should be reserved for offline export-style use.
type IncidentListArgs struct {
	Limit  int    `json:"limit,omitempty"`
	Offset int    `json:"offset,omitempty"`
	Status string `json:"status,omitempty"` // all / active / open / contained / resolved / dismissed
	All    bool   `json:"all,omitempty"`
}

// IncidentListResult is the bounded list envelope returned by
// CmdIncidentsList. Total is computed before paging so the CLI can show
// the next offset without a second command.
type IncidentListResult struct {
	Items  []incident.Incident `json:"items"`
	Total  int                 `json:"total"`
	Offset int                 `json:"offset"`
	Limit  int                 `json:"limit"`
	Status string              `json:"status"`
}

// IncidentStatusArgs transitions an incident's status.
type IncidentStatusArgs struct {
	ID      string `json:"id"`
	Status  string `json:"status"` // open / contained / resolved / dismissed
	Details string `json:"details,omitempty"`
}

// IncidentBulkStatusArgs previews or applies the same status transition
// to stale incidents matching the supplied exact filters.
type IncidentBulkStatusArgs struct {
	Status           string    `json:"status,omitempty"` // active / open / contained
	To               string    `json:"to,omitempty"`     // resolved / dismissed
	OlderThanSeconds int64     `json:"older_than_seconds,omitempty"`
	LastSeenBefore   time.Time `json:"last_seen_before,omitempty"`
	Kind             string    `json:"kind,omitempty"`
	Domain           string    `json:"domain,omitempty"`
	Account          string    `json:"account,omitempty"`
	Mailbox          string    `json:"mailbox,omitempty"`
	Limit            int       `json:"limit,omitempty"`
	Apply            bool      `json:"apply,omitempty"`
	Confirm          bool      `json:"confirm,omitempty"`
	Details          string    `json:"details,omitempty"`
}

// IncidentBulkStatusResult reports the full match count plus the
// bounded set of incidents that were previewed or changed.
type IncidentBulkStatusResult struct {
	DryRun           bool                      `json:"dry_run"`
	Matched          int                       `json:"matched"`
	Updated          int                       `json:"updated"`
	Limit            int                       `json:"limit"`
	Status           string                    `json:"status"`
	To               string                    `json:"to"`
	OlderThanSeconds int64                     `json:"older_than_seconds,omitempty"`
	LastSeenBefore   time.Time                 `json:"last_seen_before,omitempty"`
	Items            []incident.BulkStatusItem `json:"items"`
}

// ScanEnqueueRequest carries parameters for CmdScanEnqueue.
// Phase 1 accepts only Scope="account". Target is the cPanel username to scan.
// RespectIgnores gates whether cfg.Suppressions.IgnorePaths apply during the scan.
// Quarantine records the quarantine intent for use by a later phase; no live
// auto-response is wired in Phase 1.
type ScanEnqueueRequest struct {
	Scope          string `json:"scope"`
	Target         string `json:"target"`
	RespectIgnores bool   `json:"respect_ignores"`
	Quarantine     bool   `json:"quarantine"`
}

// ValidScanAccountTarget reports whether target is a single account name, not
// a path. Full-scan handlers join this value under /home, so slashes, dot-only
// names, spaces, and control bytes must be rejected at the protocol boundary.
func ValidScanAccountTarget(target string) bool {
	return platform.ValidAccountName(target)
}

// ScanEnqueueResponse carries the job ID and initial state ("queued").
type ScanEnqueueResponse struct {
	JobID string `json:"job_id"`
	State string `json:"state"`
}

// ScanStatusRequest carries an optional job ID for CmdScanStatus.
// An empty JobID requests the full job list; a concrete ID returns that job only.
type ScanStatusRequest struct {
	JobID string `json:"job_id,omitempty"`
}

// ScanStatusResponse carries a single job or the full list depending on the request.
type ScanStatusResponse struct {
	Job  *store.ScanJobRecord  `json:"job,omitempty"`
	Jobs []store.ScanJobRecord `json:"jobs,omitempty"`
}

// ScanReportRequest carries parameters for CmdScanReport.
// Offset and Limit follow the usual slice semantics; Limit=0 returns all findings.
type ScanReportRequest struct {
	JobID  string `json:"job_id"`
	Offset int    `json:"offset,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

// ScanReportResponse carries the job record, the requested page of findings, and
// the total finding count for the job (before paging).
type ScanReportResponse struct {
	Job      store.ScanJobRecord `json:"job"`
	Findings []alert.Finding     `json:"findings"`
	Total    int                 `json:"total"`
}

// ScanCancelRequest carries the job ID for CmdScanCancel.
type ScanCancelRequest struct {
	JobID string `json:"job_id"`
}

// ScanCancelResponse reports the job ID and its state after cancellation.
type ScanCancelResponse struct {
	JobID string `json:"job_id"`
	State string `json:"state"`
}
