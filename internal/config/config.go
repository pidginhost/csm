package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pidginhost/csm/internal/antispam"
	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/stalwartapi"
	"github.com/pidginhost/csm/internal/stalwartlog"
)

// WebUIToken is one entry in WebUI.Tokens. Scope must be "admin", "read" or
// "unban". AllowedIPs, when set, limits where the token is accepted from.
type WebUIToken struct {
	Name       string   `yaml:"name"`
	Token      string   `yaml:"token"`
	Scope      string   `yaml:"scope"`
	IssuedAt   string   `yaml:"issued_at"`
	ExpiresAt  string   `yaml:"expires_at,omitempty"`
	AllowedIPs []string `yaml:"allowed_ips,omitempty"`
}

const (
	// DefaultBlockExpiry is how long an automatic temporary block lasts when
	// auto_response.block_expiry is unset.
	DefaultBlockExpiry = "24h"
	// DefaultMaxBlocksPerHour is the safe hourly cap used when the operator
	// leaves auto_response.max_blocks_per_hour unset or sets it to 0.
	DefaultMaxBlocksPerHour = 50
	// File response limits share one rolling window across automatic cleaners
	// and quarantine. Zero selects these defaults, never an unlimited budget.
	DefaultMaxFileActionsPerHour           = 50
	DefaultMaxFileActionsPerAccountPerHour = 10
	DefaultMaxFileActionFailuresPerHour    = 3
	// MaxFileResponseLimit bounds retained hourly safety reservations.
	MaxFileResponseLimit = 10000
	// DefaultNetBlockThreshold is how many blocked addresses in one IPv4 /24
	// or IPv6 /64 escalate to a subnet block when the key is unset.
	DefaultNetBlockThreshold = 3
	// DefaultNetBlockWindow is how far back blocked addresses count toward
	// netblock_threshold when auto_response.netblock_window is unset. Hosts
	// that rotate through a /24 keep one address blocked at a time, so only
	// counting live blocks never reaches the threshold.
	DefaultNetBlockWindow = "168h"
	// DefaultPermBlockCount is how many temporary blocks inside the interval
	// lengthen an address's block to 30 days when the key is unset.
	DefaultPermBlockCount = 4
	// DefaultPermBlockInterval is the window used to count temporary blocks
	// when auto_response.permblock_interval is unset.
	DefaultPermBlockInterval = "24h"
	// MinBlockEscalationCount is the lowest meaningful value for either
	// counter. Below it there is no pattern to escalate from.
	MinBlockEscalationCount = 2
	// DefaultMailSprayBlockExpiry is how long a mail login spray block lasts
	// when thresholds.mail_spray_block_expiry is unset.
	DefaultMailSprayBlockExpiry = "720h"
)

const (
	// DefaultExposedFileScanDepth is the number of directory levels below a
	// document root inspected by the web-exposed-file detector.
	DefaultExposedFileScanDepth = 2
	// MaxExposedFileScanDepth prevents a configuration typo from turning the
	// hourly detector into an effectively unbounded filesystem traversal.
	MaxExposedFileScanDepth = 10

	// DefaultDropperUnlinkTTLSec is how long the realtime monitor waits after
	// a fresh PHP/executable lands under a web docroot before probing whether
	// it self-deleted. Long enough that upgrade staging has settled, short
	// enough that a dropper is reported minutes after it vanishes.
	DefaultDropperUnlinkTTLSec = 300
	// MinDropperUnlinkTTLSec / MaxDropperUnlinkTTLSec bound the operator
	// knob: below 30s legitimate installers race the probe, above 1h the
	// tracker holds state for little detection gain.
	MinDropperUnlinkTTLSec = 30
	MaxDropperUnlinkTTLSec = 3600

	// DefaultHTTPScannerErrorPct is the fallback percentage gate for the
	// URL scanner-profile detector when the operator leaves it unset.
	DefaultHTTPScannerErrorPct = 90
	// DefaultHTTPScannerMinDistinctPaths is the fallback breadth gate for
	// distinct probe paths when the operator leaves it unset.
	DefaultHTTPScannerMinDistinctPaths = 10
	// HTTPScannerMaxDistinctPaths matches the detector's per-IP path cap.
	// Higher configured breadth thresholds can never be reached.
	HTTPScannerMaxDistinctPaths = 512

	// SlowBruteMinThreshold is the smallest useful long-horizon failure
	// threshold: the detector also requires this many distinct mailboxes.
	SlowBruteMinThreshold = 3
	// SlowBruteMaxThreshold matches the detector's bounded per-IP timestamp
	// history. A larger value could never fire and would make the knob lie.
	SlowBruteMaxThreshold = 1024
	// SlowBruteMaxWindowMin bounds long-lived per-IP state while still allowing
	// operators to cover paced attacks over a full week.
	SlowBruteMaxWindowMin = 7 * 24 * 60
)

// DefaultHTTPScannerStatusCodes returns a fresh copy of the probe-error
// statuses used when the operator leaves the scanner status list unset.
func DefaultHTTPScannerStatusCodes() []int {
	return []int{404, 403}
}

const (
	// DefaultHTTPASNCrawlMinIPs is the minimum distinct source IPs from one
	// ASN inside the window before http_asn_crawl fires. 0 disables the detector.
	DefaultHTTPASNCrawlMinIPs = 25
	// DefaultXMLRPCThreshold is the per-IP POST /xmlrpc.php count that trips
	// xmlrpc_abuse in access-log based detectors. 0 disables the check; an
	// absent key defaults to this. Raised from the legacy 30 so
	// Jetpack/WooCommerce sites, which legitimately make many xmlrpc.php calls,
	// are not hard-blocked.
	DefaultXMLRPCThreshold = 100
	// DefaultHTTPASNCrawlMinExpensive is the minimum uncacheable requests from
	// the ASN inside the window before http_asn_crawl fires.
	DefaultHTTPASNCrawlMinExpensive = 250
	// DefaultHTTPASNCrawlMinSharePct is the minimum percentage of a single
	// account's total uncacheable requests that must come from one ASN.
	DefaultHTTPASNCrawlMinSharePct = 50
	// DefaultHTTPASNCrawlHighAmpPct is the percentage threshold above which the
	// ASN's share triggers a High-severity finding instead of Warning.
	DefaultHTTPASNCrawlHighAmpPct = 50
	// DefaultHTTPASNCrawlHighVolMult is the multiplier applied to MinExpensive
	// for the High-severity volume threshold.
	DefaultHTTPASNCrawlHighVolMult = 4
	// DefaultHTTPASNCrawlMaxPrefix is the maximum number of distinct /24
	// prefixes (IPv4) or /48 prefixes (IPv6) within the ASN before the finding
	// is promoted to Critical (distributed saturation pattern).
	DefaultHTTPASNCrawlMaxPrefix = 8
	// DefaultHTTPASNCrawl16PrefPct is the percentage of IPs that must share a
	// /16 prefix for the condensed-prefix heuristic to apply.
	DefaultHTTPASNCrawl16PrefPct = 60
	// DefaultHTTPASNCrawlMaxTrackedIPs caps how many source IPs per ASN the
	// rolling window keeps in memory.
	DefaultHTTPASNCrawlMaxTrackedIPs = 20000
	// DefaultHTTPASNCrawlWindowMin is the rolling window length in minutes.
	DefaultHTTPASNCrawlWindowMin = 60
	// DefaultHTTPASNCrawlTempban is the ban duration applied when the detector
	// fires and auto-response is enabled.
	DefaultHTTPASNCrawlTempban = "24h"
)

// httpASNCrawlReverseProxySeed is the built-in safety list of reverse-proxy
// CDN ASNs (Cloudflare, Fastly, Akamai). Edge IPs from these never form a
// finding or tempban; real-client attribution requires web_server.trusted_proxies.
var httpASNCrawlReverseProxySeed = []uint{13335, 54113, 20940}

// MailLogsConfig controls how postfix/dovecot logs are read.
//
//	source: auto    - journal when syslog goes through journald and journald
//	                  stores entries; otherwise file, then journal.
//	source: file    - require log file at the platform-default path.
//	source: journal - read from systemd-journald (units must be set).
//
// Units is consulted for journal fallback: the daemon matches each
// systemd unit by name, appending ".service" for bare service names.
type MailLogsConfig struct {
	Source string   `yaml:"source"`          // auto | file | journal
	File   string   `yaml:"file,omitempty"`  // override platform default
	Units  []string `yaml:"units,omitempty"` // for journal source
}

// StalwartConfig locates the Stalwart mail server log CSM reads on hosts
// where Stalwart is the mail server. Ports maps listeners on non-standard
// ports, as "PORT:PROTOCOL" with protocol smtp, imap, pop3, sieve or http.
type StalwartConfig struct {
	LogDir    string   `yaml:"log_dir"`
	LogPrefix string   `yaml:"log_prefix"`
	Ports     []string `yaml:"ports,omitempty"`
	// APIURL is where `csm stalwart setup` and doctor reach Stalwart's
	// admin API.
	APIURL string `yaml:"api_url,omitempty"`
	// APIKeyFile holds the API key the daemon acts on Stalwart with.
	APIKeyFile string `yaml:"api_key_file,omitempty"`
}

type Config struct {
	ConfigFile string `yaml:"-"`
	ConfigDir  string `yaml:"-" hotreload:"restart"` // /etc/csm/conf.d (or operator override); empty means no drop-ins loaded
	// RemovedKeys lists settings found in the loaded YAML that no release
	// reads any more; Validate turns them into warnings.
	RemovedKeys []string `yaml:"-"`

	Hostname string `yaml:"hostname" hotreload:"restart"`

	// Mode is the operator's posture for this host. "enforce" (default)
	// leaves every subsystem under its own switch. "observe" declares that
	// CSM must not change host state: the daemon skips the host integration
	// files it otherwise deploys at startup, and a config that still enables
	// a state-changing subsystem is refused by name instead of being
	// silently rewritten. Rewriting would be persisted: the config
	// re-signing path marshals the in-memory config back over csm.yaml.
	Mode string `yaml:"mode" hotreload:"restart"`

	Alerts struct {
		Email struct {
			Enabled        bool     `yaml:"enabled"`
			To             []string `yaml:"to"`
			From           string   `yaml:"from"`
			SMTP           string   `yaml:"smtp"`
			SMTPCAFile     string   `yaml:"smtp_ca_file"`
			DisabledChecks []string `yaml:"disabled_checks"`
		} `yaml:"email"`
		Webhook struct {
			Enabled bool   `yaml:"enabled"`
			URL     string `yaml:"url"`
			Type    string `yaml:"type"` // slack, discord, generic, phpanel

			// HMACSecret is the shared secret used to sign each request when
			// Type=="phpanel". Read from this field directly OR via HMACSecretEnv
			// (env wins, for secret hygiene).
			HMACSecret    string `yaml:"hmac_secret,omitempty"`
			HMACSecretEnv string `yaml:"hmac_secret_env,omitempty"`
		} `yaml:"webhook"`
		Heartbeat struct {
			Enabled bool   `yaml:"enabled"`
			URL     string `yaml:"url"`
		} `yaml:"heartbeat"`
		MaxPerHour int `yaml:"max_per_hour"`

		// AuditLog ships every (deduplicated) finding to one or more
		// SIEM-friendly destinations. Schema is stable: parsers can
		// pin on the v=1 contract. Both sub-blocks default off; the
		// alert pipeline behaves identically to before when neither
		// is enabled.
		AuditLog struct {
			File struct {
				Enabled bool   `yaml:"enabled"`
				Path    string `yaml:"path"` // default: /var/log/csm/audit.jsonl
			} `yaml:"file"`
			Syslog struct {
				Enabled   bool   `yaml:"enabled"`
				Network   string `yaml:"network"`  // udp | tcp | unix | unixgram | tls
				Address   string `yaml:"address"`  // host:port or filesystem path
				Facility  string `yaml:"facility"` // default: local0
				TLSCAFile string `yaml:"tls_ca"`   // optional CA cert for tls
			} `yaml:"syslog"`
		} `yaml:"audit_log"`

		// BlockDigest adds a per-country roll-up of auto-blocked IPs to the
		// daily alert summary so operators see when their customers'
		// countries get blocked. The hotreload:"restart" tag overrides the
		// safe Alerts parent: the collector and its ticker are built once at
		// startup.
		BlockDigest struct {
			Enabled   bool     `yaml:"enabled"`
			Countries []string `yaml:"countries"`
			Interval  string   `yaml:"interval"`
			Live      bool     `yaml:"live"`
			SendOn    string   `yaml:"send_on"`
			Channel   string   `yaml:"channel"`
			MinBlock  int      `yaml:"min_block"`
		} `yaml:"block_digest" hotreload:"restart"`
	} `yaml:"alerts" hotreload:"safe"`

	Integrity struct {
		BinaryHash string `yaml:"binary_hash"`
		ConfigHash string `yaml:"config_hash"`
		// ConfdHash covers the conf.d drop-in fragments merged on top of the
		// main config. Empty when no fragments exist, so configs without
		// conf.d stay byte-identical to their pre-existing baseline. Without
		// it an attacker with write access to conf.d could override any
		// setting (auto_response, block_ips, dry_run) without tripping
		// integrity verification.
		ConfdHash string `yaml:"confd_hash"`
		Immutable bool   `yaml:"immutable"`
	} `yaml:"integrity"`

	// ConfD holds operator policy for the conf.d drop-in directory. It lives
	// outside the integrity block on purpose: config_hash skips that block,
	// so an exemption placed there could be added without tripping
	// verification. Here it is covered by config_hash like any other key.
	ConfD struct {
		// IntegrityExempt names drop-in fragments (bare filenames) whose
		// content is left out of integrity.confd_hash. A fragment its owning
		// integration rewrites on its own schedule cannot be pinned by a
		// static hash without turning every restart into a manual rehash.
		// Every other fragment stays covered. Fragments cannot set this key.
		IntegrityExempt []string `yaml:"integrity_exempt,omitempty"`
	} `yaml:"confd,omitempty" hotreload:"safe"`

	Thresholds struct {
		MailQueueWarn       int `yaml:"mail_queue_warn"`
		MailQueueCrit       int `yaml:"mail_queue_crit"`
		DeepScanIntervalMin int `yaml:"deep_scan_interval_min"`
		// ExposedFileScanDepth bounds how many directory levels below each
		// docroot the web-exposed-file detector descends (default 2, maximum
		// 10). Dumps and backups almost always sit at or just under the web root.
		ExposedFileScanDepth  int `yaml:"exposed_file_scan_depth"`
		MultiIPLoginThreshold int `yaml:"multi_ip_login_threshold"`
		MultiIPLoginWindowMin int `yaml:"multi_ip_login_window_min"`
		// CredStuffingDistinctAccounts is the number of distinct accounts a
		// single source IP must fail against inside the multi_ip_login window
		// to raise a credential_stuffing finding. This is the breadth signal
		// (one source, many accounts) that the count-based pam_bruteforce
		// detector does not catch. Default 5 when unset or <=0, matching the
		// always-on posture of the sibling multi_ip_login_threshold.
		CredStuffingDistinctAccounts int `yaml:"cred_stuffing_distinct_accounts"`
		// PAMBruteforceThreshold is the number of PAM authentication
		// failures (SSH, mail, FTP via pam_csm) from one source IP inside
		// PAMBruteforceWindowMin minutes before pam_bruteforce fires and the
		// address is auto-blocked. Defaults 5 failures in 10 minutes.
		PAMBruteforceThreshold int `yaml:"pam_bruteforce_threshold"`
		PAMBruteforceWindowMin int `yaml:"pam_bruteforce_window_min"`
		PluginCheckIntervalMin int `yaml:"plugin_check_interval_min"`
		BruteForceWindow       int `yaml:"brute_force_window"`

		// DomlogMaxFiles caps how many per-domain access logs the WP brute
		// force check scans per cycle. Sites are ranked by recent mtime so
		// the cap chops least-active domains. Default 1000. Bump on hosts
		// with many active domains so late-alphabet sites are not skipped.
		DomlogMaxFiles int `yaml:"domlog_max_files"`

		// PHPConfigWalkMaxDirs caps how many directories the PHP configuration
		// scan walks below a single document root. Reaching it leaves the rest
		// of that root unexamined, which is reported as an incomplete scan.
		// Shared-hosting accounts routinely carry tens of thousands of
		// directories under vendor and node_modules trees, so raise this rather
		// than accept the gap. Default 50000.
		PHPConfigWalkMaxDirs int `yaml:"php_config_walk_max_dirs"`

		// PHPConfigWalkMaxEntries caps how many directory entries that same
		// walk examines below one document root. A shallow tree holding very
		// many files reaches this before the directory ceiling. Default 500000.
		PHPConfigWalkMaxEntries int `yaml:"php_config_walk_max_entries"`

		// AccountScanMaxFiles caps how many account and mail-domain paths
		// account-scoped scanners iterate per cycle. This covers SSH keys,
		// cPanel API tokens, Dovecot shadow files, CMS DB scans, forwarders,
		// user crontabs, and account .config backdoor paths. Paths are
		// ranked by mtime desc so the cap chops least-active accounts.
		// Default 10000 covers typical cPanel hosts with no cap effect.
		// Raise on very large multi-tenant hosts where late-mtime accounts
		// get skipped.
		AccountScanMaxFiles int `yaml:"account_scan_max_files"`

		// CrontabBase64BlobMaxBytes caps a single base64 candidate before
		// decoding in MatchCrontabPatternsDeep. Default 16384 encoded
		// bytes (~12 KiB decoded) comfortably fits any realistic gsocket
		// or `base64 -d|bash` payload while bounding work on adversarial
		// input. Raise on hosts where csm_checks_crontab_base64_truncated_total
		// shows recurring truncation. Must be a multiple of 4: standard
		// base64 requires aligned input or the decode fails and the
		// candidate is silently skipped.
		CrontabBase64BlobMaxBytes int `yaml:"crontab_base64_blob_max_bytes"`

		// DomlogTailLines is how many trailing lines the WP brute force
		// check reads from each per-domain access log per cycle. Default
		// 500 covers roughly 10 minutes of traffic on a busy site. Raise
		// on hosts where slow-burn attacks against high-volume domains
		// spread across more than 500 lines per scan interval, so the
		// per-IP counter window is wide enough to trip a threshold.
		DomlogTailLines int `yaml:"domlog_tail_lines"`

		// DomlogMaxAgeMin is how many minutes back the WP brute force
		// scanner accepts a per-domain access log as "fresh enough to
		// scan." Logs whose mtime is older than this are skipped. Default
		// 30 keeps the scan focused on currently-active vhosts. Raise on
		// low-traffic hosts where a slow-burn dictionary attack against
		// a quiet domain still needs to fall inside the window.
		DomlogMaxAgeMin int `yaml:"domlog_max_age_min"`

		// MailLogTailLines is how many trailing lines CheckMailPerAccount
		// reads from /var/log/exim_mainlog per cycle. Default 500. Raise
		// on busy mail hosts where a single account's spam burst spreads
		// across more than 500 lines per cycle.
		MailLogTailLines int `yaml:"mail_log_tail_lines"`

		// SyslogMessagesTailLines is kept for direct CheckFTPLogins callers
		// that do not pass a state store. The daemon's store-backed FTP detector
		// follows /var/log/messages forward and ignores this setting.
		SyslogMessagesTailLines int `yaml:"syslog_messages_tail_lines"`

		// FTPFailWindowMin is the sliding-window length (minutes) over which the
		// store-backed FTP detector accumulates per-IP pure-ftpd auth failures
		// before alerting at ftpFailThreshold. 0 means use the built-in default
		// (30). Valid range 1..1440.
		FTPFailWindowMin int `yaml:"ftp_fail_window_min"`

		SMTPBruteForceThreshold    int `yaml:"smtp_bruteforce_threshold"`
		SMTPBruteForceWindowMin    int `yaml:"smtp_bruteforce_window_min"`
		SMTPBruteForceSuppressMin  int `yaml:"smtp_bruteforce_suppress_min"`
		SMTPBruteForceSubnetThresh int `yaml:"smtp_bruteforce_subnet_threshold"`
		SMTPAccountSprayThreshold  int `yaml:"smtp_account_spray_threshold"`
		SMTPBruteForceMaxTracked   int `yaml:"smtp_bruteforce_max_tracked"`
		// The slow pair catches attackers pacing below the fast window:
		// SlowThreshold failures within SlowWindowMin minutes across at
		// least three distinct mailboxes from one IP.
		SMTPBruteForceSlowThreshold int `yaml:"smtp_bruteforce_slow_threshold"`
		SMTPBruteForceSlowWindowMin int `yaml:"smtp_bruteforce_slow_window_min"`

		// SMTP probe abuse counts raw inbound SMTP connect events per source
		// IP (independent of AUTH outcome) so probe-and-disconnect scanners
		// that never reach the AUTH stage are still caught. Threshold sized
		// well above any legitimate MUA usage. Explicit 0 disables.
		SMTPProbeThreshold   int `yaml:"smtp_probe_threshold"`
		SMTPProbeWindowMin   int `yaml:"smtp_probe_window_min"`
		SMTPProbeSuppressMin int `yaml:"smtp_probe_suppress_min"`
		SMTPProbeMaxTracked  int `yaml:"smtp_probe_max_tracked"`

		MailBruteForceThreshold    int `yaml:"mail_bruteforce_threshold"`
		MailBruteForceWindowMin    int `yaml:"mail_bruteforce_window_min"`
		MailBruteForceSuppressMin  int `yaml:"mail_bruteforce_suppress_min"`
		MailBruteForceSubnetThresh int `yaml:"mail_bruteforce_subnet_threshold"`
		MailAccountSprayThreshold  int `yaml:"mail_account_spray_threshold"`
		MailBruteForceMaxTracked   int `yaml:"mail_bruteforce_max_tracked"`
		// The slow pair mirrors the SMTP one for the dovecot-native path.
		MailBruteForceSlowThreshold int `yaml:"mail_bruteforce_slow_threshold"`
		MailBruteForceSlowWindowMin int `yaml:"mail_bruteforce_slow_window_min"`

		// MailBruteAccountKey selects how the account is extracted from a
		// dovecot/postfix log line for per-account brute-force scoring.
		//   - builtin:dovecot-user (default) - match `user=<...>`
		//   - builtin:postfix-sasl           - match `sasl_username=<...>`
		//   - regex:<pattern>                - capture group 1 is the account
		MailBruteAccountKey string `yaml:"mail_brute_account_key,omitempty"`

		// Mail login spray detection remembers SMTP and IMAP/POP3 login
		// failures and clean logins per IP for a long window. Mode is off,
		// observe (findings only) or enforce (block). Explicit 0 disables
		// the breadth or the missing-mailbox rule.
		MailSprayMode             string `yaml:"mail_spray_mode"`
		MailSprayWindowMin        int    `yaml:"mail_spray_window_min"`
		MailSprayBreadthMailboxes int    `yaml:"mail_spray_breadth_mailboxes"`
		MailSprayMissingNetworks  int    `yaml:"mail_spray_missing_networks"`
		// MailSprayBlockExpiry is how long an enforce mode spray block lasts;
		// other blocks keep auto_response.block_expiry.
		MailSprayBlockExpiry string `yaml:"mail_spray_block_expiry"`

		// ModSecEscalationHits is the number of ModSecurity denies from a
		// single source IP, inside ModSecEscalationWindowMin, that
		// promote the IP from "logged" to "escalated" (Critical finding
		// + firewall hand-off). Default 3. Lower it on hosts where
		// low-and-slow scanners go below the floor for too long.
		ModSecEscalationHits int `yaml:"modsec_escalation_hits"`
		// ModSecEscalationWindowMin is the sliding-window size for the
		// hit counter. Default 10. Bumping it (e.g. to 60-240) catches
		// paced attackers that spread denies across hours without
		// changing the trip count.
		ModSecEscalationWindowMin int `yaml:"modsec_escalation_window_min"`
		// ModSecLowConfidenceEscalationHits is the low-confidence-only
		// backstop: how many low-confidence policy/anomaly denies (e.g.
		// COMODO content-type/anomaly rules) from one IP within the
		// escalation window force a firewall escalation even when the
		// burst carries no attack signature. It closes the "only trip
		// anomaly rules" bypass without banning a single customer's
		// checkout retry. Default 30. Raise it on hosts with high-volume
		// legitimate apps that bulk-trip policy rules.
		ModSecLowConfidenceEscalationHits int `yaml:"modsec_low_confidence_escalation_hits"`

		// HTTPFloodThreshold is the minimum requests per http_flood_window_min
		// from one source IP that emits http_request_flood. 0 (default) disables
		// the detector. Operators should sample baseline traffic before setting
		// a nonzero value.
		HTTPFloodThreshold int `yaml:"http_flood_threshold"`
		// HTTPFloodWindowMin is the rate window in minutes for HTTPFloodThreshold
		// counting. Default 5.
		HTTPFloodWindowMin int `yaml:"http_flood_window_min"`

		// HTTPUASpoofThreshold is the minimum per-IP per-window count
		// of WPSpoofPingback, cache-confirmed negative ClaimedBot,
		// ScriptingLang, Headless, or Empty UA requests that emits
		// http_ua_spoof. KnownScanner still emits on count=1. Default 30.
		HTTPUASpoofThreshold int `yaml:"http_ua_spoof_threshold"`

		// HTTPDistributedMinIPs is the number of distinct source IPs that
		// must each trip an HTTP-abuse threshold (wp-login / xmlrpc / user
		// enumeration / request flood / UA spoof) against one vhost in a
		// scan window before a single http_distributed_flood finding is
		// emitted for that vhost. Only already-abusive IPs are counted, so
		// a popular site's ordinary visitor spread does not trip it. 0
		// disables the detector; the shipped sample sets 10.
		HTTPDistributedMinIPs int `yaml:"http_distributed_min_ips"`

		// HTTPScannerMinRequests is the minimum in-window requests from one
		// source IP before the URL scanner-profile detector evaluates the IP.
		// The volume gate keeps a visitor following a handful of dead links
		// out of scope. 0 (default) disables the detector; the shipped
		// sample suggests 30.
		HTTPScannerMinRequests int `yaml:"http_scanner_min_requests"`
		// HTTPScannerErrorPct is the minimum percentage of in-window
		// requests answered with a probe-error status before
		// http_scanner_profile fires. Default 90.
		HTTPScannerErrorPct int `yaml:"http_scanner_error_pct"`
		// HTTPScannerMinDistinctPaths is the minimum count of distinct
		// error-status request paths (query strings stripped) before the
		// detector fires. Repeated hits on one missing resource (a dead
		// bookmark, a broken image) never look like URL enumeration no
		// matter the volume. Default 10, maximum 512.
		HTTPScannerMinDistinctPaths int `yaml:"http_scanner_min_distinct_paths"`
		// HTTPScannerStatusCodes is the set of response statuses counted as
		// probe errors. Default [404, 403]. 301 is deliberately excluded:
		// http->https and www redirects make every legitimate visitor
		// 301-heavy, and a site migration redirects entire domains. Add 301
		// here only on hosts where that traffic shape is impossible.
		HTTPScannerStatusCodes []int `yaml:"http_scanner_status_codes"`

		// HTTPUAScriptingEnabled opts in to flagging scripting-language
		// UA strings (curl, python-requests, wget, etc.) as spoof candidates.
		// Off by default: many legitimate API integrations use these.
		HTTPUAScriptingEnabled bool `yaml:"http_ua_scripting_enabled"`
		// HTTPUAHeadlessEnabled opts in to flagging headless-browser UA
		// strings (HeadlessChrome, PhantomJS, Playwright, etc.). Off by
		// default: headless browsers are used by legitimate monitoring tools.
		HTTPUAHeadlessEnabled bool `yaml:"http_ua_headless_enabled"`
		// HTTPUAEmptyEnabled opts in to flagging requests with an empty or
		// dash User-Agent. Off by default: some CDN health checks omit UA.
		HTTPUAEmptyEnabled bool `yaml:"http_ua_empty_enabled"`

		// FullScanMaxFileMB caps how large a single file may be (in MiB)
		// before a full-scan job skips it and emits a full_scan_file_too_large
		// warning. 0 falls back to the default (16 MiB). Raise only when a
		// known-large legitimate file must be scanned; the cap exists to
		// bound memory use during content decoding.
		FullScanMaxFileMB int `yaml:"full_scan_max_file_mb"`
		// ScanJobRetention is how many completed full-scan job records the
		// job manager keeps before evicting the oldest. Default 20.
		ScanJobRetention int `yaml:"scan_job_retention"`
		// RollingCoverage enables Phase 3 rolling content-scan coverage: each
		// periodic cycle also sweeps a bounded path-sorted slice of files past
		// the mtime cap so dormant files are eventually content-scanned.
		// Default true; set false to restore pure top-N-by-mtime behavior.
		RollingCoverage bool `yaml:"rolling_coverage"`

		// DropperDetection gates the realtime self-deleting-dropper detector:
		// a PHP/executable file created under a web document root and
		// unlinked before the TTL probe. Default true.
		DropperDetection bool `yaml:"dropper_detection"`
		// DropperUnlinkTTLSec is the tracking TTL in seconds for that
		// detector. Default 300.
		DropperUnlinkTTLSec int `yaml:"dropper_unlink_ttl_sec"`

		// HTTPASNCrawlWindowMin is the rolling window in minutes for the
		// single-ASN distributed crawl detector. Default 60.
		HTTPASNCrawlWindowMin int `yaml:"http_asn_crawl_window_min"`
		// XMLRPCThreshold is the per-IP POST /xmlrpc.php count that trips
		// xmlrpc_abuse in access-log based detectors (a hard auto-block). 0
		// disables the check; an absent key defaults to 100.
		XMLRPCThreshold int `yaml:"xmlrpc_threshold"`
		// HTTPASNCrawlMinIPs is the minimum distinct source IPs from one ASN
		// inside the window before http_asn_crawl fires. 0 disables the
		// detector; an absent key defaults to 25.
		HTTPASNCrawlMinIPs int `yaml:"http_asn_crawl_min_ips"`
		// HTTPASNCrawlMinExpensive is the minimum uncacheable requests from the
		// ASN inside the window. Default 250.
		HTTPASNCrawlMinExpensive int `yaml:"http_asn_crawl_min_expensive"`
		// HTTPASNCrawlMinSharePct is the minimum percentage of one account's
		// total uncacheable requests that must originate from the ASN. 1..100.
		// Default 50.
		HTTPASNCrawlMinSharePct int `yaml:"http_asn_crawl_min_share_pct"`
		// HTTPASNCrawlHighAmpPct is the share percentage above which the finding
		// is promoted to High severity. 1..100. Default 50.
		HTTPASNCrawlHighAmpPct int `yaml:"http_asn_crawl_high_amp_pct"`
		// HTTPASNCrawlHighVolumeMult multiplies MinExpensive to obtain the
		// High-severity volume threshold. Default 4.
		HTTPASNCrawlHighVolumeMult int `yaml:"http_asn_crawl_high_volume_mult"`
		// HTTPASNCrawlSaturation is the lsphp process saturation count that
		// triggers a Critical finding. 0 means use
		// performance.php_process_warn_per_user.
		HTTPASNCrawlSaturation int `yaml:"http_asn_crawl_saturation"`
		// HTTPASNCrawlMaxPrefix is the maximum number of distinct /24 (IPv4) or
		// /48 (IPv6) prefixes within the ASN before the finding is promoted to
		// Critical (distributed saturation). Default 8.
		HTTPASNCrawlMaxPrefix int `yaml:"http_asn_crawl_max_prefix"`
		// HTTPASNCrawl16PrefPct is the percentage of IPs that must share a /16
		// prefix for the condensed-prefix heuristic to apply. 1..100. Default 60.
		HTTPASNCrawl16PrefPct int `yaml:"http_asn_crawl_16_pref_pct"`
		// HTTPASNCrawlMaxTrackedIPs caps how many source IPs per ASN are kept in
		// the rolling window. Default 20000.
		HTTPASNCrawlMaxTrackedIPs int `yaml:"http_asn_crawl_max_tracked_ips"`
		// HTTPASNCrawlAllowlistASNs is a list of ASNs that are never flagged by
		// the detector. Ships empty; operator-supplied list only.
		HTTPASNCrawlAllowlistASNs []uint `yaml:"http_asn_crawl_allowlist_asns"`
		// HTTPASNCrawlReverseProxyASNs lists CDN/reverse-proxy ASNs whose edge
		// IPs are never directly flagged by this detector. Admission also
		// refuses HTTP, cPanel and IP reputation forecasts against an address
		// the ASN database places in one of these networks.
		// Ships with Cloudflare (13335), Fastly (54113), and Akamai (20940).
		// Set to [] to clear the seed; absent key retains the built-in list.
		HTTPASNCrawlReverseProxyASNs []uint `yaml:"http_asn_crawl_reverse_proxy_asns"`
	} `yaml:"thresholds" hotreload:"safe"`

	InfraIPs []string `yaml:"infra_ips" hotreload:"restart"`

	StatePath string `yaml:"state_path" hotreload:"restart"`

	// Detection groups operator-facing knobs that gate individual scanners.
	Detection struct {
		// DBObjectScanning toggles the MySQL persistence scanner
		// (triggers/events/procedures/functions). Tri-state *bool
		// matching the existing yara_worker_enabled pattern: nil =
		// default-on, *true = explicit on, *false = explicit off.
		// When off both the Critical (db_malicious_*) and Warning
		// (db_unexpected_*) emit paths fall silent; the manual
		// `csm db-clean drop-object` CLI keeps working so operators
		// can act on objects discovered by other means.
		DBObjectScanning *bool `yaml:"db_object_scanning"`

		// DBObjectAllowlist suppresses the Warning tier
		// (db_unexpected_*) for objects an operator has reviewed and
		// accepted. Entries shaped <account>:<schema>:<type>:<name>.
		// The Critical tier (db_malicious_*) ignores this list --
		// pattern hits always fire.
		DBObjectAllowlist []string `yaml:"db_object_allowlist"`

		// VulnerablePluginScanning toggles the known-vulnerable WordPress
		// plugin detector (matches installed versions against a curated
		// CVE/KEV feed). Tri-state *bool: nil = default-on, *true = on,
		// *false = off. Independent of outdated_plugins.
		VulnerablePluginScanning *bool `yaml:"vulnerable_plugin_scanning"`

		// VulnerablePluginAllow suppresses vulnerable_plugins findings for a
		// specific slug@version the operator has reviewed and accepted (for
		// example a back-ported/vendor-patched build the feed cannot see).
		// Entries shaped <slug>@<version>, case-insensitive presence check.
		VulnerablePluginAllow []string `yaml:"vulnerable_plugin_allow"`

		// AdminOverlapMinAccounts is the threshold at which the
		// cross-account admin email correlator emits a finding. Default
		// 2 matches the most common compromise pattern on shared hosting
		// -- a contractor account used across multiple customer cPanels
		// is a single credential leak away from compromising every site
		// they touch. Operators with deliberately shared internal admin
		// emails (e.g. one ops team across many sites) can raise the
		// threshold to silence the routine overlap.
		AdminOverlapMinAccounts int `yaml:"admin_overlap_min_accounts"`
		// AdminOverlapTrustedEmails suppresses cross-account admin
		// overlap findings for exact, operator-reviewed email addresses.
		AdminOverlapTrustedEmails []string `yaml:"admin_overlap_trusted_emails"`
		// AdminOverlapTrustedDomains suppresses cross-account admin
		// overlap findings for exact email domains used by trusted
		// developer or reseller admin accounts.
		AdminOverlapTrustedDomains []string `yaml:"admin_overlap_trusted_domains"`

		// RescanOnSignatureUpdate queues a rescan of existing files
		// when the content of any file under cfg.Signatures.RulesDir
		// changes. The rolling deep YARA walk tracks it and clears it
		// once every file was scanned after the change. Tri-state *bool:
		// nil = default-on, *true = explicit on, *false = explicit off.
		// Off pauses the queue; the walk keeps running either way.
		RescanOnSignatureUpdate *bool `yaml:"rescan_on_signature_update"`

		// AFAlgBackend selects the live AF_ALG (CVE-2026-31431, "Copy
		// Fail") detection backend. Empty / "auto" picks BPF LSM if
		// the binary was built with -tags bpf and the kernel supports
		// it, otherwise the audit-log inotify listener. "bpf" forces
		// BPF and disables the audit fallback (no live monitor if BPF
		// is unavailable; the periodic critical-tier check still
		// runs). "auditd" forces the audit listener even on BPF-
		// capable kernels -- a kill switch when a BPF-tagged release
		// misbehaves and the operator wants to revert without
		// rebuilding. "none" disables the live monitor entirely.
		AFAlgBackend string `yaml:"af_alg_backend"`

		// ConnectionTrackerBackend selects the live outbound-connection
		// tracker. Empty / "auto" tries BPF cgroup/connect4,6 first and
		// falls back to the existing /proc/net/tcp polling. "bpf"
		// requires BPF (no fallback). "legacy" pins polling. "none"
		// disables the live tracker; the periodic check still runs.
		ConnectionTrackerBackend string `yaml:"connection_tracker_backend"`

		// ConnectionPollInterval is how often the legacy polling backend
		// reads /proc/net/tcp(6). Ignored when the BPF backend is active.
		// Empty / zero defaults to 30s.
		ConnectionPollInterval time.Duration `yaml:"connection_poll_interval"`

		// ExecMonitorBackend selects the live process-exec monitor.
		// Empty / "auto" tries the sched_process_exec BPF tracepoint and
		// falls back to the periodic /proc walk. "bpf" requires BPF
		// (no fallback). "legacy" pins polling. "none" disables the live
		// monitor; the periodic deep-tier checks still run.
		ExecMonitorBackend string `yaml:"exec_monitor_backend"`

		// ExecMonitorPollInterval is how often the legacy polling backend
		// runs CheckSuspiciousProcesses + CheckFakeKernelThreads. Ignored
		// when the BPF backend is active. Empty / zero defaults to 30m.
		ExecMonitorPollInterval time.Duration `yaml:"exec_monitor_poll_interval"`

		// SensitiveFilesBackend selects the live sensitive-file write
		// monitor. Empty / "auto" tries the BPF LSM hook on /etc/shadow
		// and friends, falling back to a periodic content-hash check.
		// "bpf" requires BPF (no fallback). "legacy" pins polling.
		// "none" disables the live monitor; the periodic check still runs.
		SensitiveFilesBackend string `yaml:"sensitive_files_backend"`

		// SensitiveFilesPollInterval is how often the BPF watchset map
		// refreshes (to pick up newly-created files in glob directories
		// and handle inode reuse) and how often the legacy polling
		// backend runs the content-hash check. Empty / zero defaults to 5m.
		SensitiveFilesPollInterval time.Duration `yaml:"sensitive_files_poll_interval"`

		// PlacementBackend selects how realtime protection sees files
		// renamed or hard-linked into a watched tree. "auto" tries BPF LSM
		// rename and link hooks, then a fanotify group that reports
		// directory entries (kernel 5.9+), then none. "bpf" requires BPF
		// (no fallback). "legacy" pins the fanotify group. "none" leaves
		// those files to the deep scan. Chosen once at startup.
		PlacementBackend string `yaml:"placement_backend" hotreload:"restart"`

		// DirectSMTPEgress flags non-MTA local processes opening
		// outbound SMTP connections. Phase 3 of the BPF Incident
		// Response Roadmap. Detection-only this phase; Phase 4 will
		// add the auto-response action gated by DryRun.
		DirectSMTPEgress struct {
			Enabled bool   `yaml:"enabled"`
			Backend string `yaml:"backend"` // auto / bpf / legacy / none
			// DryRun, when true (or absent for safety), reports findings
			// but takes no detector-scoped action. Phase 3 emits findings
			// regardless; the knob exists for the Phase 4 action.
			DryRun *bool `yaml:"dry_run,omitempty"`
			Ports  []int `yaml:"ports,omitempty"`
		} `yaml:"direct_smtp_egress" hotreload:"safe"`

		// BadASNOutbound flags outbound connections whose destination IP
		// resolves (via the GeoLite2-ASN database) to a bad or unexpected
		// autonomous system. It is the third leg of the host-takeover
		// chain correlator (alongside a new uid-0 account and a planted
		// suid binary). Requires the GeoLite2-ASN database. Off by default;
		// classification needs operator-supplied ASN lists.
		BadASNOutbound struct {
			Enabled bool `yaml:"enabled"`
			// BlockedASNs are autonomous system numbers always treated as
			// bad (e.g. known bulletproof hosters).
			BlockedASNs []uint `yaml:"blocked_asns"`
			// AllowedASNs, when non-empty, switches to allowlist mode: any
			// destination ASN outside this set is treated as bad. Use on
			// hosts whose legitimate egress is confined to a few providers.
			AllowedASNs []uint `yaml:"allowed_asns"`
		} `yaml:"bad_asn_outbound" hotreload:"safe"`
	} `yaml:"detection" hotreload:"safe"`

	Suppressions struct {
		UPCPWindowStart     string   `yaml:"upcp_window_start"`
		UPCPWindowEnd       string   `yaml:"upcp_window_end"`
		KnownAPITokens      []string `yaml:"known_api_tokens"`
		IgnorePaths         []string `yaml:"ignore_paths"`
		SuppressWebmail     bool     `yaml:"suppress_webmail_alerts"`      // don't alert on webmail logins
		SuppressCpanelLogin bool     `yaml:"suppress_cpanel_login_alerts"` // don't alert on cPanel direct logins
		TrustedCountries    []string `yaml:"trusted_countries"`            // ISO 3166-1 alpha-2 codes - suppress cPanel login alerts from these countries
	} `yaml:"suppressions" hotreload:"safe"`

	AutoResponse struct {
		Enabled                         bool   `yaml:"enabled"`
		KillProcesses                   bool   `yaml:"kill_processes"`
		QuarantineFiles                 bool   `yaml:"quarantine_files"`
		MaxFileActionsPerHour           int    `yaml:"max_file_actions_per_hour"`
		MaxFileActionsPerAccountPerHour int    `yaml:"max_file_actions_per_account_per_hour"`
		MaxFileActionFailuresPerHour    int    `yaml:"max_file_action_failures_per_hour"`
		BlockIPs                        bool   `yaml:"block_ips"`
		BlockExpiry                     string `yaml:"block_expiry"` // e.g. "24h", "12h"
		// HTTPASNCrawlTempban is the ban duration for http_asn_crawl findings
		// when auto-response is enabled. Default "24h".
		HTTPASNCrawlTempban string `yaml:"http_asn_crawl_tempban"`
		EnforcePermissions  bool   `yaml:"enforce_permissions"` // auto-chmod 644 world/group-writable PHP files (default false)
		FixWPCron           bool   `yaml:"fix_wp_cron"`         // auto-disable WP-Cron + install per-user system cron on perf_wp_cron findings (default false)
		BlockCpanelLogins   bool   `yaml:"block_cpanel_logins"` // block IPs on cPanel/webmail login alerts (default false)
		// SuspendMailboxes lets automatic response suspend mailboxes. nil = true.
		SuspendMailboxes *bool `yaml:"suspend_mailboxes"`
		// HTTPScannerAction selects the response for http_scanner_profile
		// findings. "challenge" (default) routes the IP to the PoW
		// challenge when the challenge subsystem is enabled and falls
		// through to a firewall block when it is not; "block" always
		// hard-blocks without offering a challenge.
		HTTPScannerAction string `yaml:"http_scanner_action"`
		NetBlock          bool   `yaml:"netblock"`           // auto-block IPv4 /24 or IPv6 /64 at threshold
		NetBlockThreshold int    `yaml:"netblock_threshold"` // IPs from same IPv4 /24 or IPv6 /64 before subnet block (default 3)
		NetBlockWindow    string `yaml:"netblock_window"`    // how far back blocked IPs count toward the threshold (default "168h")
		// MaxBlocksPerHour caps per-IP auto-blocks per wall-clock hour.
		// 0 uses DefaultMaxBlocksPerHour.
		MaxBlocksPerHour  int    `yaml:"max_blocks_per_hour"`
		PermBlock         bool   `yaml:"permblock"`          // lengthen to 30 days after N temp blocks
		PermBlockCount    int    `yaml:"permblock_count"`    // temp blocks before the 30-day block (default 4)
		PermBlockInterval string `yaml:"permblock_interval"` // window for counting temp blocks (default "24h")
		CleanDatabase     bool   `yaml:"clean_database"`     // auto-clean malicious DB injections, revoke sessions, block attacker IPs (default false)
		CleanHtaccess     bool   `yaml:"clean_htaccess"`     // auto-clean .htaccess directives flagged by the hardened detectors and switch off site settings that disable PHP Shield (default false)
		// MaxBlocksPerHourDefaulted records that the operator left
		// max_blocks_per_hour unset or zero: the admission ceiling then
		// takes its own default (AdmissionCeiling).
		MaxBlocksPerHourDefaulted bool `yaml:"-" json:"-"`
		// VirtualPatchExposedFiles controls automatic .htaccess "Require all
		// denied" rules for confirmed web_exposed_* findings. "off" (default,
		// also the value for any unrecognised setting): detection only. "manual":
		// deny rules are written only when the operator runs `csm virtual-patch`.
		// "auto": deny rules are written on every scan except for warning-only
		// sample SQL, gated by DryRun. Use VirtualPatchMode() for the safe default.
		VirtualPatchExposedFiles string `yaml:"virtual_patch_exposed_files"`
		DisableEnforceAFAlg      bool   `yaml:"disable_enforce_af_alg"` // suspend periodic AF_ALG enforcement; marker file + detection remain active (default false = enforce when marker present)
		CopyFailKillProcess      bool   `yaml:"copy_fail_kill_process"` // SIGKILL processes caught opening AF_ALG sockets via the live listener (default false; alert-only)

		// MailAuthRecovery optionally self-heals the mail auth backend
		// (cPanel's cpdoveauthd). CSM always probes the socket, alerts on an
		// outage, and pauses mail/SMTP brute-force auto-block while it is down
		// (cPanel only); only the service restart is gated here and is off by
		// default. A restart runs only after the backend is continuously down
		// for DownGrace, so a brief blip during nightly maintenance never trips it.
		MailAuthRecovery struct {
			RestartEnabled     bool   `yaml:"restart_enabled"`       // run a service restart after a sustained outage (default false)
			DownGrace          string `yaml:"down_grace"`            // continuously-down duration before restarting (default "10m")
			MaxRestartsPerHour int    `yaml:"max_restarts_per_hour"` // hourly cap on restart attempts (default 3)
			RestartCommand     string `yaml:"restart_command"`       // command to run (default cPanel restartsrv_dovecot)
		} `yaml:"mail_auth_recovery" hotreload:"restart"`

		// DryRun, when true (or absent - safety default), logs the intended
		// action but does NOT touch nftables. Mirrors the PHPRelay.DryRun
		// pattern: pointer-bool to distinguish "operator explicitly set false"
		// from "operator omitted the key". Implicit nil means dry-run on, so
		// flipping block_ips: true alone never causes a real block.
		DryRun *bool `yaml:"dry_run,omitempty"`

		// PHPRelay controls the auto-freeze behaviour that companion
		// email PHP-relay detectors emit findings for. Freeze and DryRun
		// are *bool so we can distinguish OMITTED from EXPLICIT FALSE in
		// YAML. A plain bool zero-value is false, which would let an
		// operator write `freeze: true` and (by forgetting `dry_run`)
		// get LIVE freezes against their will. Pointer values: nil =
		// "not set in YAML"; *true / *false = explicit. Use the
		// FreezeEnabled() / DryRunEnabled() accessors on *Config to
		// resolve the safe defaults rather than dereferencing directly.
		PHPRelay struct {
			Freeze              *bool `yaml:"freeze"`
			DryRun              *bool `yaml:"dry_run"`
			MaxActionsPerMinute int   `yaml:"max_actions_per_minute"`
		} `yaml:"php_relay"`

		// VerdictCallback lets phpanel observe each block decision before it's
		// applied. CSM POSTs the verdict to the configured URL with HMAC-SHA256
		// signing (same scheme as the phpanel webhook); the response is
		// advisory - phpanel can attach a tenant_id, return "allow" to keep
		// the event audit-only, or omit a response entirely
		// (CSM proceeds with its default verdict). NOT a per-tenant nftables
		// enforcement: that's a separate, larger feature.
		//
		// Secret resolution happens at call time (the verdict.Client reads
		// HMACSecretEnv per call), so operators can rotate via env without
		// restarting the daemon.
		VerdictCallback struct {
			Enabled       bool   `yaml:"enabled"`
			URL           string `yaml:"url"`
			HMACSecret    string `yaml:"hmac_secret,omitempty"`
			HMACSecretEnv string `yaml:"hmac_secret_env,omitempty"`
			TimeoutSec    int    `yaml:"timeout_sec"`
			// RequireResponseSignature controls whether the panel must sign
			// its response body with the same HMAC scheme used on the
			// request (X-CSM-Signature header). Default true: when a secret
			// is configured, CSM rejects unsigned or forged responses to
			// prevent an on-path attacker from downgrading block to allow.
			// Set false only during a phpanel rollout that has not yet
			// implemented response signing. In that mode, CSM still checks
			// nonce or timestamp fields the panel echoes; responses that
			// omit both keep the legacy advisory shape working.
			RequireResponseSignature *bool `yaml:"require_response_signature,omitempty"`
			// AllowUnsigned opts out of the default fail-closed posture and
			// permits the verdict callback to fire without an HMAC secret,
			// including advisory "allow" responses. Only set true while
			// bootstrapping a new panel or during local testing; production
			// deployments must keep this false so the daemon refuses to start
			// when the secret env var is empty.
			AllowUnsigned bool `yaml:"allow_unsigned,omitempty"`
		} `yaml:"verdict_callback"`
	} `yaml:"auto_response" hotreload:"safe"`

	// BPFEnforcement is the optional in-kernel deny path for matched
	// outbound connections. Phase 4 of the BPF Incident Response
	// Roadmap. Defaults are all-safe: enforcement off, dry-run on.
	// Operators flip live denial only after dry-run telemetry review.
	BPFEnforcement struct {
		Enabled bool `yaml:"enabled"`
		// DryRun, when true (or absent for safety), logs intended
		// denials but allows the connect. False = real deny.
		DryRun           *bool `yaml:"dry_run,omitempty"`
		DirectSMTPEgress bool  `yaml:"direct_smtp_egress"`
		// VerdictCallback, when true, asks auto_response.verdict_callback
		// for an advisory ALLOW override before recording a USERSPACE
		// action (incident close, audit note). The in-kernel hook NEVER
		// waits on this; it would add latency to every connect.
		VerdictCallback bool `yaml:"verdict_callback"`
	} `yaml:"bpf_enforcement" hotreload:"safe"`

	// KernelMitigations controls the kernel CVE mitigation catalog: small
	// BPF programs CSM loads where a CVE applies. Enabled nil means on;
	// false stops every catalog program, the AF_ALG block included.
	// Entries sets one entry by ID to auto (its default), block, detect or
	// off. An entry governed by another key is ignored here with a warning.
	// The mode is fixed when a program loads, so changes need a restart.
	KernelMitigations struct {
		Enabled *bool `yaml:"enabled,omitempty"`
		// Keep unknown YAML values so validation can warn without aborting startup.
		Entries map[string]any `yaml:"entries,omitempty"`
	} `yaml:"kernel_mitigations" hotreload:"restart"`

	Challenge struct {
		Enabled    bool   `yaml:"enabled"`     // enable challenge pages instead of hard block for some IPs
		ListenAddr string `yaml:"listen_addr"` // bind address for the challenge listener (default: 127.0.0.1)
		ListenPort int    `yaml:"listen_port"` // port for challenge server (default: 8439)
		// ListenGroup is the group allowed to open the socket when
		// listen_addr is unix:<path>; set it to the group your proxy
		// runs as. Unused for TCP listeners.
		ListenGroup string `yaml:"listen_group"`
		// ListenAddr defaults to loopback because the production path
		// keeps the listener private until an operator deliberately
		// exposes it. The webserver integration redirects browsers to
		// challenge.public_url, so installed direct mode needs a
		// non-loopback listen address plus TLS material via
		// challenge.tls_cert / tls_key, or the webui TLS fallback.
		Secret         string   `yaml:"secret"`          // HMAC secret for challenge tokens (auto-generated if empty)
		Difficulty     int      `yaml:"difficulty"`      // proof-of-work difficulty 0-5 (default: 2)
		TrustedProxies []string `yaml:"trusted_proxies"` // proxies in front of the challenge listener; HTTP checks trust them too (see TrustedProxies)
		// TLSCert / TLSKey activate HTTPS on the challenge listener. Empty
		// values keep loopback listeners on plain HTTP. Direct/public
		// listeners fall back to webui.tls_cert / webui.tls_key so
		// single-cert hosts can opt in without duplicating paths.
		TLSCert string `yaml:"tls_cert"`
		TLSKey  string `yaml:"tls_key"`
		// PublicURL is the external URL the webserver redirect target
		// points at. Operators put it on an existing TLS-valid host so
		// the integration does not need a new DNS record or cert.
		// Example: https://server.example.com:8439/challenge with
		// listen_addr=0.0.0.0, tls_cert/tls_key set to the host's
		// cpanel cert.
		// When empty the webserver-integration installer refuses to
		// run; per-vhost reverse-proxy is no longer supported because
		// LSWS proxy emulation does not honor it at server scope.
		PublicURL string `yaml:"public_url"`

		// CaptchaFallback shows a third-party CAPTCHA widget when JS is
		// disabled. All fields default empty; the feature is off until
		// the operator supplies provider + keys.
		CaptchaFallback struct {
			Provider  string        `yaml:"provider"`   // "turnstile" | "hcaptcha" | "" (off)
			SiteKey   string        `yaml:"site_key"`   // public key embedded in the HTML widget
			SecretKey string        `yaml:"secret_key"` // verified server-side against the provider
			Timeout   time.Duration `yaml:"timeout"`    // HTTP timeout for siteverify (default 10s)
		} `yaml:"captcha_fallback"`

		// VerifiedSession lets operators mint a signed cookie that
		// bypasses the PoW for the cookie's TTL. The signing key is
		// generated at daemon startup and rotates on restart.
		VerifiedSession struct {
			Enabled     bool          `yaml:"enabled"`
			CookieName  string        `yaml:"cookie_name"`  // default: csm_admin_session
			TTL         time.Duration `yaml:"ttl"`          // default: 4h
			AdminSecret string        `yaml:"admin_secret"` // shared secret POST'd to /challenge/admin-token
		} `yaml:"verified_session"`

		// VerifiedCrawlers allows-passes traffic from search crawlers
		// whose IP forward-confirms a reverse-DNS PTR matching one of
		// the configured providers.
		VerifiedCrawlers struct {
			Enabled   bool          `yaml:"enabled"`
			Providers []string      `yaml:"providers"` // names: googlebot | bingbot
			CacheTTL  time.Duration `yaml:"cache_ttl"` // default: 15m
		} `yaml:"verified_crawlers"`

		// PortGate locks the challenge listener TCP port to specific
		// source IPs via nftables. Enabled implies the daemon owns a
		// dedicated `csm_chal` inet table whose chain drops all traffic
		// to challenge.listen_port except: loopback, operator infra_ips,
		// and IPs the IPList has just flagged. The set entry carries
		// the same TTL as the challenge entry, so nftables expires the
		// allow even if the daemon dies before calling Revoke. Auto-off
		// when listen_addr is loopback (gate has no effect there).
		PortGate struct {
			Enabled bool `yaml:"enabled"`
		} `yaml:"port_gate"`
	} `yaml:"challenge" hotreload:"restart"`

	PHPShield struct {
		Enabled bool `yaml:"enabled"` // watch PHP Shield event log for alerts (default: false)
		// ExemptAccounts are hosting accounts where the Shield reports what
		// it would block instead of blocking it.
		ExemptAccounts []string `yaml:"exempt_accounts"`
	} `yaml:"php_shield" hotreload:"restart"`

	Reputation struct {
		AbuseIPDBKey string   `yaml:"abuseipdb_key"`
		Whitelist    []string `yaml:"whitelist"` // IPs to never flag as malicious
		// Rspamd queries the local rspamd controller for per-IP reject/junk
		// counts. Disabled by default. URL must reach the controller HTTP port
		// (default 11334). Token is the controller's admin password (rspamadm
		// pw -e), supplied via env when possible. Token resolution happens at
		// query time so operators can rotate via env without daemon restart.
		Rspamd struct {
			Enabled  bool   `yaml:"enabled"`
			URL      string `yaml:"url"`
			Token    string `yaml:"token,omitempty"`
			TokenEnv string `yaml:"token_env,omitempty"`
		} `yaml:"rspamd"`
		// Upstream is an HTTP threat-intel source - typically a panel host that
		// caches AbuseIPDB / proprietary scores on behalf of every agent in its
		// fleet. Disabled by default. Token resolution happens at query time
		// (see internal/threatintel/upstream_source.go) so operators can rotate
		// the bearer via TokenEnv without restarting the daemon.
		Upstream struct {
			Enabled     bool   `yaml:"enabled"`
			URL         string `yaml:"url"`
			Token       string `yaml:"token,omitempty"` // discouraged - prefer TokenEnv
			TokenEnv    string `yaml:"token_env,omitempty"`
			CacheTTLMin int    `yaml:"cache_ttl_min"`
			TimeoutSec  int    `yaml:"timeout_sec"`
		} `yaml:"upstream"`
		// BotVerifyEnabled controls async PTR+forward-A verification of
		// claimed search-engine bot IPs. *bool so an explicit false
		// survives SIGHUP reload without being overwritten by applyDefaults.
		// Default true.
		BotVerifyEnabled *bool `yaml:"bot_verify_enabled"`

		// VerifiedBots extends the built-in good-bot allowlist with operator
		// entries: claimed-UA substrings confirmed by forward-confirmed
		// reverse DNS against the listed registrable-domain suffixes.
		// Additive -- built-in bots (Googlebot etc.) always apply. Lets an
		// operator stop a legitimate crawler (typically SEO/backlink bots)
		// from tripping the HTTP scanner-profile detector without a code
		// change. Suffixes are validated against shared-hosting domains so a
		// bad entry cannot turn the allowlist into a bypass.
		VerifiedBots []VerifiedBot `yaml:"verified_bots"`

		// BotRanges controls the auto-updater that refreshes published
		// AI-crawler IP ranges (OpenAI, Perplexity) used to verify those bots
		// by address. Embedded snapshots work without it; the updater keeps
		// them current via outbound HTTPS to the vendor endpoints. Default on.
		BotRanges struct {
			AutoUpdate     *bool  `yaml:"auto_update"`     // nil = true
			UpdateInterval string `yaml:"update_interval"` // default "24h"; min 1h
		} `yaml:"bot_ranges" hotreload:"restart"`

		// Report emits signed, minimized abuse reports for confirmed-abuse
		// findings to a central abuse database or a private collector.
		// Opt-in; default off. Keys/secrets resolve from *_env at startup.
		Report struct {
			Enabled   bool     `yaml:"enabled"`
			Classes   []string `yaml:"classes"`    // bruteforce, php_relay, credential_stuffing, bad_asn_egress, spam
			SpoolPath string   `yaml:"spool_path"` // bbolt file; default <state_dir>/abuse_reports.db
			SpoolMax  int      `yaml:"spool_max"`  // bounded queue size; default 10000
			Targets   []struct {
				Name      string `yaml:"name"`
				URL       string `yaml:"url"`
				Transport string `yaml:"transport"` // ed25519 | hmac
				NodeID    string `yaml:"node_id"`
				KeyID     string `yaml:"key_id"`
				KeyEnv    string `yaml:"key_env"`   // ed25519 hex private key, or hmac secret
				TokenEnv  string `yaml:"token_env"` // optional bearer for hmac collectors
			} `yaml:"targets"`
		} `yaml:"report" hotreload:"restart"`

		// Central pulls a signed scored-set from the central abuse database and
		// acts on it per Action. Opt-in; default off. Central data never hard
		// blocks on its own (see Action / firebreaks).
		Central struct {
			Enabled         bool   `yaml:"enabled"`
			SetURL          string `yaml:"set_url"`
			PubkeyEnv       string `yaml:"pubkey_env"`       // env holding the central Ed25519 public key (hex)
			AuthTarget      string `yaml:"auth_target"`      // report target whose node key signs pulls
			RefreshInterval string `yaml:"refresh_interval"` // e.g. "6h"; default 6h
			Action          string `yaml:"action"`           // off | challenge | block_if_local_corroborated
			BlockThreshold  int    `yaml:"block_threshold"`  // node-local score threshold for block (default 60)
		} `yaml:"central" hotreload:"restart"`
	} `yaml:"reputation" hotreload:"safe"`

	Signatures struct {
		RulesDir       string `yaml:"rules_dir"`
		UpdateURL      string `yaml:"update_url"`
		AutoUpdate     bool   `yaml:"auto_update"`     // auto-download rules daily (default: true if update_url set)
		UpdateInterval string `yaml:"update_interval"` // how often to check (default: "24h")
		SigningKey     string `yaml:"signing_key"`     // hex-encoded ed25519 public key for verifying rule updates
		// AllowRuleCountDecrease permits a deliberately reduced, newer signed
		// ruleset to bypass the default count-collapse guard.
		AllowRuleCountDecrease bool `yaml:"allow_rule_count_decrease"`
		YaraForge              struct {
			Enabled        bool   `yaml:"enabled"`
			Tier           string `yaml:"tier"`            // "core", "extended", "full" (default: "core")
			UpdateInterval string `yaml:"update_interval"` // default: "168h" (weekly)
			DownloadURL    string `yaml:"download_url"`    // signed ZIP URL/template; supports {tier} and {version}
		} `yaml:"yara_forge"`
		// DisabledRules names rules to switch off: they are stripped from
		// YARA-Forge downloads, skipped when the shipped .yml rules load,
		// and stripped before the shipped .yar rules compile. `csm validate`
		// warns about a name that matches no rule.
		DisabledRules []string `yaml:"disabled_rules"`
		// YaraWorkerEnabled is a tri-state: nil means "use system default"
		// (default-on, per ROADMAP item 2 follow-up), *true means explicit on,
		// *false means explicit off. Callers must nil-check before dereferencing;
		// daemon.yaraWorkerOn() is the canonical accessor.
		YaraWorkerEnabled *bool `yaml:"yara_worker_enabled"`
	} `yaml:"signatures" hotreload:"restart"`

	WebUI struct {
		SessionLifetime       string `yaml:"session_lifetime"`
		SessionIdleTimeout    string `yaml:"session_idle_timeout"`
		Enabled               bool   `yaml:"enabled"`
		Listen                string `yaml:"listen"`
		AuthToken             string `yaml:"auth_token"`
		AuthTokenIssuedAt     string `yaml:"auth_token_issued_at"`
		AuthTokenExpiresAt    string `yaml:"auth_token_expires_at"`
		MetricsToken          string `yaml:"metrics_token" hotreload:"safe"` // optional Bearer token for /metrics; rotate via SIGHUP without restart
		MetricsTokenIssuedAt  string `yaml:"metrics_token_issued_at" hotreload:"safe"`
		MetricsTokenExpiresAt string `yaml:"metrics_token_expires_at" hotreload:"safe"`
		TLSCert               string `yaml:"tls_cert"`
		TLSKey                string `yaml:"tls_key"`
		UIDir                 string `yaml:"ui_dir"` // path to UI files on disk (default: /opt/csm/ui)
		// AllowedOrigins lists extra browser origins ("https://host[:port]")
		// whose API requests are accepted besides https://<hostname>:<port>.
		// Loopback origins (SSH tunnels) are always accepted. Hot-reloadable.
		AllowedOrigins []string `yaml:"allowed_origins,omitempty" hotreload:"safe"`
		// RequireMFA refuses browser logins by admin tokens with no TOTP
		// enrollment. API bearer use of unenrolled tokens is unaffected.
		RequireMFA bool `yaml:"require_mfa"`

		// Tokens is the multi-credential model added in v2.12.0. Each entry has
		// a stable name (for audit), an opaque secret, and a scope that gates
		// which endpoints accept it. Legacy AuthToken is preserved during the
		// migration window so callers that read it directly keep working;
		// applyDefaults populates Tokens from AuthToken when only the legacy
		// field is set.
		Tokens []WebUIToken `yaml:"tokens,omitempty"`
	} `yaml:"webui" hotreload:"restart"`

	// MCP is the optional read-only Model Context Protocol endpoint for
	// support agents at /mcp on the Web UI listener. It has its own
	// credentials, reaches only an allowlist of GET routes dispatched
	// in-process, and can change nothing. Disabled by default; the endpoint
	// is wired at startup, so the block requires a restart.
	MCP MCPConfig `yaml:"mcp" hotreload:"restart"`

	EmailAV EmailAVConfig `yaml:"email_av" hotreload:"restart"`

	EmailProtection struct {
		PasswordCheckIntervalMin int      `yaml:"password_check_interval_min"`
		HighVolumeSenders        []string `yaml:"high_volume_senders"`
		RateWarnThreshold        int      `yaml:"rate_warn_threshold"`
		RateCritThreshold        int      `yaml:"rate_crit_threshold"`
		RateWindowMin            int      `yaml:"rate_window_min"`
		KnownForwarders          []string `yaml:"known_forwarders"`

		// PHPRelay is the operator-tunable knob block for the email
		// PHP-relay protection feature (Stage 1). Thresholds default to
		// the values set in applyDefaults(), except documented zero
		// sentinels such as AccountVolumePerHour auto-derive and
		// FanoutDistinctRecipients disabling only that gate.
		// IPRecipientSpread and IPRecipientWindowHours tune Path 6 (outside
		// recipients per client IP); an explicit zero spread disables it.
		// IPRecipientMode is observe (findings only, the default) or
		// enforce (challenge, then block).
		PHPRelay struct {
			// The relay pipeline is wired once at startup; a reload can retune
			// it but cannot start or stop it, so toggling it needs a restart.
			Enabled                  bool   `yaml:"enabled" hotreload:"restart"`
			RateWindowMin            int    `yaml:"rate_window_min"`
			HeaderScoreVolumeMin     int    `yaml:"header_score_volume_min"`
			AbsoluteVolumePerHour    int    `yaml:"absolute_volume_per_hour"`
			AccountVolumePerHour     int    `yaml:"account_volume_per_hour"`
			FanoutDistinctScripts    int    `yaml:"fanout_distinct_scripts"`
			FanoutDistinctRecipients int    `yaml:"fanout_distinct_recipients"`
			FanoutWindowMin          int    `yaml:"fanout_window_min"`
			IPRecipientSpread        int    `yaml:"ip_recipient_spread"`
			IPRecipientWindowHours   int    `yaml:"ip_recipient_window_hours"`
			IPRecipientMode          string `yaml:"ip_recipient_mode"`
			PoliciesDir              string `yaml:"policies_dir"`
		} `yaml:"php_relay"`

		// CloudRelay scopes opt-out for the email_cloud_relay_abuse
		// detector only. Use this when an operator legitimately runs a
		// mailer on a public-cloud VM (Google Cloud, AWS, etc.) and the
		// realtime/retro detectors keep false-firing on that mailbox.
		// AllowUsers matches full mailboxes (case-insensitive). AllowDomains
		// matches the domain part of the AUTH user (case-insensitive),
		// covering every mailbox under that domain. Either match exits
		// the detector before any window state is updated, so an
		// allowlisted mailbox cannot prime the counter for another user.
		// Leaving both empty preserves prior behavior. The shared
		// EmailProtection.HighVolumeSenders list still applies as well.
		CloudRelay struct {
			AllowUsers   []string `yaml:"allow_users"`
			AllowDomains []string `yaml:"allow_domains"`
		} `yaml:"cloud_relay"`

		// ForwardGuard is the opt-in protection that holds spam/backscatter
		// forward copies before they relay to an external provider. Default
		// off; dry-run first. The MTA enforces; CSM only generates the rule
		// and owns the quarantine, so it is never in the live mail path.
		ForwardGuard ForwardGuardConfig `yaml:"forward_guard"`

		// Antispam is the opt-in inbound spam filter through rspamd. Default
		// off; dry-run first. Each cPanel account's own Spam Filters toggle
		// decides whether its mail is filtered. Exim enforces; CSM only
		// writes the hooks, so it is never in the live mail path.
		Antispam AntispamConfig `yaml:"antispam"`
	} `yaml:"email_protection" hotreload:"safe"`

	Firewall *firewall.FirewallConfig `yaml:"firewall" hotreload:"restart"`

	GeoIP struct {
		AccountID      string   `yaml:"account_id"`
		LicenseKey     string   `yaml:"license_key"`
		Editions       []string `yaml:"editions"`
		AutoUpdate     *bool    `yaml:"auto_update"`     // nil = true when credentials set
		UpdateInterval string   `yaml:"update_interval"` // default "24h"
	} `yaml:"geoip" hotreload:"restart"`

	ModSecErrorLog string `yaml:"modsec_error_log" hotreload:"restart"`

	ModSec struct {
		RulesFile     string `yaml:"rules_file"`     // path to modsec2.user.conf
		OverridesFile string `yaml:"overrides_file"` // path to csm-overrides.conf
		ReloadCommand string `yaml:"reload_command"` // e.g. "systemctl restart lsws"
	} `yaml:"modsec" hotreload:"restart"`

	// WebServer overrides the auto-detected web server paths. Every field is
	// optional: anything left blank or empty falls back to what
	// platform.Detect() returned at startup. Intended for hosts with a
	// custom layout (reverse proxy in front of a second daemon, non-standard
	// package locations, chroot, etc.).
	WebServer struct {
		Type         string   `yaml:"type"`              // "apache", "nginx", "litespeed" -- overrides auto-detect
		ConfigDir    string   `yaml:"config_dir"`        // e.g. /etc/apache2 or /etc/nginx
		AccessLogs   []string `yaml:"access_logs"`       // candidate access-log paths, tried in order
		ErrorLogs    []string `yaml:"error_logs"`        // candidate error-log paths (used for modsec denies)
		ModSecAudits []string `yaml:"modsec_audit_logs"` // candidate ModSecurity audit-log paths
		// TrustedProxies lists the IP addresses or CIDR ranges of proxies
		// whose X-Forwarded-For header names the client. It forms one list
		// with challenge.trusted_proxies (see TrustedProxies); an address
		// of this host is never trusted, and a listed address is never
		// read as a client.
		TrustedProxies []string `yaml:"trusted_proxies"` // IP/CIDR proxies allowed to supply X-Forwarded-For
		// DomlogGlobs overrides the auto-detected per-vhost access-log glob
		// patterns. When set, the platform default for the detected panel/OS
		// is discarded and only these patterns are used. Leave empty to use
		// the auto-detected globs.
		DomlogGlobs []string `yaml:"domlog_globs"` // per-vhost access-log globs
	} `yaml:"web_server" hotreload:"restart"`

	// AccountRoots lets operators point the account-scan based checks at
	// non-cPanel web root layouts. Each entry is a glob pattern expanded
	// at check time. Validated directories also bound content remediation
	// and quarantine restore. Examples:
	//
	//   account_roots:
	//     - /var/www/*/public
	//     - /srv/http/*
	//     - /home/*/public_html        # cPanel default (implicit when unset on cPanel)
	//
	// When unset, CSM uses the cPanel default of /home/*/public_html on
	// cPanel hosts and an empty list on non-cPanel hosts (account-scan
	// checks skip entirely). See docs/src/configuration.md for the full
	// list of checks that consume this.
	AccountRoots []string `yaml:"account_roots" hotreload:"restart"`

	Performance struct {
		Enabled                     *bool   `yaml:"enabled"`
		LoadHighMultiplier          float64 `yaml:"load_high_multiplier"`
		LoadCriticalMultiplier      float64 `yaml:"load_critical_multiplier"`
		PHPProcessWarnPerUser       int     `yaml:"php_process_warn_per_user"`
		PHPProcessCriticalTotalMult int     `yaml:"php_process_critical_total_multiplier"`
		ErrorLogWarnSizeMB          int     `yaml:"error_log_warn_size_mb"`
		ErrorLogCriticalSizeMB      int     `yaml:"error_log_critical_size_mb"`
		MySQLJoinBufferMaxMB        int     `yaml:"mysql_join_buffer_max_mb"`
		MySQLWaitTimeoutMax         int     `yaml:"mysql_wait_timeout_max"`
		MySQLMaxConnectionsPerUser  int     `yaml:"mysql_max_connections_per_user"`
		RedisBgsaveMinInterval      int     `yaml:"redis_bgsave_min_interval"`
		RedisLargeDatasetGB         int     `yaml:"redis_large_dataset_gb"`
		WPMemoryLimitMaxMB          int     `yaml:"wp_memory_limit_max_mb"`
		WPTransientWarnMB           int     `yaml:"wp_transient_warn_mb"`
		WPTransientCriticalMB       int     `yaml:"wp_transient_critical_mb"`

		// WPCronFix tunes the WP-Cron remediation (manual fix from the Web UI
		// and the daemon auto-response). Disabling WP-Cron without a real cron
		// would stop scheduled tasks, so the fix also installs a per-user system
		// cron that runs wp-cron.php on this interval.
		WPCronFix struct {
			IntervalMinutes int    `yaml:"interval_minutes"` // system cron frequency; default 15, clamped to [1,60]
			PHPBin          string `yaml:"php_bin"`          // cron interpreter override; empty => per-vhost, then detect
		} `yaml:"wp_cron_fix"`
	} `yaml:"performance" hotreload:"restart"`

	Cloudflare struct {
		Enabled      bool `yaml:"enabled"`
		RefreshHours int  `yaml:"refresh_hours"`
	} `yaml:"cloudflare" hotreload:"restart"`

	C2Blocklist   []string `yaml:"c2_blocklist" hotreload:"restart"`
	BackdoorPorts []int    `yaml:"backdoor_ports" hotreload:"restart"`

	// DisabledChecks lists check names that should be skipped entirely by
	// the runner (no execution, no finding, no email/webhook/audit). Use
	// this when a whole category does not apply to a host (e.g. WAF/web
	// checks on DNS-only cPanel servers). Distinct from
	// alerts.email.disabled_checks, which only suppresses email but still
	// runs the check and emits findings to other sinks.
	DisabledChecks []string `yaml:"disabled_checks" hotreload:"safe"`

	// Retention bounds bbolt growth in two independent ways:
	//   - Sweeps (opt-in via Enabled): a daily pass prunes per-bucket entries
	//     older than the configured TTL. Destructive, so off by default.
	//   - Compaction (automatic): the daemon reclaims freelist slack at startup
	//     when the file exceeds CompactMinSizeMB and is less than
	//     CompactFillRatio full. Non-destructive (it only rewrites the file to
	//     drop free pages), so it runs regardless of Enabled; set
	//     CompactMinSizeMB to 0 to disable it.
	// All fields are hot-reload:"restart" because the retention goroutine and
	// the startup compaction capture these on daemon start.
	Retention struct {
		Enabled          bool    `yaml:"enabled"`             // opt-in (sweeps only)
		FindingsDays     int     `yaml:"findings_days"`       // default 90
		HistoryDays      int     `yaml:"history_days"`        // default 30
		ReputationDays   int     `yaml:"reputation_days"`     // default 180
		SweepInterval    string  `yaml:"sweep_interval"`      // default "24h"
		CompactMinSizeMB int     `yaml:"compact_min_size_mb"` // default 128; 0 disables auto-compaction
		CompactFillRatio float64 `yaml:"compact_fill_ratio"`  // default 0.5
	} `yaml:"retention" hotreload:"restart"`

	// Backup runs the store export on a schedule. The scheduler reads the
	// live config on every tick, so the whole block applies on reload.
	Backup BackupConfig `yaml:"backup" hotreload:"safe"`

	// Sentry ships panics and selected errors to a Sentry server for
	// aggregation across hosts. Disabled by default; set enabled=true and
	// provide a DSN from the Sentry project. Init is one-shot: changes
	// require a daemon restart.
	Sentry struct {
		Enabled     bool    `yaml:"enabled"`
		DSN         string  `yaml:"dsn"`
		Environment string  `yaml:"environment"` // e.g. "production", "staging"
		SampleRate  float64 `yaml:"sample_rate"` // 0 -> 1.0 (capture all errors)
		Debug       bool    `yaml:"debug"`       // SDK debug logs to stderr
	} `yaml:"sentry" hotreload:"restart"`

	// Debug exposes diagnostic endpoints. PprofListen, when set, binds a
	// net/http/pprof server (heap/goroutine/CPU profiles) to the given
	// host:port. It MUST be a loopback address (127.0.0.1 / ::1 / localhost):
	// pprof leaks process internals and lets a caller trigger CPU/heap dumps,
	// so it is never exposed off-box. Empty (default) disables it; reach it
	// over an SSH tunnel. Restart-required because the listener starts once.
	Debug struct {
		PprofListen string `yaml:"pprof_listen"`
	} `yaml:"debug" hotreload:"restart"`

	// MailLogs selects the log source for the postfix/dovecot brute-force
	// and relay detectors. Changing the source (file vs. journal) requires
	// the daemon to re-attach its reader, so the field is tagged restart.
	MailLogs MailLogsConfig `yaml:"mail_logs,omitempty" hotreload:"restart"`

	// Stalwart locates the Stalwart log on hosts where Stalwart is the mail
	// server. The reader attaches at startup, so changes need a restart.
	Stalwart StalwartConfig `yaml:"stalwart,omitempty" hotreload:"restart"`

	// Updates controls the upstream release-availability poll surfaced
	// in the Web UI top banner. The daemon never downloads or applies
	// updates -- it only tells the operator that a newer version
	// exists. Disable wholesale on air-gapped hosts.
	Updates struct {
		// CheckEnabled is a tri-state. nil means default-on; explicit
		// false disables the poll entirely (no outbound HTTP, no
		// package-manager probe). Use a pointer so the absence of the
		// key in YAML is distinguishable from `check_enabled: false`.
		CheckEnabled *bool `yaml:"check_enabled"`

		// Interval is parsed by time.ParseDuration. Defaults to 24h;
		// clamped to a 1h floor by updatecheck.New.
		Interval string `yaml:"interval"`

		// GitHubAPIURL overrides the default release endpoint. Tests
		// and air-gapped mirrors use this; leave empty in production.
		GitHubAPIURL string `yaml:"github_api_url,omitempty"`

		// PackageName is the apt/dnf package name to query when the
		// GitHub call fails. Defaults to "csm".
		PackageName string `yaml:"package_name,omitempty"`
	} `yaml:"updates" hotreload:"restart"`

	// Incidents groups correlator-side knobs the operator can tune
	// without code changes. Hot-reload "restart" because the daemon
	// captures these on startup; flipping mid-run would race the
	// retention loop.
	Incidents struct {
		// AutoClose resolves Open / Contained incidents whose UpdatedAt
		// exceeds the per-kind idle threshold. Default-on with safe
		// thresholds; mailbox takeover, mailbox bruteforce, credential
		// spray, and web attack expire at 24h, web-account compromise at
		// 7d, and host-level kinds never auto-close. Operators who want
		// to monitor decisions without writing back can flip dry_run=true.
		AutoClose struct {
			// Enabled is tri-state: nil (default) means default-on; an
			// explicit false in YAML disables. Pointer so absence in YAML
			// is distinguishable from "enabled: false".
			Enabled *bool `yaml:"enabled"`
			DryRun  bool  `yaml:"dry_run"`
			// ByKind maps incident kind -> idle threshold (parsed by
			// time.ParseDuration). Kinds absent from the map are never
			// auto-closed. Use a string-keyed map so the operator can
			// add custom kinds without recompiling. Empty map falls back
			// to safe defaults (mailbox_takeover=24h,
			// mailbox_bruteforce=24h, credential_spray=24h,
			// web_attack=24h, web_account_compromise=7d).
			ByKind map[string]string `yaml:"by_kind,omitempty"`
		} `yaml:"auto_close"`

		// SpraySuppression collapses one source IP brute-forcing many
		// distinct mailboxes/accounts into a single credential_spray
		// super-incident. Default-OFF + dry_run=TRUE so the path ships
		// dark; counters and audit log show what would have happened.
		// Operators flip enabled=true and dry_run=false after watching
		// the counters on their own infra.
		SpraySuppression struct {
			Enabled            bool     `yaml:"enabled"`
			DryRun             bool     `yaml:"dry_run"`
			DistinctMailboxes  int      `yaml:"distinct_mailboxes"`
			SeverityEscalateAt int      `yaml:"severity_escalate_at"`
			PerCheck           []string `yaml:"per_check"`
			MaxTrackedIPs      int      `yaml:"max_tracked_ips"`
			// BlockAtSeverity drives the firewall hand-off. Empty (default)
			// means detection-only: the super-incident opens and counters
			// move, but the IP is not blocked. "high" blocks as soon as the
			// detector trips at DistinctMailboxes. "critical" waits for the
			// severity escalation (SeverityEscalateAt distinct mailboxes)
			// before blocking. Auto_response.dry_run and block_ips still
			// gate the actual firewall call.
			BlockAtSeverity string `yaml:"block_at_severity"`
		} `yaml:"spray_suppression"`

		// AutoBlock is the generic incident-driven firewall hand-off.
		// Independent of SpraySuppression; applies to any non-spray
		// incident kind that carries a remote_ip in its correlation
		// key. Default-OFF so the path is dormant until an operator
		// opts in. Block requests still respect auto_response.enabled
		// and auto_response.block_ips at decision time.
		AutoBlock struct {
			Enabled         bool     `yaml:"enabled"`
			BlockAtSeverity string   `yaml:"block_at_severity"`
			Kinds           []string `yaml:"kinds"`
		} `yaml:"auto_block"`
	} `yaml:"incidents" hotreload:"restart"`
}

// UpdatesCheckEnabled reports the YAML-level state for the upstream
// release poll. Defaults to TRUE when omitted (most operators want
// the banner). Set `updates.check_enabled: false` to disable.
func (c *Config) UpdatesCheckEnabled() bool {
	return c.Updates.CheckEnabled == nil || *c.Updates.CheckEnabled
}

// UpdatesInterval returns the parsed poll interval. Falls back to
// 24h on parse error or when unset; updatecheck applies the floor.
func (c *Config) UpdatesInterval() time.Duration {
	if c.Updates.Interval == "" {
		return 24 * time.Hour
	}
	d, err := time.ParseDuration(c.Updates.Interval)
	if err != nil {
		return 24 * time.Hour
	}
	return d
}

// minBlockDigestInterval floors BlockDigestInterval: each interval saves the
// daily summary, even with the digest off. A lower configured value runs at
// the floor with a validation warning, so an upgrade never fails startup.
const minBlockDigestInterval = time.Minute

// BlockDigestInterval is how often watched blocks fold into the daily summary
// and the live alert dedup window. Empty, invalid, or non-positive values fall
// back to one hour; values below the floor run at the floor.
func (c *Config) BlockDigestInterval() time.Duration {
	if c.Alerts.BlockDigest.Interval == "" {
		return time.Hour
	}
	d, err := time.ParseDuration(c.Alerts.BlockDigest.Interval)
	if err != nil || d <= 0 {
		return time.Hour
	}
	return max(d, minBlockDigestInterval)
}

// UpdatesPackageName returns the apt/dnf package name to query.
// Defaults to "csm".
func (c *Config) UpdatesPackageName() string {
	if c.Updates.PackageName == "" {
		return "csm"
	}
	return c.Updates.PackageName
}

// PHPRelayFreezeEnabled reports whether auto-freeze should run for the
// email PHP-relay detectors. Defaults to false when freeze was not set
// in YAML — the operator must opt in explicitly.
func (cfg *Config) PHPRelayFreezeEnabled() bool {
	return cfg.AutoResponse.PHPRelay.Freeze != nil && *cfg.AutoResponse.PHPRelay.Freeze
}

// IncidentsAutoCloseEnabled reports whether the auto-close path should
// run. Defaults to TRUE when the YAML key is absent so a fresh
// installation drains stale incidents without explicit opt-in. An
// explicit `incidents.auto_close.enabled: false` disables.
func (cfg *Config) IncidentsAutoCloseEnabled() bool {
	return cfg.Incidents.AutoClose.Enabled == nil || *cfg.Incidents.AutoClose.Enabled
}

// IncidentsAutoCloseThresholds returns the per-kind idle thresholds in
// parsed form. Built from the operator's by_kind YAML map, falling
// back to safe defaults (mailbox_takeover=24h, mailbox_bruteforce=24h,
// web_account_compromise=7d, credential_spray=24h, web_attack=24h) when the
// operator did not supply a map.
// Unparseable durations are skipped silently so a typo in one entry
// does not disable the rest.
func (cfg *Config) IncidentsAutoCloseThresholds() map[string]time.Duration {
	out := defaultIncidentAutoCloseThresholds()
	for kind, raw := range cfg.Incidents.AutoClose.ByKind {
		if raw == "" {
			delete(out, kind)
			continue
		}
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			continue
		}
		out[kind] = d
	}
	return out
}

func defaultIncidentAutoCloseThresholds() map[string]time.Duration {
	return map[string]time.Duration{
		"mailbox_takeover":       24 * time.Hour,
		"mailbox_bruteforce":     24 * time.Hour,
		"credential_spray":       24 * time.Hour,
		"web_account_compromise": 7 * 24 * time.Hour,
		"web_attack":             24 * time.Hour,
	}
}

// IncidentsAutoBlockKinds returns the configured kinds set in the shape
// the correlator expects. Empty result means "any non-spray kind".
func (cfg *Config) IncidentsAutoBlockKinds() map[string]bool {
	src := cfg.Incidents.AutoBlock.Kinds
	out := make(map[string]bool, len(src))
	for _, k := range src {
		if k == "" {
			continue
		}
		out[k] = true
	}
	return out
}

// IncidentsSpraySuppressionPerCheck returns the configured per-check map
// in the shape the correlator expects. Falls back to a safe default
// when the operator did not supply a list.
func (cfg *Config) IncidentsSpraySuppressionPerCheck() map[string]bool {
	src := cfg.Incidents.SpraySuppression.PerCheck
	if len(src) == 0 {
		// Each name must be a Finding.Check emitted in production code;
		// the spray detector gates on Check equality, so an unmatched name
		// silently drops that source from spray collapse. email_auth_failure_realtime
		// is emitted by daemon/watcher.go; pam_bruteforce and credential_stuffing
		// by daemon/pam_listener.go (the latter is the one-IP-many-accounts signal).
		src = []string{
			"email_auth_failure_realtime",
			"pam_bruteforce",
			"credential_stuffing",
		}
	}
	out := make(map[string]bool, len(src))
	for _, c := range src {
		if c == "" {
			continue
		}
		out[c] = true
	}
	return out
}

// PHPRelayDryRunEnabled reports the YAML-level dry-run state for the
// email PHP-relay auto-freeze. Defaults to TRUE when dry_run was not
// set, which is the safe shipped behaviour: an operator who enables
// freeze without thinking about dry-run gets a dry-run, not a live
// freeze. nil-or-explicit-true => true; explicit-false => false.
func (cfg *Config) PHPRelayDryRunEnabled() bool {
	return cfg.AutoResponse.PHPRelay.DryRun == nil || *cfg.AutoResponse.PHPRelay.DryRun
}

// AutoResponseDryRunEnabled mirrors PHPRelayDryRunEnabled: nil-or-true means true.
// When dry_run is absent from YAML the operator gets safe dry-run behaviour;
// explicit false is required to enable live nftables blocking.
func (cfg *Config) AutoResponseDryRunEnabled() bool {
	return cfg.AutoResponse.DryRun == nil || *cfg.AutoResponse.DryRun
}

// Virtual-patch modes for auto_response.virtual_patch_exposed_files.
const (
	VirtualPatchOff    = "off"
	VirtualPatchManual = "manual"
	VirtualPatchAuto   = "auto"
)

// VirtualPatchMode resolves auto_response.virtual_patch_exposed_files to one of
// off/manual/auto. Any unrecognised or empty value is treated as off so a typo
// never silently enables automatic file blocking.
func (cfg *Config) VirtualPatchMode() string {
	switch strings.ToLower(strings.TrimSpace(cfg.AutoResponse.VirtualPatchExposedFiles)) {
	case VirtualPatchManual:
		return VirtualPatchManual
	case VirtualPatchAuto:
		return VirtualPatchAuto
	default:
		return VirtualPatchOff
	}
}

// SignatureRescanEnabled reports whether rule updates queue a rescan of
// existing files. Tri-state *bool: nil (omitted) defaults to on.
func (cfg *Config) SignatureRescanEnabled() bool {
	return cfg == nil || cfg.Detection.RescanOnSignatureUpdate == nil || *cfg.Detection.RescanOnSignatureUpdate
}

// VulnerablePluginScanningEnabled reports whether the known-vulnerable plugin
// detector runs. Tri-state *bool: nil (omitted) defaults to on.
func (cfg *Config) VulnerablePluginScanningEnabled() bool {
	return cfg.Detection.VulnerablePluginScanning == nil || *cfg.Detection.VulnerablePluginScanning
}

// DirectSMTPEgressDryRunEnabled reports the YAML-level dry-run state
// for the direct SMTP egress detector. Defaults to TRUE when dry_run
// was omitted (safety default). Operators must explicitly set
// `dry_run: false` to flip the detector to active mode.
func (c *Config) DirectSMTPEgressDryRunEnabled() bool {
	if c.Detection.DirectSMTPEgress.DryRun == nil {
		return true
	}
	return *c.Detection.DirectSMTPEgress.DryRun
}

// BPFEnforcementDryRunEnabled reports the YAML-level dry-run state for
// BPF cgroup-deny enforcement. Defaults to TRUE when dry_run is omitted
// (safety default). Operators must explicitly set `dry_run: false` to
// flip the in-kernel program to live denial.
func (c *Config) BPFEnforcementDryRunEnabled() bool {
	if c.AutoResponseDryRunEnabled() {
		return true
	}
	if c.BPFEnforcement.DirectSMTPEgress && c.DirectSMTPEgressDryRunEnabled() {
		return true
	}
	if c.BPFEnforcement.DryRun == nil {
		return true
	}
	return *c.BPFEnforcement.DryRun
}

// SuspendMailboxesEnabled reports whether automatic response may suspend
// mailboxes. Default true; explicit false keeps every finding and incident.
func (c *Config) SuspendMailboxesEnabled() bool {
	return c.AutoResponse.SuspendMailboxes == nil || *c.AutoResponse.SuspendMailboxes
}

// BotVerifyEnabled reports whether async PTR+forward-A verification of
// claimed search-engine bots is on. Default true; explicit false is
// honored so operators on air-gapped networks can disable DNS calls.
func (c *Config) BotVerifyEnabled() bool {
	if c.Reputation.BotVerifyEnabled == nil {
		return true
	}
	return *c.Reputation.BotVerifyEnabled
}

// BotRangesAutoUpdate reports whether the AI-crawler IP-range auto-updater
// runs. Default true (embedded snapshots are used regardless).
func (c *Config) BotRangesAutoUpdate() bool {
	if c.Reputation.BotRanges.AutoUpdate == nil {
		return true
	}
	return *c.Reputation.BotRanges.AutoUpdate
}

type defaultPresence struct {
	smtpProbeThreshold         bool
	smtpBruteSlowThreshold     bool
	mailBruteSlowThreshold     bool
	mailSprayBreadth           bool
	mailSprayMissingNetworks   bool
	forwardGuard               forwardGuardPresence
	antispam                   antispamPresence
	phpRelay                   phpRelayPresence
	retention                  retentionPresence
	backupRetentionDays        bool
	blockDigestMinBlock        bool
	thresholdsRollingCoverage  bool
	thresholdsDropperDetection bool
	httpASNCrawlMinIPs         bool
	httpASNCrawlReverseProxy   bool
	xmlrpcThreshold            bool
	integrityImmutable         bool
	backdoorPorts              bool
	suppressWebmail            bool
	autoResponse               autoResponsePresence
	// The trusted_proxies lists as written, null entries kept as "".
	webServerProxies, challengeProxies         []string
	webServerProxiesRead, challengeProxiesRead bool
	// firewall records which firewall: keys the operator wrote, so a
	// partial block keeps the defaults for everything unlisted. nil means
	// the whole block was absent.
	firewall map[string]bool
}

// autoResponsePresence distinguishes omitted values from explicit zero or
// empty values that validation must reject while the corresponding feature is
// enabled.
type autoResponsePresence struct {
	blockExpiry       bool
	netBlockThreshold bool
	netBlockWindow    bool
	permBlockCount    bool
	permBlockInterval bool
}

// forwardGuardPresence records which forward-guard fields were set explicitly,
// so an operator's literal false survives the safe default-true.
type forwardGuardPresence struct {
	dryRun            bool
	retention         bool
	bounceBackscatter bool
	spamFlagged       bool
	malware           bool
	badSenderIP       bool
	authFail          bool
}

// antispamPresence records which antispam fields were set to a non-null
// value, so an explicit false or zero survives the defaults.
type antispamPresence struct {
	dryRun      bool
	socket      bool
	rejectScore bool
	tagScore    bool
	reporter    bool
}

// phpRelayPresence records PHP-relay fields where a literal zero has runtime
// meaning and must not be overwritten by defaults.
type phpRelayPresence struct {
	fanoutDistinctRecipients bool
	ipRecipientSpread        bool
}

// retentionPresence records fields where a literal zero has runtime meaning and
// must not be overwritten by defaults.
type retentionPresence struct {
	compactMinSizeMB bool
}

// ForwardGuardConfig configures the email forward-guard. Enabled is the master
// switch (default off); DryRun (default true) accounts without holding. Each
// hold signal is individually toggleable; unset signals default on but only
// matter once Enabled.
type ForwardGuardConfig struct {
	Enabled                 bool               `yaml:"enabled"`
	DryRun                  bool               `yaml:"dry_run"`
	HoldSignals             ForwardHoldSignals `yaml:"hold_signals"`
	QuarantineRetentionDays int                `yaml:"quarantine_retention_days"`
}

// AntispamConfig configures inbound spam filtering through rspamd. Enabled is
// the master switch (default off); DryRun (default true) scans and logs
// without changing delivery.
type AntispamConfig struct {
	Enabled      bool                   `yaml:"enabled"`
	DryRun       bool                   `yaml:"dry_run"`
	RspamdSocket string                 `yaml:"rspamd_socket"`
	RejectScore  int                    `yaml:"reject_score"`
	TagScore     int                    `yaml:"tag_score"`
	Feeds        AntispamFeedsConfig    `yaml:"feeds"`
	Learning     AntispamLearningConfig `yaml:"learning"`
	// Exempt lists recipient mailboxes and domains never filtered on a
	// Postfix host. Exim ignores it; each cPanel account's Spam Filters
	// toggle decides there.
	Exempt []string `yaml:"exempt"`
}

// AntispamLearningConfig turns on learning from the mail users move to
// their Spam folder. It requires antispam and is off by default.
type AntispamLearningConfig struct {
	Enabled bool `yaml:"enabled"`
	// RedisSocket is the Unix socket of a Redis used only by learning.
	// Empty means none: a cPanel host then uses the Redis rspamd is
	// configured with, and a Postfix host cannot learn.
	RedisSocket string `yaml:"redis_socket"`
	// Reporter decides who casts one learning vote on a Postfix host: each
	// mail domain ("domain", the default) or each mailbox ("mailbox").
	Reporter string `yaml:"reporter"`
}

// AntispamFeedsConfig selects optional anti-spam data sources. Every feed
// is off until named; the key file is read only for spamhaus_dqs.
type AntispamFeedsConfig struct {
	Enabled            []string `yaml:"enabled"`
	SpamhausDQSKeyFile string   `yaml:"spamhaus_dqs_key_file"`
}

// ForwardHoldSignals toggles which layered signals may hold a forward copy.
type ForwardHoldSignals struct {
	BounceBackscatter bool `yaml:"bounce_backscatter"`
	SpamFlagged       bool `yaml:"spam_flagged"`
	Malware           bool `yaml:"malware"`
	BadSenderIP       bool `yaml:"bad_sender_ip"`
	AuthFail          bool `yaml:"auth_fail"`
}

func applyDefaults(cfg *Config, presence defaultPresence) {
	if presence.webServerProxiesRead {
		cfg.WebServer.TrustedProxies = presence.webServerProxies
	}
	if presence.challengeProxiesRead {
		cfg.Challenge.TrustedProxies = presence.challengeProxies
	}
	for i, name := range cfg.Alerts.Email.DisabledChecks {
		cfg.Alerts.Email.DisabledChecks[i] = CanonicalCheckName(strings.TrimSpace(name))
	}
	// Defaults
	if cfg.StatePath == "" {
		cfg.StatePath = "/var/lib/csm/state"
	}
	if cfg.Mode == "" {
		cfg.Mode = ModeEnforce
	} else {
		cfg.Mode = normalizeMode(cfg.Mode)
	}
	// Binary immutability defaults on; a config written before the key existed
	// must not read as "disable protection". Explicit false is kept.
	if !presence.integrityImmutable {
		cfg.Integrity.Immutable = true
	}
	// Webmail login suppression defaults on, as both shipped templates and
	// the documentation say; a config that omits the key must not start
	// alerting on every webmail login. Explicit false is kept.
	if !presence.suppressWebmail {
		cfg.Suppressions.SuppressWebmail = true
	}
	if cfg.Alerts.AuditLog.File.Enabled && cfg.Alerts.AuditLog.File.Path == "" {
		cfg.Alerts.AuditLog.File.Path = "/var/log/csm/audit.jsonl"
	}
	if cfg.Alerts.AuditLog.Syslog.Enabled {
		if cfg.Alerts.AuditLog.Syslog.Network == "" {
			cfg.Alerts.AuditLog.Syslog.Network = "udp"
		}
		if cfg.Alerts.AuditLog.Syslog.Facility == "" {
			cfg.Alerts.AuditLog.Syslog.Facility = "local0"
		}
	}
	if cfg.Alerts.Webhook.HMACSecretEnv != "" {
		if v := os.Getenv(cfg.Alerts.Webhook.HMACSecretEnv); v != "" {
			cfg.Alerts.Webhook.HMACSecret = v
		}
	}
	{
		bd := &cfg.Alerts.BlockDigest
		if bd.Interval == "" {
			bd.Interval = "1h"
		}
		if bd.SendOn == "" {
			bd.SendOn = "any"
		}
		// A literal min_block: 0 means "always show the summary section" and
		// must survive; only an absent key falls back to 1.
		if bd.MinBlock == 0 && !presence.blockDigestMinBlock {
			bd.MinBlock = 1
		}
	}

	if cfg.Signatures.RulesDir == "" {
		cfg.Signatures.RulesDir = "/opt/csm/rules"
	}
	if cfg.Signatures.YaraForge.Tier == "" {
		cfg.Signatures.YaraForge.Tier = "core"
	}
	if cfg.Signatures.YaraForge.UpdateInterval == "" {
		cfg.Signatures.YaraForge.UpdateInterval = "168h"
	}
	if cfg.Reputation.BotRanges.UpdateInterval == "" {
		cfg.Reputation.BotRanges.UpdateInterval = "24h"
	}
	if cfg.WebUI.SessionLifetime == "" {
		cfg.WebUI.SessionLifetime = DefaultBrowserSessionLifetime
	}
	if cfg.WebUI.SessionIdleTimeout == "" {
		cfg.WebUI.SessionIdleTimeout = DefaultBrowserSessionIdleTimeout
	}
	if cfg.WebUI.Listen == "" {
		cfg.WebUI.Listen = "0.0.0.0:9443"
	}
	if cfg.WebUI.AuthToken != "" && len(cfg.WebUI.Tokens) == 0 {
		cfg.WebUI.Tokens = []WebUIToken{{
			Name: "legacy-auth-token", Token: cfg.WebUI.AuthToken, Scope: "admin",
			IssuedAt: cfg.WebUI.AuthTokenIssuedAt, ExpiresAt: cfg.WebUI.AuthTokenExpiresAt,
		}}
	}
	if cfg.Thresholds.MailQueueWarn == 0 {
		cfg.Thresholds.MailQueueWarn = 500
	}
	if cfg.Thresholds.MailQueueCrit == 0 {
		cfg.Thresholds.MailQueueCrit = 2000
	}
	if cfg.Thresholds.DeepScanIntervalMin == 0 {
		cfg.Thresholds.DeepScanIntervalMin = 60
	}
	if cfg.Thresholds.ExposedFileScanDepth == 0 {
		cfg.Thresholds.ExposedFileScanDepth = DefaultExposedFileScanDepth
	}
	if cfg.Thresholds.PluginCheckIntervalMin == 0 {
		cfg.Thresholds.PluginCheckIntervalMin = 1440
	}
	if cfg.Thresholds.BruteForceWindow == 0 {
		cfg.Thresholds.BruteForceWindow = 5000
	}
	if cfg.Thresholds.PHPConfigWalkMaxDirs <= 0 {
		cfg.Thresholds.PHPConfigWalkMaxDirs = 50000
	}
	if cfg.Thresholds.PHPConfigWalkMaxEntries <= 0 {
		cfg.Thresholds.PHPConfigWalkMaxEntries = 500000
	}
	if cfg.Thresholds.DomlogMaxFiles == 0 {
		cfg.Thresholds.DomlogMaxFiles = 1000
	}
	if cfg.Thresholds.AccountScanMaxFiles == 0 {
		cfg.Thresholds.AccountScanMaxFiles = 10000
	}
	if cfg.Thresholds.CrontabBase64BlobMaxBytes == 0 {
		cfg.Thresholds.CrontabBase64BlobMaxBytes = 16384
	}
	if cfg.Thresholds.DomlogTailLines == 0 {
		cfg.Thresholds.DomlogTailLines = 500
	}
	if cfg.Thresholds.DomlogMaxAgeMin == 0 {
		cfg.Thresholds.DomlogMaxAgeMin = 30
	}
	if cfg.Thresholds.MailLogTailLines == 0 {
		cfg.Thresholds.MailLogTailLines = 500
	}
	if cfg.Thresholds.SyslogMessagesTailLines == 0 {
		cfg.Thresholds.SyslogMessagesTailLines = 200
	}
	if cfg.Thresholds.FTPFailWindowMin == 0 {
		cfg.Thresholds.FTPFailWindowMin = 30
	}
	if cfg.Thresholds.CredStuffingDistinctAccounts == 0 {
		cfg.Thresholds.CredStuffingDistinctAccounts = 5
	}
	if cfg.Thresholds.PAMBruteforceThreshold == 0 {
		cfg.Thresholds.PAMBruteforceThreshold = 5
	}
	if cfg.Thresholds.PAMBruteforceWindowMin == 0 {
		cfg.Thresholds.PAMBruteforceWindowMin = 10
	}
	if cfg.Thresholds.ModSecEscalationHits == 0 {
		cfg.Thresholds.ModSecEscalationHits = 3
	}
	if cfg.Thresholds.ModSecEscalationWindowMin == 0 {
		cfg.Thresholds.ModSecEscalationWindowMin = 10
	}
	if cfg.Thresholds.ModSecLowConfidenceEscalationHits == 0 {
		cfg.Thresholds.ModSecLowConfidenceEscalationHits = 30
	}
	if cfg.Thresholds.HTTPFloodWindowMin <= 0 {
		cfg.Thresholds.HTTPFloodWindowMin = 5
	}
	// HTTPFloodThreshold has no nonzero default: 0 means disabled and
	// that is the shipped behavior.
	if cfg.Thresholds.HTTPUASpoofThreshold <= 0 {
		cfg.Thresholds.HTTPUASpoofThreshold = 30
	}
	if cfg.Thresholds.HTTPScannerErrorPct == 0 {
		cfg.Thresholds.HTTPScannerErrorPct = DefaultHTTPScannerErrorPct
	}
	if cfg.Thresholds.HTTPScannerMinDistinctPaths == 0 {
		cfg.Thresholds.HTTPScannerMinDistinctPaths = DefaultHTTPScannerMinDistinctPaths
	}
	if len(cfg.Thresholds.HTTPScannerStatusCodes) == 0 {
		cfg.Thresholds.HTTPScannerStatusCodes = DefaultHTTPScannerStatusCodes()
	}
	if cfg.AutoResponse.HTTPScannerAction == "" {
		cfg.AutoResponse.HTTPScannerAction = "challenge"
	}
	if cfg.Thresholds.SMTPBruteForceThreshold == 0 {
		cfg.Thresholds.SMTPBruteForceThreshold = 5
	}
	if cfg.Thresholds.SMTPBruteForceWindowMin == 0 {
		cfg.Thresholds.SMTPBruteForceWindowMin = 10
	}
	if cfg.Thresholds.SMTPBruteForceSuppressMin == 0 {
		cfg.Thresholds.SMTPBruteForceSuppressMin = 60
	}
	if cfg.Thresholds.SMTPBruteForceSubnetThresh == 0 {
		cfg.Thresholds.SMTPBruteForceSubnetThresh = 8
	}
	if cfg.Thresholds.SMTPAccountSprayThreshold == 0 {
		cfg.Thresholds.SMTPAccountSprayThreshold = 12
	}
	if cfg.Thresholds.SMTPBruteForceMaxTracked == 0 {
		cfg.Thresholds.SMTPBruteForceMaxTracked = 20000
	}
	// Explicit 0 disables the slow-brute signal; absence gets the default.
	if cfg.Thresholds.SMTPBruteForceSlowThreshold == 0 && !presence.smtpBruteSlowThreshold {
		cfg.Thresholds.SMTPBruteForceSlowThreshold = 40
	}
	if cfg.Thresholds.SMTPBruteForceSlowWindowMin == 0 {
		cfg.Thresholds.SMTPBruteForceSlowWindowMin = 360
	}
	if cfg.Thresholds.SMTPProbeThreshold == 0 && !presence.smtpProbeThreshold {
		cfg.Thresholds.SMTPProbeThreshold = 100
	}
	if cfg.Thresholds.SMTPProbeWindowMin == 0 {
		cfg.Thresholds.SMTPProbeWindowMin = 5
	}
	if cfg.Thresholds.SMTPProbeSuppressMin == 0 {
		cfg.Thresholds.SMTPProbeSuppressMin = 60
	}
	if cfg.Thresholds.SMTPProbeMaxTracked == 0 {
		cfg.Thresholds.SMTPProbeMaxTracked = 20000
	}
	if cfg.Thresholds.MailBruteForceThreshold == 0 {
		cfg.Thresholds.MailBruteForceThreshold = 5
	}
	if cfg.Thresholds.MailBruteForceWindowMin == 0 {
		cfg.Thresholds.MailBruteForceWindowMin = 10
	}
	if cfg.Thresholds.MailBruteForceSuppressMin == 0 {
		cfg.Thresholds.MailBruteForceSuppressMin = 60
	}
	if cfg.Thresholds.MailBruteForceSubnetThresh == 0 {
		cfg.Thresholds.MailBruteForceSubnetThresh = 8
	}
	if cfg.Thresholds.MailAccountSprayThreshold == 0 {
		cfg.Thresholds.MailAccountSprayThreshold = 12
	}
	if cfg.Thresholds.MailBruteForceMaxTracked == 0 {
		cfg.Thresholds.MailBruteForceMaxTracked = 20000
	}
	// Explicit 0 disables the slow-brute signal; absence gets the default.
	if cfg.Thresholds.MailBruteForceSlowThreshold == 0 && !presence.mailBruteSlowThreshold {
		cfg.Thresholds.MailBruteForceSlowThreshold = 40
	}
	if cfg.Thresholds.MailBruteForceSlowWindowMin == 0 {
		cfg.Thresholds.MailBruteForceSlowWindowMin = 360
	}
	if cfg.Thresholds.MailSprayMode == "" {
		cfg.Thresholds.MailSprayMode = "observe"
	}
	if cfg.Thresholds.MailSprayWindowMin == 0 {
		cfg.Thresholds.MailSprayWindowMin = 7 * 24 * 60
	}
	// Explicit 0 disables the rule; absence gets the default.
	if cfg.Thresholds.MailSprayBreadthMailboxes == 0 && !presence.mailSprayBreadth {
		cfg.Thresholds.MailSprayBreadthMailboxes = 2
	}
	if cfg.Thresholds.MailSprayMissingNetworks == 0 && !presence.mailSprayMissingNetworks {
		cfg.Thresholds.MailSprayMissingNetworks = 3
	}
	if cfg.Thresholds.MailSprayBlockExpiry == "" {
		cfg.Thresholds.MailSprayBlockExpiry = DefaultMailSprayBlockExpiry
	}
	if cfg.Alerts.MaxPerHour == 0 {
		cfg.Alerts.MaxPerHour = 30
	}
	if cfg.Challenge.ListenAddr == "" {
		cfg.Challenge.ListenAddr = "127.0.0.1"
	}
	if cfg.Challenge.ListenPort == 0 {
		cfg.Challenge.ListenPort = 8439
	}
	if cfg.Challenge.Difficulty == 0 {
		cfg.Challenge.Difficulty = 2
	}
	// An explicit empty list means no port is a backdoor port.
	if !presence.backdoorPorts {
		cfg.BackdoorPorts = []int{4444, 5555, 55553, 55555, 31337}
	}
	if cfg.Firewall == nil {
		cfg.Firewall = firewall.DefaultConfig()
	}
	applyFirewallFieldDefaults(cfg.Firewall, presence.firewall)
	if len(cfg.GeoIP.Editions) == 0 {
		cfg.GeoIP.Editions = []string{"GeoLite2-City", "GeoLite2-ASN"}
	}
	if cfg.GeoIP.UpdateInterval == "" {
		cfg.GeoIP.UpdateInterval = "24h"
	}
	EmailAVDefaults(&cfg.EmailAV)

	if cfg.EmailProtection.PasswordCheckIntervalMin == 0 {
		cfg.EmailProtection.PasswordCheckIntervalMin = 1440
	}
	if cfg.EmailProtection.RateWarnThreshold == 0 {
		cfg.EmailProtection.RateWarnThreshold = 50
	}
	if cfg.EmailProtection.RateCritThreshold == 0 {
		cfg.EmailProtection.RateCritThreshold = 100
	}
	if cfg.EmailProtection.RateWindowMin == 0 {
		cfg.EmailProtection.RateWindowMin = 10
	}

	applyForwardGuardDefaults(&cfg.EmailProtection.ForwardGuard, presence.forwardGuard)
	applyAntispamDefaults(&cfg.EmailProtection.Antispam, presence.antispam)

	// EmailProtection.PHPRelay defaults. Freeze/DryRun are *bool and
	// remain nil here -- accessors resolve the safe defaults
	// (PHPRelayFreezeEnabled / PHPRelayDryRunEnabled) so we do NOT
	// mutate them. AccountVolumePerHour stays at 0 by default to mark
	// "auto-derive from cPanel maxemailsperhour" downstream.
	if cfg.EmailProtection.PHPRelay.RateWindowMin == 0 {
		cfg.EmailProtection.PHPRelay.RateWindowMin = 5
	}
	if cfg.EmailProtection.PHPRelay.HeaderScoreVolumeMin == 0 {
		cfg.EmailProtection.PHPRelay.HeaderScoreVolumeMin = 5
	}
	if cfg.EmailProtection.PHPRelay.AbsoluteVolumePerHour == 0 {
		cfg.EmailProtection.PHPRelay.AbsoluteVolumePerHour = 30
	}
	if cfg.EmailProtection.PHPRelay.FanoutDistinctScripts == 0 {
		cfg.EmailProtection.PHPRelay.FanoutDistinctScripts = 3
	}
	if cfg.EmailProtection.PHPRelay.FanoutDistinctRecipients == 0 && !presence.phpRelay.fanoutDistinctRecipients {
		cfg.EmailProtection.PHPRelay.FanoutDistinctRecipients = 5
	}
	if cfg.EmailProtection.PHPRelay.FanoutWindowMin == 0 {
		cfg.EmailProtection.PHPRelay.FanoutWindowMin = 5
	}
	if cfg.EmailProtection.PHPRelay.IPRecipientSpread == 0 && !presence.phpRelay.ipRecipientSpread {
		cfg.EmailProtection.PHPRelay.IPRecipientSpread = 5
	}
	if cfg.EmailProtection.PHPRelay.IPRecipientWindowHours == 0 {
		cfg.EmailProtection.PHPRelay.IPRecipientWindowHours = 24
	}
	if cfg.EmailProtection.PHPRelay.IPRecipientMode == "" {
		cfg.EmailProtection.PHPRelay.IPRecipientMode = "observe"
	}
	if cfg.EmailProtection.PHPRelay.PoliciesDir == "" {
		cfg.EmailProtection.PHPRelay.PoliciesDir = "/opt/csm/policies/php_relay"
	}
	if cfg.AutoResponse.PHPRelay.MaxActionsPerMinute == 0 {
		cfg.AutoResponse.PHPRelay.MaxActionsPerMinute = 60
	}
	if cfg.AutoResponse.MaxFileActionsPerHour == 0 {
		cfg.AutoResponse.MaxFileActionsPerHour = DefaultMaxFileActionsPerHour
	}
	if cfg.AutoResponse.MaxFileActionsPerAccountPerHour == 0 {
		cfg.AutoResponse.MaxFileActionsPerAccountPerHour = DefaultMaxFileActionsPerAccountPerHour
	}
	if cfg.AutoResponse.MaxFileActionFailuresPerHour == 0 {
		cfg.AutoResponse.MaxFileActionFailuresPerHour = DefaultMaxFileActionFailuresPerHour
	}
	if cfg.AutoResponse.MaxBlocksPerHour == 0 {
		cfg.AutoResponse.MaxBlocksPerHour = DefaultMaxBlocksPerHour
		cfg.AutoResponse.MaxBlocksPerHourDefaulted = true
	}
	// The block path keeps fallbacks for Config values assembled in code.
	// Loaded configs resolve omitted values here so status surfaces report the
	// effective settings and validation can reject explicit invalid values.
	if cfg.AutoResponse.BlockExpiry == "" && !presence.autoResponse.blockExpiry {
		cfg.AutoResponse.BlockExpiry = DefaultBlockExpiry
	}
	if cfg.AutoResponse.NetBlockThreshold == 0 && !presence.autoResponse.netBlockThreshold {
		cfg.AutoResponse.NetBlockThreshold = DefaultNetBlockThreshold
	}
	if cfg.AutoResponse.NetBlockWindow == "" && !presence.autoResponse.netBlockWindow {
		cfg.AutoResponse.NetBlockWindow = DefaultNetBlockWindow
	}
	if cfg.AutoResponse.PermBlockCount == 0 && !presence.autoResponse.permBlockCount {
		cfg.AutoResponse.PermBlockCount = DefaultPermBlockCount
	}
	if cfg.AutoResponse.PermBlockInterval == "" && !presence.autoResponse.permBlockInterval {
		cfg.AutoResponse.PermBlockInterval = DefaultPermBlockInterval
	}
	if cfg.AutoResponse.MailAuthRecovery.DownGrace == "" {
		cfg.AutoResponse.MailAuthRecovery.DownGrace = "10m"
	}
	if cfg.AutoResponse.MailAuthRecovery.MaxRestartsPerHour == 0 {
		cfg.AutoResponse.MailAuthRecovery.MaxRestartsPerHour = 3
	}
	if cfg.AutoResponse.MailAuthRecovery.RestartCommand == "" {
		cfg.AutoResponse.MailAuthRecovery.RestartCommand = "/usr/local/cpanel/scripts/restartsrv_dovecot"
	}

	// Performance defaults.
	// Enabled is a tri-state *bool: nil means "use system default (on)", true means
	// explicitly enabled, false means explicitly disabled. We do NOT apply a default
	// here so that callers can distinguish "operator left it unset" (nil) from
	// "operator set it to true" (&true). All callers must nil-check before dereferencing;
	// perfEnabled() in checks/performance.go treats nil as true.
	if cfg.Performance.LoadHighMultiplier == 0 {
		cfg.Performance.LoadHighMultiplier = 1.0
	}
	if cfg.Performance.LoadCriticalMultiplier == 0 {
		cfg.Performance.LoadCriticalMultiplier = 2.0
	}
	if cfg.Performance.PHPProcessWarnPerUser == 0 {
		cfg.Performance.PHPProcessWarnPerUser = 20
	}
	if cfg.Performance.PHPProcessCriticalTotalMult == 0 {
		cfg.Performance.PHPProcessCriticalTotalMult = 5
	}
	if cfg.Performance.ErrorLogWarnSizeMB == 0 {
		cfg.Performance.ErrorLogWarnSizeMB = 50
	}
	if cfg.Performance.ErrorLogCriticalSizeMB == 0 {
		cfg.Performance.ErrorLogCriticalSizeMB = 1024
	}
	if cfg.Performance.MySQLJoinBufferMaxMB == 0 {
		cfg.Performance.MySQLJoinBufferMaxMB = 64
	}
	if cfg.Performance.MySQLWaitTimeoutMax == 0 {
		cfg.Performance.MySQLWaitTimeoutMax = 3600
	}
	if cfg.Performance.MySQLMaxConnectionsPerUser == 0 {
		cfg.Performance.MySQLMaxConnectionsPerUser = 10
	}
	if cfg.Performance.RedisBgsaveMinInterval == 0 {
		cfg.Performance.RedisBgsaveMinInterval = 900
	}
	if cfg.Performance.RedisLargeDatasetGB == 0 {
		cfg.Performance.RedisLargeDatasetGB = 4
	}
	if cfg.Performance.WPMemoryLimitMaxMB == 0 {
		cfg.Performance.WPMemoryLimitMaxMB = 512
	}
	if cfg.Performance.WPTransientWarnMB == 0 {
		cfg.Performance.WPTransientWarnMB = 1
	}
	if cfg.Performance.WPTransientCriticalMB == 0 {
		cfg.Performance.WPTransientCriticalMB = 10
	}
	if cfg.Performance.WPCronFix.IntervalMinutes == 0 {
		cfg.Performance.WPCronFix.IntervalMinutes = 15
	}

	if cfg.Cloudflare.RefreshHours == 0 {
		cfg.Cloudflare.RefreshHours = 6
	}

	// Retention: defaults apply whether or not the feature is enabled, so
	// that flipping `enabled: true` without further tuning gives the
	// documented behaviour.
	if cfg.Retention.FindingsDays == 0 {
		cfg.Retention.FindingsDays = 90
	}
	if cfg.Retention.HistoryDays == 0 {
		cfg.Retention.HistoryDays = 30
	}
	if cfg.Retention.ReputationDays == 0 {
		cfg.Retention.ReputationDays = 180
	}
	if cfg.Retention.SweepInterval == "" {
		cfg.Retention.SweepInterval = "24h"
	}
	if cfg.Retention.CompactMinSizeMB == 0 && !presence.retention.compactMinSizeMB {
		cfg.Retention.CompactMinSizeMB = 128
	}
	if cfg.Retention.CompactFillRatio == 0 {
		cfg.Retention.CompactFillRatio = 0.5
	}

	if cfg.Backup.Schedule == "" {
		cfg.Backup.Schedule = "24h"
	}
	if cfg.Backup.DestinationDir == "" {
		cfg.Backup.DestinationDir = "/var/lib/csm/backups"
	}
	if cfg.Backup.Filename == "" {
		cfg.Backup.Filename = "csm-{date}.csmbak"
	}
	// An explicit 0 stays 0 so Validate refuses it rather than pruning
	// archives the operator meant to keep.
	if cfg.Backup.RetentionDays == 0 && !presence.backupRetentionDays {
		cfg.Backup.RetentionDays = 14
	}

	if cfg.MailLogs.Source == "" {
		cfg.MailLogs.Source = "auto"
	}
	if len(cfg.MailLogs.Units) == 0 {
		// Debian and Ubuntu run Postfix in the postfix@- instance unit.
		// Journal matches are exact, so other instances must be listed.
		cfg.MailLogs.Units = []string{"postfix", "postfix@-", "dovecot"}
	}
	if cfg.Stalwart.LogDir == "" {
		cfg.Stalwart.LogDir = "/var/log/stalwart"
	}
	if cfg.Stalwart.LogPrefix == "" {
		cfg.Stalwart.LogPrefix = "stalwart.log"
	}
	if cfg.Stalwart.APIURL == "" {
		cfg.Stalwart.APIURL = "http://127.0.0.1:8080"
	}
	if cfg.Stalwart.APIKeyFile == "" {
		cfg.Stalwart.APIKeyFile = "/etc/csm/stalwart-api.key"
	}

	if cfg.Updates.Interval == "" {
		cfg.Updates.Interval = "24h"
	}
	if cfg.Updates.PackageName == "" {
		cfg.Updates.PackageName = "csm"
	}

	if cfg.Thresholds.MailBruteAccountKey == "" {
		cfg.Thresholds.MailBruteAccountKey = "builtin:dovecot-user"
	}
	if cfg.Thresholds.FullScanMaxFileMB == 0 {
		cfg.Thresholds.FullScanMaxFileMB = 16
	}
	if cfg.Thresholds.ScanJobRetention == 0 {
		cfg.Thresholds.ScanJobRetention = 20
	}
	// A literal rolling_coverage: false means "disable rolling coverage" and
	// must survive; only an absent key falls back to the safe default of true.
	if !presence.thresholdsRollingCoverage {
		cfg.Thresholds.RollingCoverage = true
	}

	// Same shape as rolling_coverage: a literal dropper_detection: false is an
	// operator opt-out; only an absent key defaults to enabled.
	if !presence.thresholdsDropperDetection {
		cfg.Thresholds.DropperDetection = true
	}
	if cfg.Thresholds.DropperUnlinkTTLSec == 0 {
		cfg.Thresholds.DropperUnlinkTTLSec = DefaultDropperUnlinkTTLSec
	}

	// http_asn_crawl: min_ips uses presence so an explicit 0 disables the
	// detector; an absent key defaults to 25.
	if !presence.httpASNCrawlMinIPs && cfg.Thresholds.HTTPASNCrawlMinIPs == 0 {
		cfg.Thresholds.HTTPASNCrawlMinIPs = DefaultHTTPASNCrawlMinIPs
	}
	// xmlrpc_threshold uses presence so an explicit 0 disables the check; an
	// absent key defaults to 100.
	if !presence.xmlrpcThreshold && cfg.Thresholds.XMLRPCThreshold == 0 {
		cfg.Thresholds.XMLRPCThreshold = DefaultXMLRPCThreshold
	}
	if cfg.Thresholds.HTTPASNCrawlMinExpensive == 0 {
		cfg.Thresholds.HTTPASNCrawlMinExpensive = DefaultHTTPASNCrawlMinExpensive
	}
	if cfg.Thresholds.HTTPASNCrawlMinSharePct == 0 {
		cfg.Thresholds.HTTPASNCrawlMinSharePct = DefaultHTTPASNCrawlMinSharePct
	}
	if cfg.Thresholds.HTTPASNCrawlHighAmpPct == 0 {
		cfg.Thresholds.HTTPASNCrawlHighAmpPct = DefaultHTTPASNCrawlHighAmpPct
	}
	if cfg.Thresholds.HTTPASNCrawlHighVolumeMult == 0 {
		cfg.Thresholds.HTTPASNCrawlHighVolumeMult = DefaultHTTPASNCrawlHighVolMult
	}
	if cfg.Thresholds.HTTPASNCrawlMaxPrefix == 0 {
		cfg.Thresholds.HTTPASNCrawlMaxPrefix = DefaultHTTPASNCrawlMaxPrefix
	}
	if cfg.Thresholds.HTTPASNCrawl16PrefPct == 0 {
		cfg.Thresholds.HTTPASNCrawl16PrefPct = DefaultHTTPASNCrawl16PrefPct
	}
	if cfg.Thresholds.HTTPASNCrawlMaxTrackedIPs == 0 {
		cfg.Thresholds.HTTPASNCrawlMaxTrackedIPs = DefaultHTTPASNCrawlMaxTrackedIPs
	}
	if cfg.Thresholds.HTTPASNCrawlWindowMin == 0 {
		cfg.Thresholds.HTTPASNCrawlWindowMin = DefaultHTTPASNCrawlWindowMin
	}
	// Reverse-proxy seed: absent key keeps the safety seed; an explicit empty
	// list is honored as an operator override.
	if !presence.httpASNCrawlReverseProxy && len(cfg.Thresholds.HTTPASNCrawlReverseProxyASNs) == 0 {
		cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = append([]uint(nil), httpASNCrawlReverseProxySeed...)
	}
	if cfg.AutoResponse.HTTPASNCrawlTempban == "" {
		cfg.AutoResponse.HTTPASNCrawlTempban = DefaultHTTPASNCrawlTempban
	}

	if cfg.Reputation.Rspamd.URL == "" {
		cfg.Reputation.Rspamd.URL = "http://127.0.0.1:11334"
	}
	// Token resolution happens at query time (see RspamdSource.Score).

	if cfg.Reputation.Upstream.CacheTTLMin == 0 {
		cfg.Reputation.Upstream.CacheTTLMin = 15
	}
	if cfg.Reputation.Upstream.TimeoutSec == 0 {
		cfg.Reputation.Upstream.TimeoutSec = 5
	}
	// Token resolution happens at query time (UpstreamSource.resolveToken).

	if cfg.AutoResponse.VerdictCallback.TimeoutSec == 0 {
		cfg.AutoResponse.VerdictCallback.TimeoutSec = 2 // tight; the hook is on the block hot path
	}
	// Secret resolution happens at call time (verdict.Client reads env per call).

	// Direct SMTP egress detector defaults. Backend "auto" lets the runtime
	// pick BPF where available and fall back to legacy polling. Standard
	// submission/relay ports cover the bulk of mass-mail abuse seen in the
	// wild; operators can override via YAML to add e.g. 2525.
	if cfg.Detection.DirectSMTPEgress.Backend == "" {
		cfg.Detection.DirectSMTPEgress.Backend = "auto"
	}
	if cfg.Detection.PlacementBackend == "" {
		cfg.Detection.PlacementBackend = "auto"
	}
	if len(cfg.Detection.DirectSMTPEgress.Ports) == 0 {
		cfg.Detection.DirectSMTPEgress.Ports = []int{25, 465, 587}
	}
}

// MaxConfigBytes caps the YAML config body size LoadBytes will parse.
// Real CSM configs (main + every drop-in fragment) top out near 64 KB
// even with verbose comments; 4 MB is several orders of magnitude
// above legitimate use and far below the size at which a malformed
// or attacker-supplied file would force the YAML parser to allocate
// gigabytes of intermediate state.
const MaxConfigBytes = 4 * 1024 * 1024

var errConfigTooLarge = errors.New("config input exceeds byte cap")

func readConfigBytesLimited(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > MaxConfigBytes {
		return nil, errConfigTooLarge
	}
	return data, nil
}

// LoadOptions adjusts validation for callers that load the config without
// starting the daemon. The zero value is the daemon's fail-closed behaviour.
type LoadOptions struct {
	// AllowUnsetSecretEnv accepts a secret named by a *_env key whose
	// variable is unset. Use only for file integrity checks or redacted
	// display, which can run outside the service environment.
	AllowUnsetSecretEnv bool
}

// LoadBytes decodes a YAML config body and applies all defaults,
// matching Load. ConfigFile is left empty; the caller sets it.
func LoadBytes(data []byte) (*Config, error) {
	return LoadBytesWithOptions(data, LoadOptions{})
}

// LoadBytesWithOptions is LoadBytes with the validation adjusted by opts.
func LoadBytesWithOptions(data []byte, opts LoadOptions) (*Config, error) {
	if len(data) > MaxConfigBytes {
		return nil, fmt.Errorf("parsing config: input size %d exceeds %d byte cap", len(data), MaxConfigBytes)
	}
	data, removed, err := stripRemovedKeys(data)
	if err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	presence, err := defaultPresenceFromYAML(data)
	if err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}

	cfg := &Config{RemovedKeys: removed}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	applyDefaults(cfg, presence)
	if err := validateMode(cfg); err != nil {
		return nil, err
	}
	if err := validateWebUITokens(cfg); err != nil {
		return nil, err
	}
	if err := validateMCPTokens(cfg); err != nil {
		return nil, err
	}
	if err := validateMailLogs(cfg); err != nil {
		return nil, err
	}
	if _, err := validateStalwartField(cfg); err != nil {
		return nil, err
	}
	if err := validateMailBruteAccountKey(cfg); err != nil {
		return nil, err
	}
	if err := validateReputation(cfg); err != nil {
		return nil, err
	}
	if err := validateVerifiedBotsConfig(cfg); err != nil {
		return nil, err
	}
	if _, err := validateVerdictCallbackField(cfg, opts); err != nil {
		return nil, err
	}
	if err := validateDirectSMTPEgress(cfg); err != nil {
		return nil, err
	}
	if err := validateForwardGuard(cfg); err != nil {
		return nil, err
	}
	if err := validateAntispam(cfg); err != nil {
		return nil, err
	}
	if err := validateHTTPASNCrawl(cfg); err != nil {
		return nil, err
	}
	if err := validateFirewallConfig(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// trustedProxyList reads a trusted_proxies sequence with each null entry kept
// as "". Anything else is left to the typed decode, which reports it.
func trustedProxyList(node yaml.Node) ([]string, bool) {
	var items []*string
	if yamlResolvedTag(&node) != "!!seq" || node.Decode(&items) != nil {
		return nil, false
	}
	out := make([]string, len(items))
	for i, item := range items {
		if item != nil {
			out[i] = *item
		}
	}
	return out, true
}

func defaultPresenceFromYAML(data []byte) (defaultPresence, error) {
	var presence defaultPresence
	if len(bytes.TrimSpace(data)) == 0 {
		return presence, nil
	}

	var raw struct {
		Thresholds      map[string]yaml.Node `yaml:"thresholds"`
		EmailProtection struct {
			ForwardGuard map[string]yaml.Node `yaml:"forward_guard"`
			PHPRelay     map[string]yaml.Node `yaml:"php_relay"`
			Antispam     map[string]yaml.Node `yaml:"antispam"`
		} `yaml:"email_protection"`
		Alerts struct {
			BlockDigest map[string]yaml.Node `yaml:"block_digest"`
		} `yaml:"alerts"`
		Retention     map[string]yaml.Node `yaml:"retention"`
		Backup        map[string]yaml.Node `yaml:"backup"`
		Integrity     map[string]yaml.Node `yaml:"integrity"`
		Suppressions  map[string]yaml.Node `yaml:"suppressions"`
		AutoResponse  map[string]yaml.Node `yaml:"auto_response"`
		Firewall      map[string]yaml.Node `yaml:"firewall"`
		BackdoorPorts yaml.Node            `yaml:"backdoor_ports"`
		WebServer     map[string]yaml.Node `yaml:"web_server"`
		Challenge     map[string]yaml.Node `yaml:"challenge"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return presence, err
	}
	// yaml.v3 drops null sequence entries when decoding []string. Keep them
	// as "" so Validate reports them instead of losing them silently.
	if node, ok := raw.WebServer["trusted_proxies"]; ok {
		presence.webServerProxies, presence.webServerProxiesRead = trustedProxyList(node)
	}
	if node, ok := raw.Challenge["trusted_proxies"]; ok {
		presence.challengeProxies, presence.challengeProxiesRead = trustedProxyList(node)
	}
	if raw.Firewall != nil {
		presence.firewall = make(map[string]bool, len(raw.Firewall))
		for key, node := range raw.Firewall {
			// A null node means "no value", which is what an absent key means,
			// so it must not count as present. The distinction matters for
			// every field whose zero value is a real setting: `x: null` has to
			// keep the shipped default while `x: 0` (or `[]`, or `false`)
			// stays the operator's explicit choice.
			presence.firewall[key] = !yamlNodeIsNull(&node)
		}
	}
	presence.backdoorPorts = raw.BackdoorPorts.Kind != 0 && !yamlNodeIsNull(&raw.BackdoorPorts)
	_, presence.integrityImmutable = raw.Integrity["immutable"]
	_, presence.suppressWebmail = raw.Suppressions["suppress_webmail_alerts"]
	if node, ok := raw.AutoResponse["block_expiry"]; ok && !yamlNodeIsNull(&node) {
		presence.autoResponse.blockExpiry = true
	}
	if node, ok := raw.AutoResponse["netblock_threshold"]; ok && !yamlNodeIsNull(&node) {
		presence.autoResponse.netBlockThreshold = true
	}
	if node, ok := raw.AutoResponse["netblock_window"]; ok && !yamlNodeIsNull(&node) {
		presence.autoResponse.netBlockWindow = true
	}
	if node, ok := raw.AutoResponse["permblock_count"]; ok && !yamlNodeIsNull(&node) {
		presence.autoResponse.permBlockCount = true
	}
	if node, ok := raw.AutoResponse["permblock_interval"]; ok && !yamlNodeIsNull(&node) {
		presence.autoResponse.permBlockInterval = true
	}
	_, presence.smtpProbeThreshold = raw.Thresholds["smtp_probe_threshold"]
	if node, ok := raw.Thresholds["smtp_bruteforce_slow_threshold"]; ok && !yamlNodeIsNull(&node) {
		presence.smtpBruteSlowThreshold = true
	}
	if node, ok := raw.Thresholds["mail_bruteforce_slow_threshold"]; ok && !yamlNodeIsNull(&node) {
		presence.mailBruteSlowThreshold = true
	}
	if node, ok := raw.Thresholds["mail_spray_breadth_mailboxes"]; ok && !yamlNodeIsNull(&node) {
		presence.mailSprayBreadth = true
	}
	if node, ok := raw.Thresholds["mail_spray_missing_networks"]; ok && !yamlNodeIsNull(&node) {
		presence.mailSprayMissingNetworks = true
	}
	_, presence.thresholdsRollingCoverage = raw.Thresholds["rolling_coverage"]
	_, presence.thresholdsDropperDetection = raw.Thresholds["dropper_detection"]
	_, presence.httpASNCrawlMinIPs = raw.Thresholds["http_asn_crawl_min_ips"]
	_, presence.httpASNCrawlReverseProxy = raw.Thresholds["http_asn_crawl_reverse_proxy_asns"]
	_, presence.xmlrpcThreshold = raw.Thresholds["xmlrpc_threshold"]
	_, presence.phpRelay.fanoutDistinctRecipients = raw.EmailProtection.PHPRelay["fanout_distinct_recipients"]
	// yaml.v3 truncates fractions into ints, including zero sentinels, so
	// reject non-integer recipient settings before the typed decode.
	for _, key := range []string{"ip_recipient_spread", "ip_recipient_window_hours"} {
		if node, ok := raw.EmailProtection.PHPRelay[key]; ok && !yamlNodeIsNull(&node) && yamlResolvedTag(&node) != "!!int" {
			return presence, fmt.Errorf("email_protection.php_relay.%s must be a whole number", key)
		}
	}
	if node, ok := raw.EmailProtection.PHPRelay["ip_recipient_spread"]; ok && !yamlNodeIsNull(&node) {
		presence.phpRelay.ipRecipientSpread = true
	}
	if node, ok := raw.Alerts.BlockDigest["min_block"]; ok && node.Tag != "!!null" {
		presence.blockDigestMinBlock = true
	}
	if node, ok := raw.Retention["compact_min_size_mb"]; ok && node.Tag != "!!null" {
		presence.retention.compactMinSizeMB = true
	}
	if node, ok := raw.Backup["retention_days"]; ok && !yamlNodeIsNull(&node) {
		presence.backupRetentionDays = true
	}

	fg := raw.EmailProtection.ForwardGuard
	_, presence.forwardGuard.dryRun = fg["dry_run"]
	_, presence.forwardGuard.retention = fg["quarantine_retention_days"]
	if node, ok := fg["hold_signals"]; ok {
		var sig map[string]yaml.Node
		if err := node.Decode(&sig); err != nil {
			return presence, err
		}
		_, presence.forwardGuard.bounceBackscatter = sig["bounce_backscatter"]
		_, presence.forwardGuard.spamFlagged = sig["spam_flagged"]
		_, presence.forwardGuard.malware = sig["malware"]
		_, presence.forwardGuard.badSenderIP = sig["bad_sender_ip"]
		_, presence.forwardGuard.authFail = sig["auth_fail"]
	}

	as := raw.EmailProtection.Antispam
	set := func(fields map[string]yaml.Node, key string) bool {
		node, ok := fields[key]
		return ok && !yamlNodeIsNull(&node)
	}
	// yaml.v3 truncates 6.5 into an int field without an error, so a score
	// must be checked as a YAML integer before decoding.
	for _, key := range []string{"reject_score", "tag_score"} {
		if node, ok := as[key]; ok && !yamlNodeIsNull(&node) && yamlResolvedTag(&node) != "!!int" {
			return presence, fmt.Errorf("email_protection.antispam.%s must be a whole number", key)
		}
	}
	// yaml.v3 also converts non-string scalars into strings. Reject these
	// before decoding even when socket range checks are disabled.
	if node, ok := as["rspamd_socket"]; ok && !yamlNodeIsNull(&node) && yamlResolvedTag(&node) != "!!str" {
		return presence, fmt.Errorf("email_protection.antispam.rspamd_socket must be a string")
	}
	if node, ok := as["feeds"]; ok {
		if err := validateAntispamFeedTypes(node); err != nil {
			return presence, err
		}
	}
	var learning map[string]yaml.Node
	if node, ok := as["learning"]; ok && !yamlNodeIsNull(&node) {
		var err error
		if learning, err = antispamLearningFields(node); err != nil {
			return presence, err
		}
	}
	if node, ok := as["exempt"]; ok && !yamlNodeIsNull(&node) {
		if err := validateStringList(node, "email_protection.antispam.exempt"); err != nil {
			return presence, err
		}
	}
	presence.antispam = antispamPresence{
		dryRun:      set(as, "dry_run"),
		socket:      set(as, "rspamd_socket"),
		rejectScore: set(as, "reject_score"),
		tagScore:    set(as, "tag_score"),
		reporter:    set(learning, "reporter"),
	}
	return presence, nil
}

func yamlNodeIsNull(node *yaml.Node) bool {
	return yamlResolvedTag(node) == "!!null"
}

// yamlResolvedTag follows aliases and returns the tag of the node they end at,
// or "" for a cycle or an unresolved alias.
func yamlResolvedTag(node *yaml.Node) string {
	seen := make(map[*yaml.Node]struct{})
	for node != nil && node.Kind == yaml.AliasNode {
		if _, ok := seen[node]; ok {
			return ""
		}
		seen[node] = struct{}{}
		node = node.Alias
	}
	if node == nil {
		return ""
	}
	return node.Tag
}

// applyForwardGuardDefaults fills unset forward-guard fields. dry_run and every
// hold signal default on; an explicit false (tracked via presence) is kept.
func applyForwardGuardDefaults(fg *ForwardGuardConfig, p forwardGuardPresence) {
	if !p.dryRun {
		fg.DryRun = true
	}
	if !p.bounceBackscatter {
		fg.HoldSignals.BounceBackscatter = true
	}
	if !p.spamFlagged {
		fg.HoldSignals.SpamFlagged = true
	}
	if !p.malware {
		fg.HoldSignals.Malware = true
	}
	if !p.badSenderIP {
		fg.HoldSignals.BadSenderIP = true
	}
	if !p.authFail {
		fg.HoldSignals.AuthFail = true
	}
	if !p.retention {
		fg.QuarantineRetentionDays = 14
	}
}

var ftpServerInstalled = platform.FTPServerInstalled

// applyFirewallFieldDefaults fills absent firewall: keys from DefaultConfig.
// The whole-pointer default used to be all-or-nothing: any partial firewall
// block ("enabled: true" alone) lost every unlisted default and produced a
// DROP-policy chain with empty accept lists - an instant lockout. Presence
// tracking keeps operator-explicit values, including empty lists, zeros,
// and false. Fields whose default is the zero value need no entry here.
func applyFirewallFieldDefaults(fc *firewall.FirewallConfig, present map[string]bool) {
	def := firewall.DefaultConfig()
	// The default passive range opens 16k public ports for an FTP server to
	// use. Without one it stays closed unless the operator sets either end.
	if !present["passive_ftp_start"] && !present["passive_ftp_end"] && !ftpServerInstalled() {
		def.PassiveFTPStart, def.PassiveFTPEnd = 0, 0
	}
	if !present["tcp_in"] {
		fc.TCPIn = def.TCPIn
	}
	if !present["tcp_out"] {
		fc.TCPOut = def.TCPOut
	}
	if !present["udp_in"] {
		fc.UDPIn = def.UDPIn
	}
	if !present["udp_out"] {
		fc.UDPOut = def.UDPOut
	}
	if !present["restricted_tcp"] {
		fc.RestrictedTCP = def.RestrictedTCP
	}
	if !present["passive_ftp_start"] {
		fc.PassiveFTPStart = def.PassiveFTPStart
	}
	if !present["passive_ftp_end"] {
		fc.PassiveFTPEnd = def.PassiveFTPEnd
	}
	if !present["conn_rate_limit"] {
		fc.ConnRateLimit = def.ConnRateLimit
	}
	if !present["syn_flood_protection"] {
		fc.SYNFloodProtection = def.SYNFloodProtection
	}
	if !present["conn_limit"] {
		fc.ConnLimit = def.ConnLimit
	}
	if !present["drop_ipv4_options"] {
		fc.DropIPv4Options = def.DropIPv4Options
	}
	if !present["block_forwarded"] {
		fc.BlockForwarded = def.BlockForwarded
	}
	if !present["port_flood"] {
		fc.PortFlood = def.PortFlood
	}
	if !present["udp_flood"] {
		fc.UDPFlood = def.UDPFlood
	}
	if !present["udp_flood_rate"] {
		fc.UDPFloodRate = def.UDPFloodRate
	}
	if !present["udp_flood_burst"] {
		fc.UDPFloodBurst = def.UDPFloodBurst
	}
	if !present["drop_nolog"] {
		fc.DropNoLog = def.DropNoLog
	}
	if !present["deny_ip_limit"] {
		fc.DenyIPLimit = def.DenyIPLimit
	}
	if !present["deny_temp_ip_limit"] {
		fc.DenyTempIPLimit = def.DenyTempIPLimit
	}
	// Every reader already treats a negative limit as 0, and earlier
	// releases accepted one, so it loads as 0 with a warning.
	if fc.DenyTempIPLimit < 0 {
		fc.DenyTempIPLimit, fc.DenyTempIPLimitNegative = 0, true
	}
	if !present["smtp_allow_users"] {
		fc.SMTPAllowUsers = def.SMTPAllowUsers
	}
	if !present["smtp_ports"] {
		fc.SMTPPorts = def.SMTPPorts
	}
	if !present["log_dropped"] {
		fc.LogDropped = def.LogDropped
	}
	if !present["log_rate"] {
		fc.LogRate = def.LogRate
	}
}

// applyAntispamDefaults fills omitted or null antispam fields. dry_run defaults
// on and the learning reporter to domain; an explicit false, empty socket,
// empty reporter or zero score is kept for validation. Exemptions are lowered
// to their canonical case before validation.
func applyAntispamDefaults(as *AntispamConfig, p antispamPresence) {
	for i, e := range as.Exempt {
		as.Exempt[i] = strings.ToLower(e)
	}
	if !p.dryRun {
		as.DryRun = true
	}
	if !p.socket {
		as.RspamdSocket = antispam.DefaultSocket
	}
	if !p.rejectScore {
		as.RejectScore = antispam.DefaultRejectScore
	}
	if !p.tagScore {
		as.TagScore = antispam.DefaultTagScore
	}
	if !p.reporter {
		as.Learning.Reporter = antispam.ReporterDomain
	}
}

// validateAntispam checks the values CSM renders into Exim and rspamd. A
// disabled block is not range-checked, so dormant values never stop an
// operator from turning filtering off; YAML type errors still fail the load.
func validateAntispam(cfg *Config) error {
	as := cfg.EmailProtection.Antispam
	// Checked even when antispam is off: learning has nothing to run on.
	if as.Learning.Enabled && !as.Enabled {
		return errors.New("email_protection.antispam.learning.enabled requires email_protection.antispam.enabled")
	}
	if !as.Enabled {
		return nil
	}
	if err := antispam.ValidateSocket(as.RspamdSocket); err != nil {
		return fmt.Errorf("email_protection.antispam: %w", err)
	}
	if err := antispam.ValidateScores(as.RejectScore, as.TagScore); err != nil {
		return fmt.Errorf("email_protection.antispam: %w", err)
	}
	if err := antispam.ValidateFeeds(as.Feeds.Enabled, as.Feeds.SpamhausDQSKeyFile); err != nil {
		return fmt.Errorf("email_protection.antispam.feeds: %w", err)
	}
	if err := antispam.ValidateExempt(as.Exempt); err != nil {
		return fmt.Errorf("email_protection.antispam.exempt: %w", err)
	}
	// Like antispam itself, a disabled learning block is not range-checked.
	if !as.Learning.Enabled {
		return nil
	}
	if as.Learning.Reporter != antispam.ReporterDomain && as.Learning.Reporter != antispam.ReporterMailbox {
		return errors.New("email_protection.antispam.learning.reporter must be domain or mailbox")
	}
	if as.Learning.RedisSocket != "" {
		if err := antispam.ValidateLearningRedisSocket(as.Learning.RedisSocket); err != nil {
			return fmt.Errorf("email_protection.antispam.learning: %w", err)
		}
	}
	return nil
}

// validateForwardGuard rejects nonsensical or unsafe forward-guard configs. The
// guard only matters when enabled, so an off guard never fails validation.
func validateForwardGuard(cfg *Config) error {
	fg := cfg.EmailProtection.ForwardGuard
	if !fg.Enabled {
		return nil
	}
	if fg.QuarantineRetentionDays <= 0 {
		return fmt.Errorf("email_protection.forward_guard.quarantine_retention_days must be > 0 when enabled")
	}
	// Enforce mode requires a signal exim can actually evaluate at routing time.
	// malware/auth_fail are accounted in dry-run but not yet enforceable, so
	// enforcing with only those on would silently hold nothing.
	if !fg.DryRun && !fg.HoldSignals.BounceBackscatter && !fg.HoldSignals.BadSenderIP && !fg.HoldSignals.SpamFlagged {
		return fmt.Errorf("email_protection.forward_guard: enforce mode (dry_run:false) requires bounce_backscatter, bad_sender_ip or spam_flagged enabled; malware/auth_fail are dry-run only")
	}
	return nil
}

func validateReputation(cfg *Config) error {
	up := cfg.Reputation.Upstream
	if up.CacheTTLMin != 0 && (up.CacheTTLMin < 1 || up.CacheTTLMin > 1440) {
		return fmt.Errorf("reputation.upstream.cache_ttl_min must be between 1 and 1440")
	}
	if up.TimeoutSec != 0 && (up.TimeoutSec < 1 || up.TimeoutSec > 60) {
		return fmt.Errorf("reputation.upstream.timeout_sec must be between 1 and 60")
	}
	if !up.Enabled {
		return nil
	}
	if strings.TrimSpace(up.URL) == "" {
		return fmt.Errorf("reputation.upstream.enabled=true but url is empty")
	}
	parsed, err := url.Parse(up.URL)
	if err != nil {
		return fmt.Errorf("reputation.upstream.url: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("reputation.upstream.url must use http or https")
	}
	if parsed.Host == "" {
		return fmt.Errorf("reputation.upstream.url must include host")
	}
	if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		return fmt.Errorf("reputation.upstream.url must use https for non-loopback hosts (bearer token would otherwise leak in plaintext)")
	}
	return nil
}

// isLoopbackHost keeps plain HTTP limited to same-host panel deployments.
func isLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

func validateVerdictCallbackField(cfg *Config, opts LoadOptions) (string, error) {
	vc := cfg.AutoResponse.VerdictCallback
	if vc.TimeoutSec != 0 && (vc.TimeoutSec < 1 || vc.TimeoutSec > 30) {
		return "auto_response.verdict_callback.timeout_sec", fmt.Errorf("auto_response.verdict_callback.timeout_sec must be between 1 and 30")
	}
	if !vc.Enabled {
		return "", nil
	}
	rawURL := strings.TrimSpace(vc.URL)
	if rawURL == "" {
		return "auto_response.verdict_callback.url", fmt.Errorf("auto_response.verdict_callback.enabled=true but url is empty")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "auto_response.verdict_callback.url", fmt.Errorf("auto_response.verdict_callback.url: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "auto_response.verdict_callback.url", fmt.Errorf("auto_response.verdict_callback.url must use http or https")
	}
	if parsed.Host == "" {
		return "auto_response.verdict_callback.url", fmt.Errorf("auto_response.verdict_callback.url must include host")
	}
	if err := validateVerdictCallbackSecret(verdictCallbackForValidation{
		HMACSecret:    vc.HMACSecret,
		HMACSecretEnv: vc.HMACSecretEnv,
		AllowUnsigned: vc.AllowUnsigned,
		AllowUnsetEnv: opts.AllowUnsetSecretEnv,
	}); err != nil {
		return verdictCallbackSecretField(vc.HMACSecretEnv), err
	}
	return "", nil
}

// validateVerdictCallbackSecret enforces fail-closed posture on the
// outbound HMAC: when the callback is enabled, either hmac_secret or the
// hmac_secret_env-named env var must resolve to a non-empty value, OR
// the operator must explicitly set allow_unsigned: true to acknowledge
// that requests and responses will run without integrity protection.
//
// Without this check a misconfigured deployment (env var typoed, secret
// not yet rotated in) silently emits unsigned POSTs while the daemon
// keeps reporting healthy, and any on-path actor can forge or replay
// block decisions.
func validateVerdictCallbackSecret(vc verdictCallbackForValidation) error {
	if vc.AllowUnsigned {
		return nil
	}
	if strings.TrimSpace(vc.HMACSecret) != "" {
		return nil
	}
	if vc.HMACSecretEnv != "" {
		if vc.AllowUnsetEnv || strings.TrimSpace(os.Getenv(vc.HMACSecretEnv)) != "" {
			return nil
		}
		return fmt.Errorf("auto_response.verdict_callback.enabled=true but env var %q is empty or unset; set the secret, or opt in with allow_unsigned: true", vc.HMACSecretEnv)
	}
	return fmt.Errorf("auto_response.verdict_callback.enabled=true requires hmac_secret or hmac_secret_env (or allow_unsigned: true to acknowledge unsigned requests and responses)")
}

// verdictCallbackForValidation isolates the fields validateVerdictCallbackSecret
// needs without re-spelling the anonymous struct literal in config.go.
type verdictCallbackForValidation struct {
	HMACSecret    string
	HMACSecretEnv string
	AllowUnsigned bool
	AllowUnsetEnv bool
}

func verdictCallbackSecretField(hmacSecretEnv string) string {
	if hmacSecretEnv != "" {
		return "auto_response.verdict_callback.hmac_secret_env"
	}
	return "auto_response.verdict_callback.hmac_secret"
}

func validateDirectSMTPEgress(cfg *Config) error {
	d := cfg.Detection.DirectSMTPEgress
	switch strings.ToLower(strings.TrimSpace(d.Backend)) {
	case "", "auto", "bpf", "legacy", "none":
	default:
		return fmt.Errorf("detection.direct_smtp_egress.backend must be auto, bpf, legacy, or none")
	}
	for i, p := range d.Ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("detection.direct_smtp_egress.ports[%d] must be between 1 and 65535", i)
		}
	}
	return nil
}

func validateBPFEnforcement(cfg *Config) error {
	if !cfg.BPFEnforcement.Enabled {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Detection.ConnectionTrackerBackend)) {
	case "", "auto", "bpf":
	case "legacy", "none":
		return fmt.Errorf("bpf_enforcement.enabled=true requires detection.connection_tracker_backend=auto or bpf")
	default:
		return fmt.Errorf("detection.connection_tracker_backend must be auto, bpf, legacy, or none")
	}
	gates := 0
	if cfg.BPFEnforcement.DirectSMTPEgress {
		if !cfg.Detection.DirectSMTPEgress.Enabled {
			return fmt.Errorf("bpf_enforcement.direct_smtp_egress requires detection.direct_smtp_egress.enabled=true")
		}
		switch strings.ToLower(strings.TrimSpace(cfg.Detection.DirectSMTPEgress.Backend)) {
		case "", "auto", "bpf":
		case "legacy", "none":
			return fmt.Errorf("bpf_enforcement.direct_smtp_egress requires detection.direct_smtp_egress.backend=auto or bpf")
		default:
			return fmt.Errorf("detection.direct_smtp_egress.backend must be auto, bpf, legacy, or none")
		}
		gates++
	}
	if gates == 0 {
		return fmt.Errorf("bpf_enforcement.enabled=true requires at least one feature gate (direct_smtp_egress)")
	}
	return nil
}

func validateWebUITokens(cfg *Config) error {
	if _, _, err := cfg.BrowserSessionDurations(); err != nil {
		return err
	}
	seenNames := make(map[string]struct{}, len(cfg.WebUI.Tokens))
	seenTokens := make(map[string]struct{}, len(cfg.WebUI.Tokens))
	for i, tok := range cfg.WebUI.Tokens {
		name := strings.TrimSpace(tok.Name)
		if name == "" {
			return fmt.Errorf("webui.tokens[%d]: empty name", i)
		}
		if tok.Scope != "admin" && tok.Scope != "read" && tok.Scope != "unban" {
			return fmt.Errorf("webui.tokens[%d]: unknown scope %q (use admin, read or unban)", i, tok.Scope)
		}
		for j, src := range tok.AllowedIPs {
			if _, err := parseTokenSource(src); err != nil {
				return fmt.Errorf("webui.tokens[%d].allowed_ips[%d]: %q is not an IP address or CIDR", i, j, src)
			}
		}
		if tok.Token == "" {
			return fmt.Errorf("webui.tokens[%d]: empty token", i)
		}
		if _, ok := seenNames[name]; ok {
			return fmt.Errorf("webui.tokens[%d]: duplicate name %q", i, tok.Name)
		}
		seenNames[name] = struct{}{}
		if _, ok := seenTokens[tok.Token]; ok {
			return fmt.Errorf("webui.tokens[%d]: duplicate token", i)
		}
		seenTokens[tok.Token] = struct{}{}
	}
	return nil
}

func validateMailLogsField(cfg *Config) (string, error) {
	switch cfg.MailLogs.Source {
	case "", "auto", "file", "journal":
	default:
		return "mail_logs.source", fmt.Errorf("mail_logs.source: must be auto, file, or journal (got %q)", cfg.MailLogs.Source)
	}
	for i, unit := range cfg.MailLogs.Units {
		if strings.TrimSpace(unit) == "" {
			return "mail_logs.units", fmt.Errorf("mail_logs.units[%d]: empty unit", i)
		}
	}
	return "", nil
}

func validateStalwartField(cfg *Config) (string, error) {
	for i, entry := range cfg.Stalwart.Ports {
		if _, err := stalwartlog.ParsePorts([]string{entry}); err != nil {
			field := fmt.Sprintf("stalwart.ports[%d]", i)
			return field, fmt.Errorf("%s: %w", field, err)
		}
	}
	if raw := cfg.Stalwart.APIURL; raw != "" {
		const field = "stalwart.api_url"
		if err := stalwartapi.ValidateURL(raw); err != nil {
			return field, fmt.Errorf("%s: %w", field, err)
		}
	}
	if p := cfg.Stalwart.APIKeyFile; p != "" && (!filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/") {
		const field = "stalwart.api_key_file"
		return field, fmt.Errorf("%s: %q must be a clean absolute file path", field, p)
	}
	return "", nil
}

func validateMailLogs(cfg *Config) error {
	_, err := validateMailLogsField(cfg)
	return err
}

func validateMailBruteAccountKeyField(cfg *Config) (string, error) {
	key := cfg.Thresholds.MailBruteAccountKey
	switch {
	case key == "", key == "builtin:dovecot-user", key == "builtin:postfix-sasl":
		// ok
	case strings.HasPrefix(key, "regex:"):
		re, err := regexp.Compile(strings.TrimPrefix(key, "regex:"))
		if err != nil {
			return "thresholds.mail_brute_account_key", fmt.Errorf("mail_brute_account_key: invalid regex: %w", err)
		}
		if re.NumSubexp() < 1 {
			return "thresholds.mail_brute_account_key", fmt.Errorf("mail_brute_account_key: regex must contain at least one capture group")
		}
	default:
		return "thresholds.mail_brute_account_key", fmt.Errorf("mail_brute_account_key: %q must be builtin:* or regex:*", key)
	}
	return "", nil
}

func validateMailBruteAccountKey(cfg *Config) error {
	_, err := validateMailBruteAccountKeyField(cfg)
	return err
}

// validateHTTPASNCrawl checks http_asn_crawl thresholds and auto-response for
// values that would make the detector mis-behave at runtime. Called from
// LoadBytes after defaults are applied, so percent fields are already 1..100
// unless the operator explicitly set them to out-of-range values.
func validateHTTPASNCrawl(cfg *Config) error {
	th := cfg.Thresholds

	// Integer fields that must not be negative.
	negChecks := []struct {
		name string
		val  int
	}{
		{"thresholds.http_asn_crawl_window_min", th.HTTPASNCrawlWindowMin},
		{"thresholds.http_asn_crawl_min_ips", th.HTTPASNCrawlMinIPs},
		{"thresholds.http_asn_crawl_min_expensive", th.HTTPASNCrawlMinExpensive},
		{"thresholds.http_asn_crawl_high_volume_mult", th.HTTPASNCrawlHighVolumeMult},
		{"thresholds.http_asn_crawl_saturation", th.HTTPASNCrawlSaturation},
		{"thresholds.http_asn_crawl_max_prefix", th.HTTPASNCrawlMaxPrefix},
		{"thresholds.http_asn_crawl_max_tracked_ips", th.HTTPASNCrawlMaxTrackedIPs},
	}
	for _, c := range negChecks {
		if c.val < 0 {
			return fmt.Errorf("%s must not be negative (got %d)", c.name, c.val)
		}
	}

	// Percent fields: after defaults are applied these are always >= 1.
	// An operator-supplied value outside 1..100 is rejected.
	pctChecks := []struct {
		name string
		val  int
	}{
		{"thresholds.http_asn_crawl_min_share_pct", th.HTTPASNCrawlMinSharePct},
		{"thresholds.http_asn_crawl_high_amp_pct", th.HTTPASNCrawlHighAmpPct},
		{"thresholds.http_asn_crawl_16_pref_pct", th.HTTPASNCrawl16PrefPct},
	}
	for _, c := range pctChecks {
		if c.val < 1 || c.val > 100 {
			return fmt.Errorf("%s must be in 1..100 (got %d)", c.name, c.val)
		}
	}
	if th.HTTPASNCrawlMinIPs > 0 && th.HTTPASNCrawlMaxTrackedIPs < th.HTTPASNCrawlMinIPs {
		return fmt.Errorf("thresholds.http_asn_crawl_max_tracked_ips must be >= thresholds.http_asn_crawl_min_ips when http_asn_crawl is enabled")
	}

	// Every ASN in both lists must be in 1..4294967295.
	asnLists := []struct {
		name string
		list []uint
	}{
		{"thresholds.http_asn_crawl_allowlist_asns", th.HTTPASNCrawlAllowlistASNs},
		{"thresholds.http_asn_crawl_reverse_proxy_asns", th.HTTPASNCrawlReverseProxyASNs},
	}
	for _, al := range asnLists {
		for _, asn := range al.list {
			if asn < 1 || asn > 4294967295 {
				return fmt.Errorf("%s contains invalid ASN %d (must be 1..4294967295)", al.name, asn)
			}
		}
	}

	// Tempban must be a positive duration.
	if tb := cfg.AutoResponse.HTTPASNCrawlTempban; tb != "" {
		d, err := time.ParseDuration(tb)
		if err != nil {
			return fmt.Errorf("auto_response.http_asn_crawl_tempban: unparseable duration %q: %w", tb, err)
		}
		if d <= 0 {
			return fmt.Errorf("auto_response.http_asn_crawl_tempban: duration must be positive (got %q)", tb)
		}
	}

	return nil
}

func Load(path string) (*Config, error) {
	// #nosec G304 -- path is operator-supplied config file (CLI flag / env).
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("reading config %s: %w", path, err)
	}
	defer f.Close()
	data, err := readConfigBytesLimited(f)
	if errors.Is(err, errConfigTooLarge) {
		return nil, fmt.Errorf("config %s exceeds %d byte cap", path, MaxConfigBytes)
	}
	if err != nil {
		return nil, fmt.Errorf("reading config %s: %w", path, err)
	}
	cfg, err := LoadBytes(data)
	if err != nil {
		return nil, err
	}
	cfg.ConfigFile = path
	return cfg, nil
}

// LoadWithDir loads the main config file and then merges every YAML fragment
// from confDir on top in lexicographic order. A missing confDir is not an
// error. Unknown fields in fragments are rejected (KnownFields=true).
func LoadWithDir(path, confDir string) (*Config, error) {
	return LoadWithDirOptions(path, confDir, LoadOptions{})
}

// LoadWithDirOptions is LoadWithDir with the validation adjusted by opts.
func LoadWithDirOptions(path, confDir string, opts LoadOptions) (*Config, error) {
	// #nosec G304 -- path is operator-supplied (CLI flag).
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("reading config %s: %w", path, err)
	}
	defer f.Close()
	mainData, err := readConfigBytesLimited(f)
	if errors.Is(err, errConfigTooLarge) {
		return nil, fmt.Errorf("config %s exceeds %d byte cap", path, MaxConfigBytes)
	}
	if err != nil {
		return nil, fmt.Errorf("reading config %s: %w", path, err)
	}
	cfg, err := loadBytesWithDir(mainData, confDir, path, opts)
	if err != nil {
		return nil, err
	}
	cfg.ConfigFile = path
	cfg.ConfigDir = confDir
	return cfg, nil
}

// LoadBytesWithDir decodes an in-memory main config after merging the current
// confDir fragments on top. It is used to validate an edited main file before
// that file is committed to disk. ConfigFile is left empty.
func LoadBytesWithDir(data []byte, confDir string) (*Config, error) {
	mergedBytes, err := MergeBytesWithDir(data, confDir)
	if err != nil {
		return nil, err
	}
	cfg, err := LoadBytes(mergedBytes)
	if err != nil {
		return nil, err
	}
	cfg.ConfigDir = confDir
	return cfg, nil
}

// MergeBytesWithDir merges an in-memory main config with the current confDir
// fragments and returns YAML that still preserves whether fields were omitted.
func MergeBytesWithDir(data []byte, confDir string) ([]byte, error) {
	if len(data) > MaxConfigBytes {
		return nil, fmt.Errorf("parsing config: input size %d exceeds %d byte cap", len(data), MaxConfigBytes)
	}
	return mergeBytesWithDir(data, confDir, "config input")
}

func loadBytesWithDir(mainData []byte, confDir, source string, opts LoadOptions) (*Config, error) {
	mergedBytes, err := mergeBytesWithDir(mainData, confDir, source)
	if err != nil {
		return nil, err
	}
	return LoadBytesWithOptions(mergedBytes, opts)
}

func mergeBytesWithDir(mainData []byte, confDir, source string) ([]byte, error) {
	var merged yaml.Node
	if unmarshalErr := yaml.Unmarshal(mainData, &merged); unmarshalErr != nil {
		return nil, fmt.Errorf("parsing %s: %w", source, unmarshalErr)
	}
	normalized, err := normalizeYAMLForMerge(&merged)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", source, err)
	}
	merged = *normalized

	frags, err := loadConfDirFragments(confDir)
	if err != nil {
		return nil, err
	}
	for _, frag := range frags {
		DeepMergeTracked(&merged, frag.node, func(keyPath, oldVal, newVal string) {
			fmt.Fprintf(os.Stderr, "confd: %s overrides %s: %q -> %q\n",
				frag.path,
				keyPath,
				redactConfigScalarForLog(keyPath, oldVal),
				redactConfigScalarForLog(keyPath, newVal),
			)
		})
	}

	mergedBytes, err := yaml.Marshal(&merged)
	if err != nil {
		return nil, fmt.Errorf("marshaling merged config: %w", err)
	}
	return mergedBytes, nil
}

func Save(cfg *Config) error {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}
	path, err := saveTargetPath(cfg.ConfigFile)
	if err != nil {
		return err
	}
	// csm.yaml is the daemon's only config: a truncate-in-place write torn
	// by a crash would block the next daemon start with a parse error.
	return atomicio.AtomicWrite(path, 0600, data)
}

func saveTargetPath(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return path, nil
		}
		return "", fmt.Errorf("checking config path: %w", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return path, nil
	}
	// FHS migration leaves the legacy config path as a symlink to the
	// main config. Save must update the target instead of replacing the link.
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolving config symlink: %w", err)
	}
	return resolved, nil
}
