package config

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/language"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/antispam"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/safepath"
	"github.com/pidginhost/csm/internal/sshdconf"
)

// ValidationResult represents a single validation finding.
type ValidationResult struct {
	Level   string // "error", "warn", "ok"
	Field   string // dotted path matching YAML keys
	Message string
}

// String implements the Stringer interface for nice printing.
func (v ValidationResult) String() string {
	return fmt.Sprintf("[%s] %s: %s", strings.ToUpper(v.Level), v.Field, v.Message)
}

// ValidateDaemonStartup lets monitoring start with a bad optional backup plan.
// Explicit validation and reload still reject the plan.
func ValidateDaemonStartup(cfg *Config) []ValidationResult {
	results := Validate(cfg)
	for i, r := range results {
		if r.Field == "backup" && r.Level == "error" {
			results[i].Level = "warn"
			results[i].Message = "scheduled backups paused: " + r.Message
		}
	}
	return results
}

// Validate checks the config for errors, warnings, and emits OK for valid sections.
func Validate(cfg *Config) []ValidationResult {
	var results []ValidationResult
	for index, pattern := range cfg.AccountRoots {
		if err := platform.ValidateAccountRootPattern(pattern); err != nil {
			results = append(results, ValidationResult{"error", fmt.Sprintf("account_roots[%d]", index), err.Error()})
		}
	}

	results = append(results, phpShieldExemptAccountResults(cfg, "warn")...)
	results = append(results, infraIPEntryResults("warn", "infra_ips", cfg.InfraIPs)...)
	if cfg.Firewall != nil {
		results = append(results, infraIPEntryResults("warn", "firewall.infra_ips", cfg.Firewall.InfraIPs)...)
	}

	// A warning only: exempt is not on the Settings page, so an error would
	// block every other edit there and stop a running daemon's restart.
	if as := cfg.EmailProtection.Antispam; as.Enabled && !antispam.ListsFit(as.Exempt, antispam.ParseInfraNets(cfg.InfraIPs)) {
		results = append(results, ValidationResult{"warn", "email_protection.antispam.exempt", "exempt and infra_ips together are too long, so a Postfix host cannot apply antispam settings; list domains instead of mailboxes"})
	}

	if cfg.ObserveMode() {
		results = append(results, ValidationResult{"ok", "mode", "observe (CSM does not change host state on this host)"})
	} else {
		results = append(results, ValidationResult{"ok", "mode", ModeEnforce})
	}

	// --- Hostname ---
	if cfg.Hostname == "" || cfg.Hostname == "SET_HOSTNAME_HERE" {
		results = append(results, ValidationResult{"error", "hostname", "hostname is not set"})
	} else {
		results = append(results, ValidationResult{"ok", "hostname", cfg.Hostname})
	}

	// --- Alerts ---
	if !cfg.Alerts.Email.Enabled && !cfg.Alerts.Webhook.Enabled {
		results = append(results, ValidationResult{"warn", "alerts", "no alert method enabled; findings only appear in the web UI and API"})
	}

	// --- Email alerts ---
	if cfg.Alerts.Email.Enabled {
		if len(cfg.Alerts.Email.To) == 0 {
			results = append(results, ValidationResult{"error", "alerts.email.to", "email alerts enabled but no recipients configured"})
		} else {
			valid := true
			for _, to := range cfg.Alerts.Email.To {
				if to == "SET_EMAIL_HERE" || !strings.Contains(to, "@") {
					results = append(results, ValidationResult{"error", "alerts.email.to", fmt.Sprintf("invalid email recipient: %s", to)})
					valid = false
				}
			}
			if valid {
				results = append(results, ValidationResult{"ok", "alerts.email.to", strings.Join(cfg.Alerts.Email.To, ", ")})
			}
		}

		if cfg.Alerts.Email.From == "" {
			results = append(results, ValidationResult{"error", "alerts.email.from", "email alerts enabled but no from address configured"})
		}

		if cfg.Alerts.Email.SMTP == "" {
			results = append(results, ValidationResult{"error", "alerts.email.smtp", "email alerts enabled but no SMTP server configured"})
		} else if addr := SMTPRelayAddress(cfg.Alerts.Email.SMTP); addr == "" {
			results = append(results, ValidationResult{"warn", "alerts.email.smtp", invalidSMTPRelay})
		} else {
			results = append(results, ValidationResult{"ok", "alerts.email.smtp", addr})
		}
		results = append(results, smtpCAFileResults(cfg, "warn")...)
	}

	// --- Webhook ---
	if cfg.Alerts.Webhook.Enabled {
		if cfg.Alerts.Webhook.URL == "" {
			results = append(results, ValidationResult{"error", "alerts.webhook.url", "webhook alerts enabled but no URL configured"})
		} else {
			results = append(results, ValidationResult{"ok", "alerts.webhook.url", RedactURL(cfg.Alerts.Webhook.URL)})
		}
		switch cfg.Alerts.Webhook.Type {
		case "", "slack", "discord", "generic", "phpanel":
		default:
			results = append(results, ValidationResult{"error", "alerts.webhook.type", fmt.Sprintf("unknown webhook type %q", cfg.Alerts.Webhook.Type)})
		}
		if cfg.Alerts.Webhook.Type == "phpanel" {
			secret := cfg.Alerts.Webhook.HMACSecret
			if cfg.Alerts.Webhook.HMACSecretEnv != "" {
				if v := os.Getenv(cfg.Alerts.Webhook.HMACSecretEnv); v != "" {
					secret = v
				}
			}
			if secret == "" {
				field := "alerts.webhook.hmac_secret"
				if cfg.Alerts.Webhook.HMACSecretEnv != "" {
					field = "alerts.webhook.hmac_secret_env"
				}
				results = append(results, ValidationResult{"error", field, "phpanel webhook enabled but no HMAC secret configured"})
			}
		}
	}

	// --- Heartbeat ---
	if cfg.Alerts.Heartbeat.Enabled {
		if cfg.Alerts.Heartbeat.URL == "" {
			results = append(results, ValidationResult{"error", "alerts.heartbeat.url", "heartbeat enabled but no URL configured"})
		} else {
			results = append(results, ValidationResult{"ok", "alerts.heartbeat.url", RedactURL(cfg.Alerts.Heartbeat.URL)})
		}
	}

	// --- MaxPerHour ---
	if cfg.Alerts.MaxPerHour <= 0 {
		results = append(results, ValidationResult{"error", "alerts.max_per_hour", "max_per_hour must be > 0"})
	}

	// --- WebUI ---
	results = append(results, shortTokenWarnings(cfg)...)
	results = append(results, tokenExpiryWarnings(cfg, time.Now())...)
	for _, origin := range cfg.WebUI.AllowedOrigins {
		if err := validateBrowserOrigin(origin); err != nil {
			results = append(results, ValidationResult{"error", "webui.allowed_origins", fmt.Sprintf("%q: %v", origin, err)})
		}
	}
	if cfg.WebUI.Enabled {
		if err := validateWebUITokens(cfg); err != nil {
			results = append(results, ValidationResult{"error", "webui.tokens", err.Error()})
		}
		tokenCount, adminCount := webUITokenCounts(cfg)
		if tokenCount == 0 {
			results = append(results, ValidationResult{"error", "webui.tokens", "webui enabled but no auth token configured"})
		} else {
			results = append(results, ValidationResult{"ok", "webui", fmt.Sprintf("listening on %s", cfg.WebUI.Listen)})
			if adminCount == 0 {
				results = append(results, ValidationResult{"warn", "webui.tokens", "no admin-scope token configured; browser login and admin API calls are disabled"})
			}
		}
		results = append(results, webUIExposureResults(cfg)...)
	}

	// --- MCP ---
	results = append(results, mcpResults(cfg, time.Now())...)

	// --- Trusted countries ---
	for _, cc := range cfg.Suppressions.TrustedCountries {
		if len(cc) != 2 {
			results = append(results, ValidationResult{"error", "suppressions.trusted_countries", fmt.Sprintf("invalid country code: %q (expected 2-letter ISO code)", cc)})
		}
	}
	// Credentials only authorize a download; they say nothing about whether a
	// database exists. Checking them instead of the database let a wrong key
	// pass validation while no database was ever fetched, so the setting was
	// inert and reported healthy. Check what the daemon actually reads.
	if len(cfg.Suppressions.TrustedCountries) > 0 && (cfg.StatePath == "" || geoip.CountryDatabase(filepath.Join(cfg.StatePath, "geoip"), cfg.GeoIP.Editions) == "") {
		remedy := "Provision that database, or set geoip.account_id and geoip.license_key and run csm update-geoip"
		if cfg.GeoIP.AccountID != "" && cfg.GeoIP.LicenseKey != "" {
			remedy = "Credentials are set but no database has been downloaded; run csm update-geoip and check it reports success"
		}
		results = append(results, ValidationResult{"warn", "suppressions.trusted_countries", "configured but no GeoIP database with countries is installed, so country lookups return nothing and no address is ever treated as trusted. " + remedy})
	}

	// --- Country blocking ---
	if problem, fix := CountryBlockProblem(cfg); problem != "" {
		results = append(results, ValidationResult{"warn", "firewall.country_block", problem + ". To fix it, " + fix})
	}

	// --- Block digest ---
	switch cfg.Alerts.BlockDigest.SendOn {
	case "", "any", "customer":
	default:
		results = append(results, ValidationResult{"error", "alerts.block_digest.send_on", fmt.Sprintf("unknown send_on %q (want any|customer)", cfg.Alerts.BlockDigest.SendOn)})
	}
	switch cfg.Alerts.BlockDigest.Channel {
	case "", "email", "webhook":
	default:
		results = append(results, ValidationResult{"error", "alerts.block_digest.channel", fmt.Sprintf("unknown channel %q (want email|webhook)", cfg.Alerts.BlockDigest.Channel)})
	}
	if cfg.Alerts.BlockDigest.Enabled {
		switch {
		case !cfg.Alerts.Email.Enabled && !cfg.Alerts.Webhook.Enabled:
			results = append(results, ValidationResult{"error", "alerts.block_digest.channel", "watched-country summaries require email or webhook alerts to be enabled"})
		case cfg.Alerts.BlockDigest.Live && cfg.Alerts.BlockDigest.Channel == "email" && !cfg.Alerts.Email.Enabled:
			results = append(results, ValidationResult{"error", "alerts.block_digest.channel", "channel email requires email alerts to be enabled"})
		case cfg.Alerts.BlockDigest.Live && cfg.Alerts.BlockDigest.Channel == "webhook" && !cfg.Alerts.Webhook.Enabled:
			results = append(results, ValidationResult{"error", "alerts.block_digest.channel", "channel webhook requires webhook alerts to be enabled"})
		}
	}
	if cfg.Alerts.BlockDigest.Interval != "" {
		if d, err := time.ParseDuration(cfg.Alerts.BlockDigest.Interval); err != nil {
			results = append(results, ValidationResult{"error", "alerts.block_digest.interval", fmt.Sprintf("unparseable duration: %s", cfg.Alerts.BlockDigest.Interval)})
		} else if d <= 0 {
			results = append(results, ValidationResult{"error", "alerts.block_digest.interval", "interval must be > 0"})
		}
	}
	for _, cc := range cfg.Alerts.BlockDigest.Countries {
		if len(cc) != 2 {
			results = append(results, ValidationResult{"error", "alerts.block_digest.countries", fmt.Sprintf("invalid country code: %q (expected 2-letter ISO code)", cc)})
		}
	}
	if cfg.Alerts.BlockDigest.MinBlock < 0 {
		results = append(results, ValidationResult{"error", "alerts.block_digest.min_block", "min_block must be >= 0"})
	}

	// --- Duration fields ---
	if cfg.AutoResponse.BlockExpiry != "" {
		if d, err := time.ParseDuration(cfg.AutoResponse.BlockExpiry); err != nil {
			results = append(results, ValidationResult{"error", "auto_response.block_expiry", fmt.Sprintf("unparseable duration: %s", cfg.AutoResponse.BlockExpiry)})
		} else if d <= 0 {
			results = append(results, ValidationResult{"error", "auto_response.block_expiry", "block_expiry must be a positive duration"})
		}
	} else if cfg.AutoResponse.Enabled && cfg.AutoResponse.BlockIPs {
		results = append(results, ValidationResult{"error", "auto_response.block_expiry", fmt.Sprintf("block_expiry must be a positive duration when IP blocking is enabled; omit the key to use %s", DefaultBlockExpiry)})
	}
	if v := strings.ToLower(strings.TrimSpace(cfg.AutoResponse.VirtualPatchExposedFiles)); v != "" &&
		v != VirtualPatchOff && v != VirtualPatchManual && v != VirtualPatchAuto {
		results = append(results, ValidationResult{"error", "auto_response.virtual_patch_exposed_files", fmt.Sprintf("must be off, manual, or auto (got %q)", cfg.AutoResponse.VirtualPatchExposedFiles)})
	}
	if v := cfg.Thresholds.DropperUnlinkTTLSec; v != 0 && (v < MinDropperUnlinkTTLSec || v > MaxDropperUnlinkTTLSec) {
		results = append(results, ValidationResult{"error", "thresholds.dropper_unlink_ttl_sec", fmt.Sprintf("must be between %d and %d seconds (got %d)", MinDropperUnlinkTTLSec, MaxDropperUnlinkTTLSec, v)})
	}
	if cfg.Signatures.UpdateInterval != "" {
		if _, err := time.ParseDuration(cfg.Signatures.UpdateInterval); err != nil {
			results = append(results, ValidationResult{"error", "signatures.update_interval", fmt.Sprintf("unparseable duration: %s", cfg.Signatures.UpdateInterval)})
		}
	}
	if cfg.Signatures.YaraForge.UpdateInterval != "" {
		if _, err := time.ParseDuration(cfg.Signatures.YaraForge.UpdateInterval); err != nil {
			results = append(results, ValidationResult{"error", "signatures.yara_forge.update_interval", fmt.Sprintf("unparseable duration: %s", cfg.Signatures.YaraForge.UpdateInterval)})
		}
	}
	if h := cfg.Cloudflare.RefreshHours; h > MaxCloudflareRefreshHours {
		results = append(results, ValidationResult{"warn", "cloudflare.refresh_hours", fmt.Sprintf("must be between 1 and %d (got %d); CSM refreshes every %d hours", MaxCloudflareRefreshHours, h, MaxCloudflareRefreshHours)})
	}
	if cfg.EmailAV.ScanTimeout != "" {
		if _, err := time.ParseDuration(cfg.EmailAV.ScanTimeout); err != nil {
			results = append(results, ValidationResult{"error", "email_av.scan_timeout", fmt.Sprintf("unparseable duration: %s", cfg.EmailAV.ScanTimeout)})
		}
		results = append(results, scanTimeoutResults(cfg, "warn")...)
	}
	if cfg.GeoIP.UpdateInterval != "" {
		if _, err := time.ParseDuration(cfg.GeoIP.UpdateInterval); err != nil {
			results = append(results, ValidationResult{"error", "geoip.update_interval", fmt.Sprintf("unparseable duration: %s", cfg.GeoIP.UpdateInterval)})
		}
	}
	if cfg.Reputation.BotRanges.UpdateInterval != "" {
		if d, err := time.ParseDuration(cfg.Reputation.BotRanges.UpdateInterval); err != nil {
			results = append(results, ValidationResult{"error", "reputation.bot_ranges.update_interval", fmt.Sprintf("unparseable duration: %s", cfg.Reputation.BotRanges.UpdateInterval)})
		} else if d < time.Hour {
			results = append(results, ValidationResult{"error", "reputation.bot_ranges.update_interval", "update_interval must be at least 1h"})
		}
	}
	if cfg.AutoResponse.NetBlockWindow != "" {
		if d, err := time.ParseDuration(cfg.AutoResponse.NetBlockWindow); err != nil {
			results = append(results, ValidationResult{"error", "auto_response.netblock_window", fmt.Sprintf("unparseable duration: %s", cfg.AutoResponse.NetBlockWindow)})
		} else if d <= 0 {
			results = append(results, ValidationResult{"error", "auto_response.netblock_window", "netblock_window must be a positive duration"})
		}
	} else if cfg.AutoResponse.NetBlock {
		results = append(results, ValidationResult{"error", "auto_response.netblock_window", fmt.Sprintf("netblock_window must be a positive duration when netblock is enabled; omit the key to use %s", DefaultNetBlockWindow)})
	}
	if cfg.AutoResponse.PermBlockInterval != "" {
		if d, err := time.ParseDuration(cfg.AutoResponse.PermBlockInterval); err != nil {
			results = append(results, ValidationResult{"error", "auto_response.permblock_interval", fmt.Sprintf("unparseable duration: %s", cfg.AutoResponse.PermBlockInterval)})
		} else if d <= 0 {
			results = append(results, ValidationResult{"error", "auto_response.permblock_interval", "permblock_interval must be a positive duration"})
		}
	} else if cfg.AutoResponse.PermBlock {
		results = append(results, ValidationResult{"error", "auto_response.permblock_interval", fmt.Sprintf("permblock_interval must be a positive duration when permblock is enabled; omit the key to use %s", DefaultPermBlockInterval)})
	}
	if cfg.AutoResponse.MailAuthRecovery.DownGrace != "" {
		if d, err := time.ParseDuration(cfg.AutoResponse.MailAuthRecovery.DownGrace); err != nil {
			results = append(results, ValidationResult{"error", "auto_response.mail_auth_recovery.down_grace", fmt.Sprintf("unparseable duration: %s", cfg.AutoResponse.MailAuthRecovery.DownGrace)})
		} else if d <= 0 {
			results = append(results, ValidationResult{"error", "auto_response.mail_auth_recovery.down_grace", "down_grace must be > 0"})
		}
	}

	// --- Retention ---
	if cfg.Retention.Enabled {
		if cfg.Retention.SweepInterval != "" {
			if _, err := time.ParseDuration(cfg.Retention.SweepInterval); err != nil {
				results = append(results, ValidationResult{"error", "retention.sweep_interval", fmt.Sprintf("unparseable duration: %s", cfg.Retention.SweepInterval)})
			}
		}
		if cfg.Retention.FindingsDays < 0 {
			results = append(results, ValidationResult{"error", "retention.findings_days", fmt.Sprintf("findings_days must be >= 0 (0 disables the sweep), got %d", cfg.Retention.FindingsDays)})
		}
		if cfg.Retention.HistoryDays < 0 {
			results = append(results, ValidationResult{"error", "retention.history_days", fmt.Sprintf("history_days must be >= 0, got %d", cfg.Retention.HistoryDays)})
		}
		if cfg.Retention.ReputationDays < 0 {
			results = append(results, ValidationResult{"error", "retention.reputation_days", fmt.Sprintf("reputation_days must be >= 0, got %d", cfg.Retention.ReputationDays)})
		}
	}
	if cfg.Retention.CompactMinSizeMB < 0 {
		results = append(results, ValidationResult{"error", "retention.compact_min_size_mb", fmt.Sprintf("compact_min_size_mb must be >= 0, got %d", cfg.Retention.CompactMinSizeMB)})
	}
	if cfg.Retention.CompactFillRatio < 0 || cfg.Retention.CompactFillRatio > 1 || (cfg.Retention.Enabled && cfg.Retention.CompactFillRatio == 0) {
		results = append(results, ValidationResult{"error", "retention.compact_fill_ratio", fmt.Sprintf("compact_fill_ratio must be in (0, 1], got %v", cfg.Retention.CompactFillRatio)})
	}

	// --- Backup ---
	// Only the values are checked here. Whether the directory is safe to
	// write is checked before every export: that can change while the
	// daemon runs and must never stop it from starting.
	if cfg.Backup.Enabled {
		if _, err := ParseBackup(cfg); err != nil {
			results = append(results, ValidationResult{"error", "backup", err.Error()})
		}
	}

	results = append(results, confdResults(cfg)...)

	// --- Firewall ---
	if cfg.Firewall != nil {
		for _, e := range validateDOSExemptRanges(cfg.Firewall.DOSExemptRanges) {
			results = append(results, ValidationResult{"error", "firewall.dos_exempt_ranges", e})
		}
		if _, err := firewall.ParseLocalPortLocks(cfg.Firewall.LocalPortLocks); err != nil {
			results = append(results, ValidationResult{"error", "firewall.local_port_locks", err.Error()})
		}
		if cfg.Firewall.Enabled {
			// 0 disables the connection meter: it is what the engine does with
			// the value and what the web UI's own help text promises. Absent
			// keys are filled from the shipped defaults before validation runs
			// (see builtInDefaults), so a 0 reaching here is always
			// the operator's explicit choice rather than an unset field.
			if cfg.Firewall.ConnRateLimit < 0 {
				results = append(results, ValidationResult{"error", "firewall.conn_rate_limit", fmt.Sprintf("conn_rate_limit must be >= 0 when firewall enabled (0 = disabled), got %d", cfg.Firewall.ConnRateLimit)})
			}
			if cfg.Firewall.ConnLimit < 0 {
				results = append(results, ValidationResult{"error", "firewall.conn_limit", "conn_limit must be >= 0 when firewall enabled (0 = disabled)"})
			}
			if cfg.Firewall.ConnRateLimit >= 0 && cfg.Firewall.ConnLimit >= 0 {
				results = append(results, ValidationResult{"ok", "firewall", fmt.Sprintf("enabled, conn_rate_limit=%s, conn_limit=%s",
					limitSummary(cfg.Firewall.ConnRateLimit), limitSummary(cfg.Firewall.ConnLimit))})
			}
		}
		results = append(results, firewallLockoutResults(cfg)...)
		results = append(results, firewallEgressResults(cfg)...)
		results = append(results, firewallValueResults(cfg.Firewall)...)
	}
	results = append(results, centralActionResults(cfg)...)
	results = append(results, centralAuthTargetResults(cfg)...)
	results = append(results, blockAtSeverityResults(cfg)...)

	// --- Challenge ---
	if cfg.Challenge.Difficulty < 0 || cfg.Challenge.Difficulty > 5 {
		results = append(results, ValidationResult{"error", "challenge.difficulty", fmt.Sprintf("difficulty must be 0-5, got %d", cfg.Challenge.Difficulty)})
	}
	socketPath, socket := ChallengeSocketPath(cfg.Challenge.ListenAddr)
	if !socket {
		if cfg.Challenge.ListenPort < 0 || cfg.Challenge.ListenPort > 65535 {
			results = append(results, ValidationResult{"error", "challenge.listen_port", fmt.Sprintf("listen_port must be 0-65535, got %d", cfg.Challenge.ListenPort)})
		} else if cfg.Challenge.Enabled && cfg.Challenge.ListenPort == 0 {
			results = append(results, ValidationResult{"error", "challenge.listen_port", fmt.Sprintf("listen_port must be 1-65535 when challenge.enabled, got %d", cfg.Challenge.ListenPort)})
		}
	}
	if cfg.Challenge.Enabled {
		if socket {
			if err := ChallengeSocketPathError(socketPath); err != nil {
				results = append(results, ValidationResult{"error", "challenge.listen_addr", err.Error()})
			}
			if strings.TrimSpace(cfg.Challenge.ListenGroup) == "" {
				results = append(results, ValidationResult{"error", "challenge.listen_group", "listen_group must name the group your proxy runs as when challenge.listen_addr is a unix socket"})
			}
		}
		// A warning, not an error: an error aborts daemon start and SIGHUP
		// reloads. Request-time attribution refuses the local proxy.
		if err := ChallengeLocalTrustError(cfg.Challenge.TrustedProxies); err != nil {
			results = append(results, ValidationResult{"warn", "challenge.trusted_proxies", err.Error()})
		}
	}
	// A warning too: an entry of this host is inert, and an error would stop
	// a daemon that ran with it before.
	if err := WebServerLocalTrustError(cfg.WebServer.TrustedProxies); err != nil {
		results = append(results, ValidationResult{"warn", "web_server.trusted_proxies", err.Error()})
	}
	results = append(results, UnusableTrustedProxies(cfg)...)

	// --- EmailAV ---
	if cfg.EmailAV.Enabled && cfg.EmailAV.MaxAttachmentSize <= 0 {
		results = append(results, ValidationResult{"error", "email_av.max_attachment_size", "max_attachment_size must be > 0 when email_av enabled"})
	}
	if cfg.EmailAV.WorkerMemoryLimit < 0 || (cfg.EmailAV.WorkerMemoryLimit > 0 && cfg.EmailAV.WorkerMemoryLimit < MinWorkerMemoryLimit) {
		results = append(results, ValidationResult{"error", "email_av.worker_memory_limit",
			fmt.Sprintf("worker_memory_limit %d is below the %d byte minimum", cfg.EmailAV.WorkerMemoryLimit, MinWorkerMemoryLimit)})
	}
	if cfg.EmailAV.FailMode != "" && cfg.EmailAV.FailMode != "open" && cfg.EmailAV.FailMode != "tempfail" {
		results = append(results, ValidationResult{"error", "email_av.fail_mode",
			fmt.Sprintf("invalid fail_mode %q: must be \"open\" or \"tempfail\"", cfg.EmailAV.FailMode)})
	}
	if cfg.Signatures.UpdateURL != "" && cfg.Signatures.SigningKey == "" {
		results = append(results, ValidationResult{"error", "signatures.signing_key",
			"signing_key is required when signatures.update_url is configured"})
	}
	if cfg.Signatures.YaraWorkerEnabled != nil && !*cfg.Signatures.YaraWorkerEnabled {
		results = append(results, ValidationResult{"warn", "signatures.yara_worker_enabled",
			"false runs YARA-X inside the root daemon, so a crafted file that breaks the scanner reaches a root process; remove it to scan in a locked-down worker"})
	}
	if cfg.Signatures.YaraForge.Enabled && cfg.Signatures.SigningKey == "" {
		results = append(results, ValidationResult{"error", "signatures.signing_key",
			"signing_key is required when signatures.yara_forge.enabled is true"})
	}
	if cfg.Signatures.YaraForge.Enabled && cfg.Signatures.YaraForge.DownloadURL == "" {
		results = append(results, ValidationResult{"error", "signatures.yara_forge.download_url",
			"download_url is required because upstream YARA Forge releases do not publish CSM detached signatures"})
	}
	if cfg.Signatures.YaraForge.DownloadURL != "" {
		if err := validateSignatureURL(cfg.Signatures.YaraForge.DownloadURL, true); err != nil {
			results = append(results, ValidationResult{"error", "signatures.yara_forge.download_url", err.Error()})
		}
	}
	if cfg.Signatures.UpdateURL != "" {
		if err := validateSignatureURL(cfg.Signatures.UpdateURL, false); err != nil {
			results = append(results, ValidationResult{"error", "signatures.update_url", err.Error()})
		}
	}

	results = append(results, validateAdvisories(cfg)...)

	if err := validateDirectSMTPEgress(cfg); err != nil {
		results = append(results, ValidationResult{"error", "detection.direct_smtp_egress", err.Error()})
	}

	if err := validateBPFEnforcement(cfg); err != nil {
		results = append(results, ValidationResult{"error", "bpf_enforcement", err.Error()})
	}

	// Warn only: the daemon runs an unknown value as auto, and the key is
	// newer than configs that already load.
	switch strings.ToLower(strings.TrimSpace(cfg.Detection.PlacementBackend)) {
	case "", "auto", "bpf", "legacy", "none":
	default:
		results = append(results, ValidationResult{"warn", "detection.placement_backend",
			fmt.Sprintf("unknown value %q runs as auto; use auto, bpf, legacy, or none", cfg.Detection.PlacementBackend)})
	}

	// --- EmailProtection ---
	if cfg.EmailProtection.RateWarnThreshold > 0 && cfg.EmailProtection.RateWarnThreshold < 10 {
		results = append(results, ValidationResult{"warn", "email_protection.rate_warn_threshold", "rate_warn_threshold < 10 may cause excessive alerts"})
	}
	if cfg.EmailProtection.RateCritThreshold > 0 && cfg.EmailProtection.RateCritThreshold <= cfg.EmailProtection.RateWarnThreshold {
		results = append(results, ValidationResult{"error", "email_protection.rate_crit_threshold", "rate_crit_threshold must be > rate_warn_threshold"})
	}
	if cfg.EmailProtection.RateWindowMin > 0 && (cfg.EmailProtection.RateWindowMin < 5 || cfg.EmailProtection.RateWindowMin > 60) {
		results = append(results, ValidationResult{"error", "email_protection.rate_window_min", "rate_window_min must be between 5 and 60"})
	}
	if cfg.EmailProtection.PasswordCheckIntervalMin > 0 && cfg.EmailProtection.PasswordCheckIntervalMin < 60 {
		results = append(results, ValidationResult{"warn", "email_protection.password_check_interval_min", "password_check_interval_min < 60 may cause high CPU from doveadm"})
	}

	if cfg.Thresholds.FTPFailWindowMin != 0 &&
		(cfg.Thresholds.FTPFailWindowMin < 1 || cfg.Thresholds.FTPFailWindowMin > 1440) {
		results = append(results, ValidationResult{"error", "thresholds.ftp_fail_window_min",
			fmt.Sprintf("ftp_fail_window_min must be between 1 and 1440, got %d", cfg.Thresholds.FTPFailWindowMin)})
	}

	// --- EmailProtection.PHPRelay bounds ---
	// Bounds checks fire only when the operator has supplied a value
	// (zero means "use the built-in default" or, for AccountVolumePerHour,
	// "auto-derive from cPanel maxemailsperhour"). PoliciesDir is NOT
	// validated here -- filesystem state probes belong in ValidateDeep.
	pr := cfg.EmailProtection.PHPRelay
	if pr.RateWindowMin != 0 && (pr.RateWindowMin < 1 || pr.RateWindowMin > 60) {
		results = append(results, ValidationResult{"error", "email_protection.php_relay.rate_window_min", fmt.Sprintf("rate_window_min must be between 1 and 60, got %d", pr.RateWindowMin)})
	}
	if pr.HeaderScoreVolumeMin != 0 && (pr.HeaderScoreVolumeMin < 2 || pr.HeaderScoreVolumeMin > 100) {
		results = append(results, ValidationResult{"error", "email_protection.php_relay.header_score_volume_min", fmt.Sprintf("header_score_volume_min must be between 2 and 100, got %d", pr.HeaderScoreVolumeMin)})
	}
	if pr.AbsoluteVolumePerHour != 0 && (pr.AbsoluteVolumePerHour < 10 || pr.AbsoluteVolumePerHour > 1000) {
		results = append(results, ValidationResult{"error", "email_protection.php_relay.absolute_volume_per_hour", fmt.Sprintf("absolute_volume_per_hour must be between 10 and 1000, got %d", pr.AbsoluteVolumePerHour)})
	}
	// AccountVolumePerHour: 0 is the documented "auto-derive" sentinel;
	// only reject explicitly out-of-range positive values.
	if pr.AccountVolumePerHour < 0 || pr.AccountVolumePerHour > 5000 {
		results = append(results, ValidationResult{"error", "email_protection.php_relay.account_volume_per_hour", fmt.Sprintf("account_volume_per_hour must be between 0 (auto-derive) and 5000, got %d", pr.AccountVolumePerHour)})
	}
	if pr.FanoutDistinctScripts != 0 && (pr.FanoutDistinctScripts < 2 || pr.FanoutDistinctScripts > 20) {
		results = append(results, ValidationResult{"error", "email_protection.php_relay.fanout_distinct_scripts", fmt.Sprintf("fanout_distinct_scripts must be between 2 and 20, got %d", pr.FanoutDistinctScripts)})
	}
	if pr.FanoutDistinctRecipients != 0 && (pr.FanoutDistinctRecipients < 1 || pr.FanoutDistinctRecipients > 100) {
		results = append(results, ValidationResult{"error", "email_protection.php_relay.fanout_distinct_recipients", fmt.Sprintf("fanout_distinct_recipients must be between 1 and 100, got %d", pr.FanoutDistinctRecipients)})
	}
	if pr.FanoutWindowMin != 0 && (pr.FanoutWindowMin < 1 || pr.FanoutWindowMin > 60) {
		results = append(results, ValidationResult{"error", "email_protection.php_relay.fanout_window_min", fmt.Sprintf("fanout_window_min must be between 1 and 60, got %d", pr.FanoutWindowMin)})
	}
	if pr.IPRecipientSpread != 0 && (pr.IPRecipientSpread < 1 || pr.IPRecipientSpread > 100) {
		results = append(results, ValidationResult{"error", "email_protection.php_relay.ip_recipient_spread", fmt.Sprintf("ip_recipient_spread must be between 1 and 100, got %d", pr.IPRecipientSpread)})
	}
	if pr.IPRecipientWindowHours != 0 && (pr.IPRecipientWindowHours < 1 || pr.IPRecipientWindowHours > 168) {
		results = append(results, ValidationResult{"error", "email_protection.php_relay.ip_recipient_window_hours", fmt.Sprintf("ip_recipient_window_hours must be between 1 and 168, got %d", pr.IPRecipientWindowHours)})
	}
	switch pr.IPRecipientMode {
	case "", "observe", "enforce":
	default:
		results = append(results, ValidationResult{"error", "email_protection.php_relay.ip_recipient_mode", fmt.Sprintf("ip_recipient_mode must be observe or enforce, got %q", pr.IPRecipientMode)})
	}

	// --- AutoResponse.PHPRelay bounds ---
	if cfg.AutoResponse.PHPRelay.MaxActionsPerMinute != 0 && (cfg.AutoResponse.PHPRelay.MaxActionsPerMinute < 1 || cfg.AutoResponse.PHPRelay.MaxActionsPerMinute > 600) {
		results = append(results, ValidationResult{"error", "auto_response.php_relay.max_actions_per_minute", fmt.Sprintf("max_actions_per_minute must be between 1 and 600, got %d", cfg.AutoResponse.PHPRelay.MaxActionsPerMinute)})
	}
	for key, value := range map[string]int{
		"max_file_actions_per_hour":             cfg.AutoResponse.MaxFileActionsPerHour,
		"max_file_actions_per_account_per_hour": cfg.AutoResponse.MaxFileActionsPerAccountPerHour,
		"max_file_action_failures_per_hour":     cfg.AutoResponse.MaxFileActionFailuresPerHour,
	} {
		if value < 0 || value > MaxFileResponseLimit {
			results = append(results, ValidationResult{"error", "auto_response." + key, fmt.Sprintf("must be between 0 and %d (0 uses the default)", MaxFileResponseLimit)})
		}
	}
	if cfg.AutoResponse.MaxBlocksPerHour < 0 {
		results = append(results, ValidationResult{"error", "auto_response.max_blocks_per_hour", fmt.Sprintf("max_blocks_per_hour must be >= 0 (0 uses default %d), got %d", DefaultMaxBlocksPerHour, cfg.AutoResponse.MaxBlocksPerHour)})
	}
	if cfg.AutoResponse.MailAuthRecovery.MaxRestartsPerHour < 0 {
		results = append(results, ValidationResult{"error", "auto_response.mail_auth_recovery.max_restarts_per_hour", fmt.Sprintf("max_restarts_per_hour must be >= 0 (0 uses default 3), got %d", cfg.AutoResponse.MailAuthRecovery.MaxRestartsPerHour)})
	}
	if cfg.AutoResponse.MailAuthRecovery.RestartEnabled && strings.TrimSpace(cfg.AutoResponse.MailAuthRecovery.RestartCommand) == "" {
		results = append(results, ValidationResult{"error", "auto_response.mail_auth_recovery.restart_command", "restart_command is required when restart_enabled is true"})
	}

	// --- SMTP brute-force thresholds ---
	t := cfg.Thresholds
	if t.ExposedFileScanDepth != 0 &&
		(t.ExposedFileScanDepth < 1 || t.ExposedFileScanDepth > MaxExposedFileScanDepth) {
		results = append(results, ValidationResult{
			"error",
			"thresholds.exposed_file_scan_depth",
			fmt.Sprintf("exposed_file_scan_depth must be between 1 and %d", MaxExposedFileScanDepth),
		})
	}
	if t.DomlogMaxFiles != 0 && (t.DomlogMaxFiles < 1 || t.DomlogMaxFiles > 100000) {
		results = append(results, ValidationResult{"error", "thresholds.domlog_max_files", "domlog_max_files must be between 1 and 100000"})
	}
	if t.AccountScanMaxFiles != 0 && (t.AccountScanMaxFiles < 1 || t.AccountScanMaxFiles > 100000) {
		results = append(results, ValidationResult{"error", "thresholds.account_scan_max_files", "account_scan_max_files must be between 1 and 100000"})
	}
	if t.FullScanMaxFileMB != 0 && (t.FullScanMaxFileMB < 1 || t.FullScanMaxFileMB > 4096) {
		results = append(results, ValidationResult{"error", "thresholds.full_scan_max_file_mb", "full_scan_max_file_mb must be between 1 and 4096"})
	}
	if t.ScanJobRetention != 0 && (t.ScanJobRetention < 1 || t.ScanJobRetention > 1000) {
		results = append(results, ValidationResult{"error", "thresholds.scan_job_retention", "scan_job_retention must be between 1 and 1000"})
	}
	if t.CrontabBase64BlobMaxBytes != 0 {
		if t.CrontabBase64BlobMaxBytes < 1024 || t.CrontabBase64BlobMaxBytes > 1048576 {
			results = append(results, ValidationResult{"error", "thresholds.crontab_base64_blob_max_bytes", "crontab_base64_blob_max_bytes must be between 1024 and 1048576"})
		} else if t.CrontabBase64BlobMaxBytes%4 != 0 {
			results = append(results, ValidationResult{"error", "thresholds.crontab_base64_blob_max_bytes", "crontab_base64_blob_max_bytes must be a multiple of 4 (standard base64 alignment)"})
		}
	}
	if t.DomlogTailLines != 0 && (t.DomlogTailLines < 10 || t.DomlogTailLines > 100000) {
		results = append(results, ValidationResult{"error", "thresholds.domlog_tail_lines", "domlog_tail_lines must be between 10 and 100000"})
	}
	if t.DomlogMaxAgeMin != 0 && (t.DomlogMaxAgeMin < 1 || t.DomlogMaxAgeMin > 1440) {
		results = append(results, ValidationResult{"error", "thresholds.domlog_max_age_min", "domlog_max_age_min must be between 1 and 1440"})
	}
	if t.MailLogTailLines != 0 && (t.MailLogTailLines < 10 || t.MailLogTailLines > 100000) {
		results = append(results, ValidationResult{"error", "thresholds.mail_log_tail_lines", "mail_log_tail_lines must be between 10 and 100000"})
	}
	if t.SyslogMessagesTailLines != 0 && (t.SyslogMessagesTailLines < 10 || t.SyslogMessagesTailLines > 100000) {
		results = append(results, ValidationResult{"error", "thresholds.syslog_messages_tail_lines", "syslog_messages_tail_lines must be between 10 and 100000"})
	}
	if t.CredStuffingDistinctAccounts != 0 && (t.CredStuffingDistinctAccounts < 2 || t.CredStuffingDistinctAccounts > 200) {
		results = append(results, ValidationResult{"error", "thresholds.cred_stuffing_distinct_accounts", "cred_stuffing_distinct_accounts must be between 2 and 200"})
	}
	if t.PAMBruteforceThreshold != 0 && (t.PAMBruteforceThreshold < 2 || t.PAMBruteforceThreshold > 1000) {
		results = append(results, ValidationResult{"error", "thresholds.pam_bruteforce_threshold", "pam_bruteforce_threshold must be between 2 and 1000"})
	}
	if t.PAMBruteforceWindowMin != 0 && (t.PAMBruteforceWindowMin < 1 || t.PAMBruteforceWindowMin > 1440) {
		results = append(results, ValidationResult{"error", "thresholds.pam_bruteforce_window_min", "pam_bruteforce_window_min must be between 1 and 1440"})
	}
	if t.HTTPScannerMinRequests < 0 {
		results = append(results, ValidationResult{"error", "thresholds.http_scanner_min_requests", "http_scanner_min_requests must be >= 0 (0 disables the detector)"})
	}
	if t.HTTPScannerErrorPct != 0 && (t.HTTPScannerErrorPct < 1 || t.HTTPScannerErrorPct > 100) {
		results = append(results, ValidationResult{"error", "thresholds.http_scanner_error_pct", "http_scanner_error_pct must be between 1 and 100"})
	}
	if t.HTTPScannerMinDistinctPaths != 0 && (t.HTTPScannerMinDistinctPaths < 1 || t.HTTPScannerMinDistinctPaths > HTTPScannerMaxDistinctPaths) {
		results = append(results, ValidationResult{"error", "thresholds.http_scanner_min_distinct_paths", fmt.Sprintf("http_scanner_min_distinct_paths must be between 1 and %d", HTTPScannerMaxDistinctPaths)})
	}
	for _, code := range t.HTTPScannerStatusCodes {
		if code < 100 || code > 599 {
			results = append(results, ValidationResult{"error", "thresholds.http_scanner_status_codes", "http_scanner_status_codes entries must be HTTP status codes between 100 and 599"})
			break
		}
	}
	switch cfg.AutoResponse.HTTPScannerAction {
	case "", "challenge", "block":
	default:
		results = append(results, ValidationResult{"error", "auto_response.http_scanner_action", fmt.Sprintf("http_scanner_action must be %q or %q, got %q", "challenge", "block", cfg.AutoResponse.HTTPScannerAction)})
	}
	if t.SMTPBruteForceThreshold != 0 && (t.SMTPBruteForceThreshold < 2 || t.SMTPBruteForceThreshold > 50) {
		results = append(results, ValidationResult{"error", "thresholds.smtp_bruteforce_threshold", "smtp_bruteforce_threshold must be between 2 and 50"})
	}
	if t.SMTPBruteForceWindowMin != 0 && (t.SMTPBruteForceWindowMin < 1 || t.SMTPBruteForceWindowMin > 60) {
		results = append(results, ValidationResult{"error", "thresholds.smtp_bruteforce_window_min", "smtp_bruteforce_window_min must be between 1 and 60"})
	}
	if t.SMTPBruteForceSuppressMin != 0 && (t.SMTPBruteForceSuppressMin < 1 || t.SMTPBruteForceSuppressMin > 1440) {
		results = append(results, ValidationResult{"error", "thresholds.smtp_bruteforce_suppress_min", "smtp_bruteforce_suppress_min must be between 1 and 1440"})
	}
	if t.SMTPBruteForceSubnetThresh != 0 && (t.SMTPBruteForceSubnetThresh < 2 || t.SMTPBruteForceSubnetThresh > 64) {
		results = append(results, ValidationResult{"error", "thresholds.smtp_bruteforce_subnet_threshold", "smtp_bruteforce_subnet_threshold must be between 2 and 64"})
	}
	if t.SMTPAccountSprayThreshold != 0 && (t.SMTPAccountSprayThreshold < 2 || t.SMTPAccountSprayThreshold > 200) {
		results = append(results, ValidationResult{"error", "thresholds.smtp_account_spray_threshold", "smtp_account_spray_threshold must be between 2 and 200"})
	}
	if t.SMTPBruteForceMaxTracked != 0 && (t.SMTPBruteForceMaxTracked < 1000 || t.SMTPBruteForceMaxTracked > 200000) {
		results = append(results, ValidationResult{"error", "thresholds.smtp_bruteforce_max_tracked", "smtp_bruteforce_max_tracked must be between 1000 and 200000"})
	}
	if t.SMTPBruteForceSlowThreshold != 0 && (t.SMTPBruteForceSlowThreshold < SlowBruteMinThreshold || t.SMTPBruteForceSlowThreshold > SlowBruteMaxThreshold) {
		results = append(results, ValidationResult{"error", "thresholds.smtp_bruteforce_slow_threshold", fmt.Sprintf("smtp_bruteforce_slow_threshold must be 0 (disabled) or between %d and %d", SlowBruteMinThreshold, SlowBruteMaxThreshold)})
	}
	if t.SMTPBruteForceSlowWindowMin != 0 && (t.SMTPBruteForceSlowWindowMin < 1 || t.SMTPBruteForceSlowWindowMin > SlowBruteMaxWindowMin) {
		results = append(results, ValidationResult{"error", "thresholds.smtp_bruteforce_slow_window_min", fmt.Sprintf("smtp_bruteforce_slow_window_min must be between 1 and %d", SlowBruteMaxWindowMin)})
	}
	if t.SMTPProbeThreshold != 0 && (t.SMTPProbeThreshold < 10 || t.SMTPProbeThreshold > 10000) {
		results = append(results, ValidationResult{"error", "thresholds.smtp_probe_threshold", "smtp_probe_threshold must be between 10 and 10000"})
	}
	if t.SMTPProbeWindowMin != 0 && (t.SMTPProbeWindowMin < 1 || t.SMTPProbeWindowMin > 60) {
		results = append(results, ValidationResult{"error", "thresholds.smtp_probe_window_min", "smtp_probe_window_min must be between 1 and 60"})
	}
	if t.SMTPProbeSuppressMin != 0 && (t.SMTPProbeSuppressMin < 1 || t.SMTPProbeSuppressMin > 1440) {
		results = append(results, ValidationResult{"error", "thresholds.smtp_probe_suppress_min", "smtp_probe_suppress_min must be between 1 and 1440"})
	}
	if t.SMTPProbeMaxTracked != 0 && (t.SMTPProbeMaxTracked < 1000 || t.SMTPProbeMaxTracked > 200000) {
		results = append(results, ValidationResult{"error", "thresholds.smtp_probe_max_tracked", "smtp_probe_max_tracked must be between 1000 and 200000"})
	}
	if t.MailBruteForceThreshold != 0 && (t.MailBruteForceThreshold < 2 || t.MailBruteForceThreshold > 50) {
		results = append(results, ValidationResult{"error", "thresholds.mail_bruteforce_threshold", "mail_bruteforce_threshold must be between 2 and 50"})
	}
	if t.MailBruteForceWindowMin != 0 && (t.MailBruteForceWindowMin < 1 || t.MailBruteForceWindowMin > 60) {
		results = append(results, ValidationResult{"error", "thresholds.mail_bruteforce_window_min", "mail_bruteforce_window_min must be between 1 and 60"})
	}
	if t.MailBruteForceSuppressMin != 0 && (t.MailBruteForceSuppressMin < 1 || t.MailBruteForceSuppressMin > 1440) {
		results = append(results, ValidationResult{"error", "thresholds.mail_bruteforce_suppress_min", "mail_bruteforce_suppress_min must be between 1 and 1440"})
	}
	if t.MailBruteForceSubnetThresh != 0 && (t.MailBruteForceSubnetThresh < 2 || t.MailBruteForceSubnetThresh > 64) {
		results = append(results, ValidationResult{"error", "thresholds.mail_bruteforce_subnet_threshold", "mail_bruteforce_subnet_threshold must be between 2 and 64"})
	}
	if t.MailAccountSprayThreshold != 0 && (t.MailAccountSprayThreshold < 2 || t.MailAccountSprayThreshold > 200) {
		results = append(results, ValidationResult{"error", "thresholds.mail_account_spray_threshold", "mail_account_spray_threshold must be between 2 and 200"})
	}
	if t.MailBruteForceMaxTracked != 0 && (t.MailBruteForceMaxTracked < 1000 || t.MailBruteForceMaxTracked > 200000) {
		results = append(results, ValidationResult{"error", "thresholds.mail_bruteforce_max_tracked", "mail_bruteforce_max_tracked must be between 1000 and 200000"})
	}
	if t.MailBruteForceSlowThreshold != 0 && (t.MailBruteForceSlowThreshold < SlowBruteMinThreshold || t.MailBruteForceSlowThreshold > SlowBruteMaxThreshold) {
		results = append(results, ValidationResult{"error", "thresholds.mail_bruteforce_slow_threshold", fmt.Sprintf("mail_bruteforce_slow_threshold must be 0 (disabled) or between %d and %d", SlowBruteMinThreshold, SlowBruteMaxThreshold)})
	}
	if t.MailBruteForceSlowWindowMin != 0 && (t.MailBruteForceSlowWindowMin < 1 || t.MailBruteForceSlowWindowMin > SlowBruteMaxWindowMin) {
		results = append(results, ValidationResult{"error", "thresholds.mail_bruteforce_slow_window_min", fmt.Sprintf("mail_bruteforce_slow_window_min must be between 1 and %d", SlowBruteMaxWindowMin)})
	}
	switch t.MailSprayMode {
	case "", "off", "observe", "enforce":
	default:
		results = append(results, ValidationResult{"error", "thresholds.mail_spray_mode", fmt.Sprintf("mail_spray_mode must be off, observe or enforce, got %q", t.MailSprayMode)})
	}
	if t.MailSprayWindowMin != 0 && (t.MailSprayWindowMin < 60 || t.MailSprayWindowMin > SlowBruteMaxWindowMin) {
		results = append(results, ValidationResult{"error", "thresholds.mail_spray_window_min", fmt.Sprintf("mail_spray_window_min must be between 60 and %d", SlowBruteMaxWindowMin)})
	}
	if t.MailSprayBreadthMailboxes != 0 && (t.MailSprayBreadthMailboxes < 2 || t.MailSprayBreadthMailboxes > 10) {
		results = append(results, ValidationResult{"error", "thresholds.mail_spray_breadth_mailboxes", "mail_spray_breadth_mailboxes must be 0 (disabled) or between 2 and 10"})
	}
	if t.MailSprayMissingNetworks != 0 && (t.MailSprayMissingNetworks < 1 || t.MailSprayMissingNetworks > 50) {
		results = append(results, ValidationResult{"error", "thresholds.mail_spray_missing_networks", "mail_spray_missing_networks must be 0 (disabled) or between 1 and 50"})
	}
	if t.MailSprayBlockExpiry != "" {
		if d, err := time.ParseDuration(t.MailSprayBlockExpiry); err != nil || d < 24*time.Hour || d > 2160*time.Hour {
			results = append(results, ValidationResult{"error", "thresholds.mail_spray_block_expiry", fmt.Sprintf("mail_spray_block_expiry must be a duration between 24h and 2160h, got %q", t.MailSprayBlockExpiry)})
		}
	}
	if field, err := validateMailBruteAccountKeyField(cfg); err != nil {
		results = append(results, ValidationResult{"error", field, err.Error()})
	}

	// --- Mail log source ---
	if field, err := validateMailLogsField(cfg); err != nil {
		results = append(results, ValidationResult{"error", field, err.Error()})
	}
	if field, err := validateStalwartField(cfg); err != nil {
		results = append(results, ValidationResult{"error", field, err.Error()})
	}

	// --- Reputation.Rspamd ---
	if cfg.Reputation.Rspamd.Enabled {
		secret := cfg.Reputation.Rspamd.Token
		if cfg.Reputation.Rspamd.TokenEnv != "" {
			if v := os.Getenv(cfg.Reputation.Rspamd.TokenEnv); v != "" {
				secret = v
			}
		}
		// rspamd's default secure_ip lets loopback clients read the controller
		// without a password, so only a remote controller needs a token.
		u, err := url.Parse(cfg.Reputation.Rspamd.URL)
		loopback := err == nil && isLoopbackHost(u.Hostname())
		if secret == "" && !loopback {
			results = append(results, ValidationResult{"warn", "reputation.rspamd.token", "rspamd enabled but no token configured (rspamd controller history may require auth)"})
		}
	}

	// --- Reputation.Upstream ---
	if cfg.Reputation.Upstream.Enabled {
		secret := cfg.Reputation.Upstream.Token
		if cfg.Reputation.Upstream.TokenEnv != "" {
			if v := os.Getenv(cfg.Reputation.Upstream.TokenEnv); v != "" {
				secret = v
			}
		}
		if secret == "" {
			results = append(results, ValidationResult{"warn", "reputation.upstream.token", "upstream enabled but no token configured (panel endpoint may require auth)"})
		}
	}

	// --- Reputation.VerifiedBots ---
	results = append(results, validateVerifiedBots(cfg)...)

	// --- AutoResponse.VerdictCallback ---
	if field, err := validateVerdictCallbackField(cfg, LoadOptions{}); err != nil {
		results = append(results, ValidationResult{"error", field, err.Error()})
	}

	// --- Debug / pprof ---
	if addr := strings.TrimSpace(cfg.Debug.PprofListen); addr != "" {
		host, _, err := net.SplitHostPort(addr)
		host = strings.TrimSpace(host)
		loopback := err == nil && host != "" &&
			(strings.EqualFold(host, "localhost") || (net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()))
		if loopback {
			results = append(results, ValidationResult{"ok", "debug.pprof_listen", addr})
		} else {
			results = append(results, ValidationResult{"error", "debug.pprof_listen",
				fmt.Sprintf("must be a loopback host:port (127.0.0.1/::1/localhost); %q would expose pprof off-box and is ignored at runtime", addr)})
		}
	}

	results = append(results, blockEscalationResults(cfg)...)
	results = append(results, cfg.KernelMitigationWarnings()...)

	// --- Warnings ---
	results = append(results, validateWarnings(cfg)...)

	return results
}

// minWebUITokenLength is the shortest Web UI or metrics token that is not
// reported as guessable. The installer generates 64 hex characters.
const minWebUITokenLength = 32

// shortTokenWarnings reports tokens shorter than minWebUITokenLength. They
// are warnings, never errors: startup, `csm validate` and `csm doctor` print
// them, and an existing short token keeps working. Results name the token,
// never its value.
func shortTokenWarnings(cfg *Config) []ValidationResult {
	advice := fmt.Sprintf("shorter than %d characters and guessable; replace it with a random value (the installer generates 64 hex characters)", minWebUITokenLength)
	var out []ValidationResult
	for _, tok := range cfg.WebUI.Tokens {
		if tok.Token != "" && len(tok.Token) < minWebUITokenLength {
			out = append(out, ValidationResult{"warn", "webui.tokens", fmt.Sprintf("token %q is %s", tok.Name, advice)})
		}
	}
	if len(cfg.WebUI.Tokens) == 0 && cfg.WebUI.AuthToken != "" && len(cfg.WebUI.AuthToken) < minWebUITokenLength {
		out = append(out, ValidationResult{"warn", "webui.auth_token", "auth_token is " + advice})
	}
	if cfg.WebUI.MetricsToken != "" && len(cfg.WebUI.MetricsToken) < minWebUITokenLength {
		out = append(out, ValidationResult{"warn", "webui.metrics_token", "metrics_token is " + advice})
	}
	return out
}

func webUITokenCounts(cfg *Config) (tokens, admins int) {
	if len(cfg.WebUI.Tokens) == 0 && cfg.WebUI.AuthToken != "" {
		tokens++
		admins++
	}
	for _, tok := range cfg.WebUI.Tokens {
		if tok.Token == "" {
			continue
		}
		tokens++
		if tok.Scope == "admin" {
			admins++
		}
	}
	return tokens, admins
}

// webUIExposureResults warns when the root-equivalent web UI answers on a
// non-loopback address with neither a restrictive CSM firewall policy nor
// address-limited admin tokens in front of it. A host firewall or proxy may
// still restrict it, so this is never an error.
func webUIExposureResults(cfg *Config) []ValidationResult {
	v4, v6 := webUIListenFamilies(cfg.WebUI.Listen)
	v4 = v4 && !webUIFirewallRestricts(cfg, false)
	v6 = v6 && !webUIFirewallRestricts(cfg, true)
	if webUIListensOnLoopback(cfg.WebUI.Listen) || !hasUnrestrictedAdminToken(cfg, v4, v6) {
		return nil
	}
	listen := cfg.WebUI.Listen
	if listen == "" {
		listen = "0.0.0.0:9443"
	}
	return []ValidationResult{{"warn", "webui.listen",
		fmt.Sprintf("web UI listens on %s with an unrestricted admin token and no restrictive CSM firewall policy for that address family; restrict access with a host firewall, the CSM firewall policy, or admin token allowed_ips", listen)}}
}

func webUIFirewallRestricts(cfg *Config, ipv6 bool) bool {
	fw := cfg.Firewall
	if fw == nil || !fw.Enabled || (ipv6 && !fw.IPv6) {
		return false
	}
	port, known := webUIListenPort(cfg.WebUI.Listen)
	if !known || port <= 0 || port > 65535 {
		return false
	}

	ports := fw.TCPIn
	if ipv6 && len(fw.TCP6In) > 0 {
		ports = fw.TCP6In
	}
	return !publicTCPPortOpen(fw, port, ports)
}

func publicTCPPortOpen(fw *firewall.FirewallConfig, port int, ports []int) bool {
	return inPassiveFTPRange(fw, port) || (containsPort(ports, port) && !containsPort(fw.RestrictedTCP, port))
}

// The passive range has its own public accept, independent of restricted_tcp.
func inPassiveFTPRange(fw *firewall.FirewallConfig, port int) bool {
	return fw.PassiveFTPStart > 0 && port >= fw.PassiveFTPStart && port <= fw.PassiveFTPEnd
}

func webUIListenFamilies(listen string) (v4, v6 bool) {
	// Go's TCP listener can bind either wildcard as a dual-stack socket.
	// Hostnames can resolve to either family; validation must not depend on
	// a DNS answer that can change before the listener starts.
	host, _, _ := net.SplitHostPort(listen)
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if !addr.IsUnspecified() {
			return addr.Is4(), addr.Is6()
		}
	}
	return true, true
}

func webUIListensOnLoopback(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// hasUnrestrictedAdminToken mirrors webUITokenCounts: a legacy auth_token is
// an admin token, and it cannot carry allowed_ips.
func hasUnrestrictedAdminToken(cfg *Config, v4, v6 bool) bool {
	if !v4 && !v6 {
		return false
	}
	if len(cfg.WebUI.Tokens) == 0 && cfg.WebUI.AuthToken != "" {
		return true
	}
	for _, tok := range cfg.WebUI.Tokens {
		if tok.Token == "" || tok.Scope != "admin" {
			continue
		}
		if len(tok.AllowedIPs) == 0 {
			return true
		}
		for _, src := range tok.AllowedIPs {
			if prefix, err := parseTokenSource(src); err == nil && prefix.Bits() == 0 &&
				((v4 && prefix.Addr().Is4()) || (v6 && prefix.Addr().Is6())) {
				return true
			}
		}
	}
	return false
}

func blockEscalationResults(cfg *Config) []ValidationResult {
	var results []ValidationResult
	// Escalation counters below 2 describe no pattern: one address is not a
	// subnet, and one temporary block is not a repeat offender. Omitted keys
	// get defaults during Load, so lower values here were explicit.
	if cfg.AutoResponse.NetBlock && cfg.AutoResponse.NetBlockThreshold < MinBlockEscalationCount {
		results = append(results, ValidationResult{"error", "auto_response.netblock_threshold",
			fmt.Sprintf("netblock_threshold must be at least %d when netblock is enabled; raise the threshold or disable netblock (got %d)", MinBlockEscalationCount, cfg.AutoResponse.NetBlockThreshold)})
	}
	if cfg.AutoResponse.PermBlock && cfg.AutoResponse.PermBlockCount < MinBlockEscalationCount {
		results = append(results, ValidationResult{"error", "auto_response.permblock_count",
			fmt.Sprintf("permblock_count must be at least %d when permblock is enabled; raise the count or disable permblock (got %d)", MinBlockEscalationCount, cfg.AutoResponse.PermBlockCount)})
	}
	return results
}

func hasEffectiveInfraIPs(cfg *Config) bool {
	var firewallInfra []string
	if cfg.Firewall != nil {
		firewallInfra = cfg.Firewall.InfraIPs
	}
	v4, v6 := infraSourceFamilies(firewall.MergeInfraIPs(cfg.InfraIPs, firewallInfra))
	return v4 || v6
}

// permBlockUnreachable reports when admission cannot lengthen a block.
// Ordinary blocks of one address follow each other, and
// admission lengthens the one after the counted blocks, so all the counted
// blocks must end inside the interval.
func permBlockUnreachable(cfg *Config) string {
	count := cfg.AutoResponse.PermBlockCount
	interval, err := time.ParseDuration(cfg.AutoResponse.PermBlockInterval)
	if err != nil || interval <= 0 || count < MinBlockEscalationCount {
		return "" // reported as an error
	}
	expiry := cfg.BlockExpiryDuration()
	// Divide: a large count times the expiry can overflow.
	fits := func(d time.Duration) bool { return expiry <= (d-1)/time.Duration(count) }
	if fits(min(interval, admission.HistoryRetention)) {
		return ""
	}
	advice := "lower permblock_count or block_expiry"
	if fits(admission.HistoryRetention) {
		advice = "set permblock_interval above " + shortDuration(time.Duration(count)*expiry)
	}
	return fmt.Sprintf("no address can reach the 30-day block through admission with %d blocks of %s in %s. To make it reachable, %s",
		count, shortDuration(expiry), shortDuration(min(interval, admission.HistoryRetention)), advice)
}

// shortDuration renders whole hours as "96h", as the config writes them.
func shortDuration(d time.Duration) string {
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", d/time.Hour)
	}
	return d.String()
}

// validateWarnings checks for non-fatal configuration issues.
func validateWarnings(cfg *Config) []ValidationResult {
	var results []ValidationResult

	for _, key := range cfg.RemovedKeys {
		results = append(results, ValidationResult{"warn", key, "this setting was removed and is ignored; delete it from the config"})
	}
	if d, err := time.ParseDuration(cfg.Alerts.BlockDigest.Interval); err == nil && d > 0 && d < minBlockDigestInterval {
		results = append(results, ValidationResult{"warn", "alerts.block_digest.interval", fmt.Sprintf("%s is below the 1m minimum and runs as 1m; raise it in the config", cfg.Alerts.BlockDigest.Interval)})
	}
	if raw := cfg.AutoResponse.PermBlockInterval; cfg.AutoResponse.PermBlock {
		// Mirrors the clamp in PermBlockIntervalDuration; a warning, never an error, so old configs start.
		if d, err := time.ParseDuration(raw); err == nil && d > admission.HistoryRetention {
			h := fmt.Sprintf("%dh", int(admission.HistoryRetention.Hours()))
			results = append(results, ValidationResult{"warn", "auto_response.permblock_interval", fmt.Sprintf("%s is longer than the %s history admission keeps; admission counts repeat offenses over %s", raw, h, h)})
		}
		if msg := permBlockUnreachable(cfg); msg != "" {
			results = append(results, ValidationResult{"warn", "auto_response.permblock_interval", msg})
		}
	}
	if raw := cfg.AutoResponse.NetBlockWindow; cfg.AutoResponse.NetBlock {
		// Mirrors the clamp in NetBlockWindowDuration; a warning, never an error, so old configs start.
		if d, err := time.ParseDuration(raw); err == nil && d > admission.HistoryRetention {
			h := fmt.Sprintf("%dh", int(admission.HistoryRetention.Hours()))
			results = append(results, ValidationResult{"warn", "auto_response.netblock_window", fmt.Sprintf("%s is longer than the %s history admission keeps; admission counts blocked addresses over %s", raw, h, h)})
		}
	}

	// Never an error: old configs must start, and Settings cannot edit the
	// list, so refusing there would only block unrelated detection edits.
	if cfg.BPFEnforcement.Enabled && cfg.BPFEnforcement.DirectSMTPEgress {
		if _, ignored := cfg.SMTPEnforcePorts(); len(ignored) > 0 {
			results = append(results, ValidationResult{"warn", "detection.direct_smtp_egress.ports", fmt.Sprintf("the kernel can deny at most %d ports; connections to %v are reported but not denied", MaxSMTPEnforcePorts, ignored)})
		}
	}

	// GeoIP credentials set but auto_update explicitly false
	if cfg.GeoIP.AccountID != "" && cfg.GeoIP.LicenseKey != "" {
		if cfg.GeoIP.AutoUpdate != nil && !*cfg.GeoIP.AutoUpdate {
			results = append(results, ValidationResult{"warn", "geoip", "GeoIP credentials configured but auto_update is disabled"})
		}
	}

	// Auto-response enabled but no actions
	if cfg.AutoResponse.Enabled {
		if !cfg.AutoResponse.KillProcesses && !cfg.AutoResponse.QuarantineFiles && !cfg.AutoResponse.BlockIPs {
			results = append(results, ValidationResult{"warn", "auto_response", "auto_response enabled but no actions configured (kill/quarantine/block all false)"})
		}
	}

	// Never an error: these switches acted in dry run before, and a host
	// upgraded with such a config has to start.
	if cfg.AutoResponseDryRunEnabled() {
		ar := cfg.AutoResponse
		var held []string
		for _, action := range []struct {
			key string
			on  bool
		}{
			{"quarantine_files", ar.Enabled && ar.QuarantineFiles},
			{"kill_processes", ar.Enabled && ar.KillProcesses},
			{"clean_htaccess", ar.Enabled && ar.CleanHtaccess},
			{"clean_database", ar.Enabled && ar.CleanDatabase},
			{"enforce_permissions", ar.Enabled && ar.EnforcePermissions},
			{"fix_wp_cron", ar.Enabled && ar.FixWPCron},
			{"copy_fail_kill_process", ar.CopyFailKillProcess},
		} {
			if action.on {
				held = append(held, action.key)
			}
		}
		if len(held) > 0 {
			results = append(results, ValidationResult{"warn", "auto_response.dry_run", fmt.Sprintf("dry run is on, so these actions are only recorded and change nothing: %s; set dry_run: false to enforce them", strings.Join(held, ", "))})
		}
	}

	// block_ips wants to mutate nftables, but the firewall engine that
	// would apply those rules is disabled or absent. Without this check
	// the daemon happily logs "auto-blocked" actions that never reach
	// the kernel, and operators only notice when attackers keep coming
	// back.
	if cfg.AutoResponse.Enabled && cfg.AutoResponse.BlockIPs {
		if cfg.Firewall == nil || !cfg.Firewall.Enabled {
			results = append(results, ValidationResult{"warn", "auto_response.block_ips", "auto-response wants to block IPs but firewall is disabled; blocks will be no-ops"})
		}
	}

	// A placeholder or malformed entry cannot provide a way back in.
	hasInfra := hasEffectiveInfraIPs(cfg)
	if !hasInfra {
		results = append(results, ValidationResult{"warn", "infra_ips", "no usable infra_ips configured in either top-level or firewall section"})
	}

	// Firewall enabled but no infra IPs (lockout risk)
	if cfg.Firewall != nil && cfg.Firewall.Enabled && !hasInfra {
		results = append(results, ValidationResult{"warn", "firewall", "firewall enabled but no usable infra_ips configured - risk of lockout"})
	}

	return results
}

// confdResults rejects integrity_exempt entries that can never match a
// fragment. The digest compares bare filenames, so a path, a glob or a file
// the loader would not merge leaves the operator believing a fragment is
// exempt while every rewrite of it still fails the next restart.
func confdResults(cfg *Config) []ValidationResult {
	var results []ValidationResult
	for _, entry := range cfg.ConfD.IntegrityExempt {
		if err := validateExemptFragmentName(entry); err != nil {
			results = append(results, ValidationResult{"error", "confd.integrity_exempt", err.Error()})
		}
	}
	return results
}

func validateExemptFragmentName(name string) error {
	if name == "" {
		return errors.New("entries must be conf.d fragment filenames, got an empty entry")
	}
	if strings.ContainsAny(name, `/\*?[`) || name == "." || name == ".." {
		return fmt.Errorf("%q is not a bare fragment filename; list the file name only, without directories or wildcards", name)
	}
	if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
		return fmt.Errorf("%q is not a .yaml or .yml fragment, so conf.d never loads it", name)
	}
	return nil
}

// firewallValueResults rejects firewall values the engine would otherwise
// accept and quietly reinterpret: a port outside 1-65535 cannot select the
// intended service, an inverted passive-FTP range opens nothing, and a
// port_flood proto that is not "udp" is treated as TCP no matter what the
// operator typed.
func firewallValueResults(fw *firewall.FirewallConfig) []ValidationResult {
	var results []ValidationResult

	for _, list := range []struct {
		field string
		ports []int
	}{
		{"firewall.tcp_in", fw.TCPIn},
		{"firewall.tcp_out", fw.TCPOut},
		{"firewall.udp_in", fw.UDPIn},
		{"firewall.udp_out", fw.UDPOut},
		{"firewall.tcp6_in", fw.TCP6In},
		{"firewall.tcp6_out", fw.TCP6Out},
		{"firewall.required_tcp_out", fw.RequiredTCPOut},
		{"firewall.udp6_in", fw.UDP6In},
		{"firewall.udp6_out", fw.UDP6Out},
		{"firewall.restricted_tcp", fw.RestrictedTCP},
		{"firewall.drop_nolog", fw.DropNoLog},
		{"firewall.smtp_ports", fw.SMTPPorts},
	} {
		for _, port := range list.ports {
			if !validPort(port) {
				results = append(results, ValidationResult{"error", list.field,
					fmt.Sprintf("port %d is out of range (1-65535)", port)})
			}
		}
	}

	if fw.SMTPBlock && len(fw.SMTPPorts) == 0 {
		results = append(results, ValidationResult{"warn", "firewall.smtp_ports",
			"smtp_block is on but no port is listed, so outgoing mail is not restricted"})
	}

	// The engine only builds the range rule when both ends are set, so a
	// half-configured range is silently inert rather than wrong.
	if fw.PassiveFTPStart != 0 || fw.PassiveFTPEnd != 0 {
		if !validPort(fw.PassiveFTPStart) {
			results = append(results, ValidationResult{"error", "firewall.passive_ftp_start",
				fmt.Sprintf("port %d is out of range (1-65535)", fw.PassiveFTPStart)})
		}
		if !validPort(fw.PassiveFTPEnd) {
			results = append(results, ValidationResult{"error", "firewall.passive_ftp_end",
				fmt.Sprintf("port %d is out of range (1-65535)", fw.PassiveFTPEnd)})
		}
		if validPort(fw.PassiveFTPStart) && validPort(fw.PassiveFTPEnd) && fw.PassiveFTPStart > fw.PassiveFTPEnd {
			results = append(results, ValidationResult{"error", "firewall.passive_ftp_start",
				fmt.Sprintf("passive FTP range starts at %d but ends at %d", fw.PassiveFTPStart, fw.PassiveFTPEnd)})
		}
	}

	for _, code := range fw.CountryBlock {
		if !validCountryCode(code) {
			results = append(results, ValidationResult{"error", "firewall.country_block",
				fmt.Sprintf("%q is not a two-letter ISO country code", code)})
		}
	}

	for i, pf := range fw.PortFlood {
		switch {
		case !validPort(pf.Port):
			results = append(results, ValidationResult{"error", "firewall.port_flood",
				fmt.Sprintf("entry %d: port %d is out of range (1-65535)", i, pf.Port)})
		// The case handling is deliberately asymmetric. The engine selects UDP
		// with an exact `Proto == "udp"` match and treats every other value as
		// TCP, so "TCP" resolves to the protocol the operator meant and is
		// safe to accept, while "UDP" would silently become TCP and must be
		// rejected. Do not "tidy" this into a single case-insensitive compare.
		case pf.Proto != "" && !strings.EqualFold(pf.Proto, "tcp") && pf.Proto != "udp":
			results = append(results, ValidationResult{"error", "firewall.port_flood",
				fmt.Sprintf("entry %d: proto %q must be \"tcp\" or lowercase \"udp\"", i, pf.Proto)})
		case pf.Hits <= 0:
			results = append(results, ValidationResult{"error", "firewall.port_flood",
				fmt.Sprintf("entry %d: hits must be > 0, got %d", i, pf.Hits)})
		case pf.Seconds <= 0:
			results = append(results, ValidationResult{"error", "firewall.port_flood",
				fmt.Sprintf("entry %d: seconds must be > 0, got %d", i, pf.Seconds)})
		}
	}

	if fw.DenyTempIPLimitNegative {
		results = append(results, ValidationResult{"warn", "firewall.deny_temp_ip_limit",
			"a negative value is read as 0, which sets no limit on temporary blocks; set 0 or a positive limit"})
	}

	results = append(results, outAllowResults(fw)...)
	results = append(results, protocolAllowResults(fw)...)
	results = append(results, inAllowResults(fw)...)

	return results
}

// inAllowResults validates firewall.tcp_in_allow. The engine renders nothing
// for an entry or source it cannot scope, and that silence reads as a port
// that just does not answer, so every shape error is reported.
func inAllowResults(fw *firewall.FirewallConfig) []ValidationResult {
	var results []ValidationResult
	for i, r := range fw.TCPInAllow {
		if !validPort(r.Port) {
			results = append(results, ValidationResult{"error", "firewall.tcp_in_allow",
				fmt.Sprintf("entry %d: port %d is out of range (1-65535)", i, r.Port)})
		}
		prefix := fmt.Sprintf("entry %d (port %d)", i, r.Port)
		if len(r.Sources) == 0 {
			results = append(results, ValidationResult{"error", "firewall.tcp_in_allow",
				fmt.Sprintf("%s: sources is required; list the addresses that may reach the port", prefix)})
		}
		for _, source := range r.Sources {
			network, err := firewall.ParseOutAllowDst(source)
			if err != nil {
				results = append(results, ValidationResult{"error", "firewall.tcp_in_allow",
					fmt.Sprintf("%s: source %q is not an IP address or CIDR", prefix, source)})
				continue
			}
			if ones, _ := network.Mask.Size(); ones == 0 {
				results = append(results, ValidationResult{"error", "firewall.tcp_in_allow",
					fmt.Sprintf("%s: source %q matches every address; open the port in tcp_in instead", prefix, source)})
				continue
			}
			if network.IP.To4() == nil && !fw.IPv6 {
				results = append(results, ValidationResult{"warn", "firewall.tcp_in_allow",
					fmt.Sprintf("%s: IPv6 source %q emits no rule while firewall.ipv6 is off", prefix, source)})
			}
		}
	}
	return results
}

// A scoped port can be deliberately private even when only one family may connect.
func inAllowScoped(fw *firewall.FirewallConfig, port int) bool {
	return inAllowScopedOn(fw, port, true, true)
}

func inAllowScopedOn(fw *firewall.FirewallConfig, port int, v4, v6 bool) bool {
	for _, r := range fw.TCPInAllow {
		if r.Port != port {
			continue
		}
		for _, source := range r.Networks(fw.IPv6) {
			isV4 := source.IP.To4() != nil
			if (isV4 && v4) || (!isV4 && v6) {
				return true
			}
		}
	}
	return false
}

// protocolAllowResults validates firewall.protocol_allow. The engine renders
// nothing for an entry it cannot scope, and for VRRP that silence is both
// members claiming the shared address, so every shape error is reported.
func protocolAllowResults(fw *firewall.FirewallConfig) []ValidationResult {
	var results []ValidationResult
	names := firewall.ProtocolAllowNames()
	for i, r := range fw.ProtocolAllow {
		prefix := fmt.Sprintf("entry %d (protocol %q)", i, r.Protocol)
		if !slices.Contains(names, r.Protocol) {
			results = append(results, ValidationResult{"error", "firewall.protocol_allow",
				fmt.Sprintf("%s: unknown protocol; supported: %s (tcp, udp and icmp have their own keys)", prefix, strings.Join(names, ", "))})
		}
		if len(r.Peers) == 0 {
			results = append(results, ValidationResult{"error", "firewall.protocol_allow",
				fmt.Sprintf("%s: peers is required; list the addresses of the other members", prefix)})
		}
		for _, peer := range r.Peers {
			network, err := firewall.ParseOutAllowDst(peer)
			if err != nil {
				results = append(results, ValidationResult{"error", "firewall.protocol_allow",
					fmt.Sprintf("%s: peer %q is not an IP address or CIDR", prefix, peer)})
				continue
			}
			if ones, _ := network.Mask.Size(); ones == 0 {
				results = append(results, ValidationResult{"error", "firewall.protocol_allow",
					fmt.Sprintf("%s: peer %q matches every address; list the members", prefix, peer)})
			}
		}
	}
	return results
}

// outAllowResults validates firewall.tcp_out_allow. A malformed entry emits no
// nftables rule at all, so every shape error is reported rather than left to
// fail open as "the fetch just does not work".
func outAllowResults(fw *firewall.FirewallConfig) []ValidationResult {
	var results []ValidationResult
	for i, r := range fw.TCPOutAllow {
		prefix := fmt.Sprintf("entry %d (dst %q)", i, r.Dst)

		network, err := firewall.ParseOutAllowDst(r.Dst)
		if err != nil {
			results = append(results, ValidationResult{"error", "firewall.tcp_out_allow",
				fmt.Sprintf("%s: %v", prefix, err)})
			continue
		}
		switch {
		case !validPort(r.PortStart):
			results = append(results, ValidationResult{"error", "firewall.tcp_out_allow",
				fmt.Sprintf("%s: port_start %d is out of range (1-65535)", prefix, r.PortStart)})
			continue
		case !validPort(r.PortEnd):
			results = append(results, ValidationResult{"error", "firewall.tcp_out_allow",
				fmt.Sprintf("%s: port_end %d is out of range (1-65535)", prefix, r.PortEnd)})
			continue
		case r.PortStart > r.PortEnd:
			results = append(results, ValidationResult{"error", "firewall.tcp_out_allow",
				fmt.Sprintf("%s: range starts at %d but ends at %d, so it matches nothing",
					prefix, r.PortStart, r.PortEnd)})
			continue
		}

		// The output chain emits the smtp_block drop before these rules, so an
		// overlap cannot actually bypass it. Rejected anyway: rule ordering
		// must not be the only guard between a config key and outbound mail.
		if fw.SMTPBlock {
			for _, port := range fw.SMTPPorts {
				if port >= r.PortStart && port <= r.PortEnd {
					results = append(results, ValidationResult{"error", "firewall.tcp_out_allow",
						fmt.Sprintf("%s: range %d-%d covers smtp port %d while smtp_block is on",
							prefix, r.PortStart, r.PortEnd, port)})
					break
				}
			}
		}

		if ones, bits := network.Mask.Size(); ones == 0 && bits > 0 {
			results = append(results, ValidationResult{"warn", "firewall.tcp_out_allow",
				fmt.Sprintf("%s: opens ports %d-%d (%d ports) to every destination; scope it to the hosts this server dials",
					prefix, r.PortStart, r.PortEnd, r.PortEnd-r.PortStart+1)})
		}

		if network.IP.To4() == nil && !fw.IPv6 {
			results = append(results, ValidationResult{"warn", "firewall.tcp_out_allow",
				fmt.Sprintf("%s: IPv6 destination emits no rule while firewall.ipv6 is off", prefix)})
		}
	}
	return results
}

// centralActions mirrors the action constants in internal/reporting, which
// this package cannot import: reporting depends on alert, and alert depends
// on config. TestCentralActionsMatchReportingConstants (external test package,
// so it may import both) fails if the two lists ever drift.
var centralActions = [...]string{"off", "challenge", "block_if_local_corroborated"}

// ValidCentralActions returns every central-intelligence action accepted by
// config validation.
func ValidCentralActions() []string {
	return append([]string(nil), centralActions[:]...)
}

// centralActionResults rejects an unrecognised central action. The consumer
// parses it with a default branch that resolves to "challenge", so a typo
// silently turns a corroborated-block policy into a challenge policy and the
// only trace is one daemon log line at startup.
func centralActionResults(cfg *Config) []ValidationResult {
	action := cfg.Reputation.Central.Action
	if action == "" {
		return nil
	}
	for _, valid := range centralActions {
		if action == valid {
			return nil
		}
	}
	return []ValidationResult{{"error", "reputation.central.action",
		fmt.Sprintf("invalid action %q: must be one of %s", action, strings.Join(centralActions[:], ", "))}}
}

// centralAuthTargetResults checks the report target named to sign central
// pulls. The puller sends that target's node identity, so it must be an
// Ed25519 node target on the same origin as set_url: a signed request never
// goes to a host the node does not report to.
func centralAuthTargetResults(cfg *Config) []ValidationResult {
	const field = "reputation.central.auth_target"
	name := cfg.Reputation.Central.AuthTarget
	if name == "" {
		return nil
	}
	matches := 0
	var target reportTargetFields
	for _, t := range cfg.Reputation.Report.Targets {
		if t.Name == name {
			matches++
			target = reportTargetFields{t.URL, t.Transport, t.NodeID, t.KeyID, t.KeyEnv}
		}
	}
	var msg string
	switch {
	case matches != 1:
		msg = fmt.Sprintf("%q must name exactly one reputation.report.targets entry, found %d", name, matches)
	case target.transport != "ed25519":
		msg = fmt.Sprintf("target %q must use transport ed25519", name)
	case target.nodeID == "" || target.keyID == "" || target.keyEnv == "":
		msg = fmt.Sprintf("target %q needs node_id, key_id and key_env", name)
	case !sameOrigin(target.url, cfg.Reputation.Central.SetURL):
		msg = fmt.Sprintf("target %q url and reputation.central.set_url must use the same scheme, host and port", name)
	default:
		return nil
	}
	return []ValidationResult{{"error", field, msg}}
}

type reportTargetFields struct {
	url, transport, nodeID, keyID, keyEnv string
}

// sameOrigin reports whether two URLs share scheme, host and port, with the
// scheme's default port filled in.
func sameOrigin(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil || !strings.EqualFold(ua.Scheme, ub.Scheme) {
		return false
	}
	hostA, portA, okA := urlDialTarget(a)
	hostB, portB, okB := urlDialTarget(b)
	if !okA || !okB || portA != portB {
		return false
	}
	// IPv6 spelling can vary, but zone identifiers name case-sensitive
	// interfaces and must not inherit DNS hostname case folding.
	addrA, ipErrA := netip.ParseAddr(hostA)
	addrB, ipErrB := netip.ParseAddr(hostB)
	if ipErrA == nil || ipErrB == nil {
		return ipErrA == nil && ipErrB == nil && addrA == addrB
	}
	return strings.EqualFold(hostA, hostB)
}

// blockAtSeverityResults rejects an unrecognised incident block threshold.
// The correlator matches "high" and "critical" and ignores anything else, so
// a typo leaves the operator believing incident blocking is armed when the
// hand-off can never fire.
func blockAtSeverityResults(cfg *Config) []ValidationResult {
	var results []ValidationResult
	for _, entry := range []struct {
		field string
		value string
	}{
		{"incidents.spray_suppression.block_at_severity", cfg.Incidents.SpraySuppression.BlockAtSeverity},
		{"incidents.auto_block.block_at_severity", cfg.Incidents.AutoBlock.BlockAtSeverity},
	} {
		if entry.value == "" {
			continue
		}
		switch strings.ToLower(entry.value) {
		case "high", "critical":
		default:
			results = append(results, ValidationResult{"error", entry.field,
				fmt.Sprintf("invalid severity %q: must be \"high\" or \"critical\" (empty disables blocking)", entry.value)})
		}
	}
	return results
}

func validPort(p int) bool { return p >= 1 && p <= 65535 }

func validCountryCode(code string) bool {
	if len(code) != 2 {
		return false
	}
	region, err := language.ParseRegion(code)
	return err == nil && region.IsCountry()
}

// limitSummary renders a firewall limit for operator-facing output so a
// disabled protection reads as "disabled" instead of as a bare 0 that looks
// like a missing value.
func limitSummary(v int) string {
	if v == 0 {
		return "disabled"
	}
	return strconv.Itoa(v)
}

// firewallLockoutResults reports the ways an enabled firewall can cut the
// operator off from the host. The web UI runs the same checks before a save;
// running them here covers hand-edited csm.yaml, `csm doctor`, and daemon
// startup, which previously got no warning at all.
//
// These are warnings, never errors. Fronting the web UI with a reverse proxy
// or reaching it over a VPN are legitimate reasons to leave the port out of
// tcp_in, and validation must not refuse a deliberate configuration.
func firewallLockoutResults(cfg *Config) []ValidationResult {
	fw := cfg.Firewall
	if fw == nil || !fw.Enabled {
		return nil
	}

	var results []ValidationResult
	hasInfra := hasEffectiveInfraIPs(cfg)
	port, portKnown := webUIListenPort(cfg.WebUI.Listen)

	// Naming the port in restricted_tcp is how an operator asks for an
	// infra-only service, and the infra accept rule matches before any port
	// rule, so such a port stays reachable without appearing in tcp_in. The
	// shipped defaults ship exactly this pair; warning about it would make
	// every stock install report WARN. Without infra_ips there is nothing left
	// to reach it from, so the warning still stands.
	infraOnly := portKnown && hasInfra && containsPort(fw.RestrictedTCP, port)
	// A port opened to chosen sources in tcp_in_allow is as deliberate.
	infraOnly = infraOnly || (portKnown && inAllowScoped(fw, port))

	checkWebUIPorts := cfg.WebUI.Enabled && portKnown && !infraOnly && !inPassiveFTPRange(fw, port)
	if checkWebUIPorts && !containsPort(fw.TCPIn, port) {
		results = append(results, ValidationResult{"warn", "firewall.tcp_in",
			fmt.Sprintf("web UI listens on %d but tcp_in does not allow it; the next firewall apply drops new web UI connections", port)})
	}
	// A non-empty tcp6_in overrides tcp_in. When empty, IPv6 inherits tcp_in,
	// so the IPv4 check above already covers the effective port policy.
	if checkWebUIPorts && fw.IPv6 && len(fw.TCP6In) > 0 && !containsPort(fw.TCP6In, port) {
		results = append(results, ValidationResult{"warn", "firewall.tcp6_in",
			fmt.Sprintf("IPv6 is managed and tcp6_in does not allow web UI port %d", port)})
	}

	// Only explicit IPv6 overrides can add an overlap absent from TCPIn.
	var exposed, unreachable []int
	for _, restricted := range fw.RestrictedTCP {
		if inPassiveFTPRange(fw, restricted) {
			exposed = append(exposed, restricted)
		} else if !hasInfra && !inAllowScoped(fw, restricted) &&
			(containsPort(fw.TCPIn, restricted) || (fw.IPv6 && containsPort(fw.TCP6In, restricted))) {
			unreachable = append(unreachable, restricted)
		}
	}
	if len(exposed) > 0 {
		ports, _ := portPhrase(exposed)
		results = append(results, ValidationResult{"warn", "firewall.restricted_tcp",
			fmt.Sprintf("the passive FTP range opens restricted %s to the public", ports)})
	}
	if len(unreachable) > 0 {
		ports, _ := portPhrase(unreachable)
		msg := fmt.Sprintf("restricted_tcp filters %s out of the public allow list and no usable infra_ips are configured", ports)
		if cfg.WebUI.Enabled && portKnown && containsPort(unreachable, port) {
			msg = fmt.Sprintf("web UI port %d is in restricted_tcp but no usable infra_ips are configured, so the web UI is reachable from nowhere", port)
		}
		results = append(results, ValidationResult{"warn", "firewall.restricted_tcp", msg})
	}

	return results
}

// sshdConfigPath is where the SSH lockout guard reads the listen ports from.
// It is a test hook, not an operator setting: sshd's own path is fixed.
var sshdConfigPath = sshdconf.DefaultPath

// SetSSHDConfigPath points the SSH lockout guard at another sshd config and
// returns a func restoring the previous path. Tests use it to stay hermetic;
// production always reads sshd's own path.
func SetSSHDConfigPath(path string) func() {
	previous := sshdConfigPath
	sshdConfigPath = path
	return func() { sshdConfigPath = previous }
}

// probeSSHLockout warns when an enabled firewall would not accept the ports
// sshd actually listens on.
//
// It reads the host, which is why it is a deep probe rather than part of
// Validate: the same csm.yaml must validate identically on any machine.
func probeSSHLockout(cfg *Config) []ValidationResult {
	fw := cfg.Firewall
	if fw == nil || !fw.Enabled {
		return nil
	}

	// No sshd config means no evidence of a listener. Falling back to the
	// compiled default here would warn on every host that does not run sshd.
	sshd := sshdconf.Parse(sshdconf.OSFS{}, sshdConfigPath)
	if !sshd.Present() {
		return nil
	}

	ipv4Ports, ipv6Ports := sshd.RemoteListenPorts()
	infraV4, infraV6 := infraSourceFamilies(firewall.MergeInfraIPs(cfg.InfraIPs, fw.InfraIPs))
	reachable := func(port int, public []int) bool {
		if publicTCPPortOpen(fw, port, public) {
			return true
		}
		// One matching source suffices for a deliberately scoped dual-stack port.
		_, v4 := slices.BinarySearch(ipv4Ports, port)
		_, v6 := slices.BinarySearch(ipv6Ports, port)
		v6 = v6 && fw.IPv6
		return inAllowScopedOn(fw, port, v4, v6) ||
			(containsPort(fw.RestrictedTCP, port) && ((v4 && infraV4) || (v6 && infraV6)))
	}
	var missingTCPIn, missingTCP6In []int
	for _, port := range ipv4Ports {
		if !reachable(port, fw.TCPIn) {
			missingTCPIn = append(missingTCPIn, port)
		}
	}
	if fw.IPv6 {
		for _, port := range ipv6Ports {
			if len(fw.TCP6In) == 0 {
				if !reachable(port, fw.TCPIn) && !containsPort(missingTCPIn, port) {
					missingTCPIn = append(missingTCPIn, port)
				}
			} else if !reachable(port, fw.TCP6In) {
				missingTCP6In = append(missingTCP6In, port)
			}
		}
	}

	var results []ValidationResult
	if len(missingTCPIn) > 0 {
		subject, pronoun := portPhrase(missingTCPIn)
		results = append(results, ValidationResult{"warn", "firewall.tcp_in",
			fmt.Sprintf("sshd listens on %s but the configured inbound TCP policy does not allow %s. Verify SSH access before applying the firewall.", subject, pronoun)})
	}
	if len(missingTCP6In) > 0 {
		subject, _ := portPhrase(missingTCP6In)
		results = append(results, ValidationResult{"warn", "firewall.tcp6_in",
			fmt.Sprintf("the configured IPv6 inbound TCP policy does not allow sshd %s. Verify IPv6 SSH access before applying the firewall.", subject)})
	}
	return results
}

// A DNS-managed infra name can resolve to either family by the next apply.
func infraSourceFamilies(entries []string) (v4, v6 bool) {
	for _, entry := range entries {
		network, err := firewall.ParseOutAllowDst(entry)
		if err != nil {
			if validHostname(entry) {
				return true, true
			}
			continue
		}
		if network.IP.To4() != nil {
			v4 = true
		} else {
			v6 = true
		}
	}
	return v4, v6
}

// portPhrase renders a port list plus the pronoun that agrees with it.
func portPhrase(ports []int) (subject, pronoun string) {
	sort.Ints(ports)
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, strconv.Itoa(p))
	}
	if len(parts) == 1 {
		return "port " + parts[0], "it"
	}
	return "ports " + strings.Join(parts, ", "), "them"
}

// webUIListenPort extracts the port from a host:port listen string, falling
// back to the shipped default when the field is unset.
func webUIListenPort(listen string) (int, bool) {
	if listen == "" {
		listen = "0.0.0.0:9443"
	}
	_, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return 0, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return 0, false
	}
	return port, true
}

func containsPort(ports []int, want int) bool {
	for _, p := range ports {
		if p == want {
			return true
		}
	}
	return false
}

// ValidateDeep performs connectivity probes against configured services.
// It does NOT call Validate(); the caller should invoke both separately.
func ValidateDeep(cfg *Config) []ValidationResult {
	var results []ValidationResult

	// State directory
	results = append(results, probeStatePath(cfg.StatePath)...)
	results = append(results, probeStatePathSandbox(cfg.StatePath)...)

	// Signature rules directory
	if cfg.Signatures.RulesDir != "" {
		results = append(results, probeRulesDir(cfg.Signatures.RulesDir)...)
	}

	// SMTP
	if cfg.Alerts.Email.Enabled && cfg.Alerts.Email.SMTP != "" {
		results = append(results, probeSMTP(cfg.Alerts.Email.SMTP)...)
	}

	// ClamAV socket
	if cfg.EmailAV.Enabled && cfg.EmailAV.ClamdSocket != "" {
		results = append(results, probeClamd(cfg.EmailAV.ClamdSocket)...)
	}

	// TLS cert/key (only when custom paths set)
	if cfg.WebUI.TLSCert != "" {
		if _, err := os.Stat(cfg.WebUI.TLSCert); err != nil {
			results = append(results, ValidationResult{"error", "webui.tls_cert", fmt.Sprintf("file not found: %s", cfg.WebUI.TLSCert)})
		} else {
			results = append(results, ValidationResult{"ok", "webui.tls_cert", cfg.WebUI.TLSCert})
		}
	}
	if cfg.WebUI.TLSKey != "" {
		if _, err := os.Stat(cfg.WebUI.TLSKey); err != nil {
			results = append(results, ValidationResult{"error", "webui.tls_key", fmt.Sprintf("file not found: %s", cfg.WebUI.TLSKey)})
		} else {
			results = append(results, ValidationResult{"ok", "webui.tls_key", cfg.WebUI.TLSKey})
		}
	}

	// Webhook
	if cfg.Alerts.Webhook.Enabled && cfg.Alerts.Webhook.URL != "" {
		results = append(results, probeWebhook(cfg.Alerts.Webhook.URL)...)
	}

	// GeoIP database files
	if cfg.GeoIP.AccountID != "" && cfg.GeoIP.LicenseKey != "" && len(cfg.GeoIP.Editions) > 0 {
		results = append(results, probeGeoIPDBs(cfg.StatePath, cfg.GeoIP.Editions, "error", "")...)
	}

	// SSH reachability and open connections under the configured firewall policy
	results = append(results, probeSSHLockout(cfg)...)
	results = append(results, probeOpenConnections(cfg)...)
	results = append(results, probeSMTPBlock(cfg)...)

	return results
}

// ValidateDeepSection runs only the deep probes relevant to the named
// section, so a save to section X does not fail on an unrelated probe
// for section Y. Section names match the webui settings schema IDs.
//
// For any section without deep probes, returns nil.
func ValidateDeepSection(cfg *Config, section string) []ValidationResult {
	switch section {
	case "advisories":
		// The URL is editable in Settings. The verification key is set in YAML.
		if cfg.AdvisoriesEnabled() && cfg.advisoryMirrorNeedsKey() {
			return []ValidationResult{{"error", "advisories.url", "set advisories.signing_key in csm.yaml or a drop-in for a custom mirror, or clear the URL to use the project feed"}}
		}
	case "alerts":
		var results []ValidationResult
		if cfg.Alerts.Email.Enabled {
			results = append(results, smtpCAFileResults(cfg, "error")...)
		}
		if cfg.Alerts.Email.Enabled && cfg.Alerts.Email.SMTP != "" {
			results = append(results, probeSMTP(cfg.Alerts.Email.SMTP)...)
		}
		if cfg.Alerts.Webhook.Enabled && cfg.Alerts.Webhook.URL != "" {
			results = append(results, probeWebhook(cfg.Alerts.Webhook.URL)...)
		}
		return results
	case "email_av":
		results := scanTimeoutResults(cfg, "error")
		if cfg.EmailAV.Enabled && cfg.EmailAV.ClamdSocket != "" {
			results = append(results, probeClamd(cfg.EmailAV.ClamdSocket)...)
		}
		return results
	case "geoip":
		if cfg.GeoIP.AccountID != "" && cfg.GeoIP.LicenseKey != "" && len(cfg.GeoIP.Editions) > 0 {
			// The credentials being saved are what downloads the databases.
			return probeGeoIPDBs(cfg.StatePath, cfg.GeoIP.Editions, "warn", "; restart CSM to download it, or run csm update-geoip after the save")
		}
	case "infra_ips":
		return infraIPEntryResults("error", "infra_ips", cfg.InfraIPs)
	case "firewall":
		return slices.Concat(probeSSHLockout(cfg), probeOpenConnections(cfg), probeSMTPBlock(cfg))
	case "php_shield":
		return phpShieldExemptAccountResults(cfg, "error")
	case "challenge":
		// probeListenPortAvailable is not yet implemented in this codebase.
		// When added, append it here. Settings save is where a new proxy
		// entry is typed, so an unusable one is refused there.
		return unusableTrustedProxyResults("error", "challenge.trusted_proxies", cfg.Challenge.TrustedProxies)
	}
	return nil
}

// scanTimeoutResults reports a timeout that leaves no time to scan. Load only
// warns, so an existing config still starts; Settings save refuses.
func scanTimeoutResults(cfg *Config, level string) []ValidationResult {
	if d, err := time.ParseDuration(cfg.EmailAV.ScanTimeout); err != nil || d > 0 {
		return nil
	}
	return []ValidationResult{{level, "email_av.scan_timeout", fmt.Sprintf("must be more than zero (got %s); CSM uses %s", cfg.EmailAV.ScanTimeout, defaultScanTimeout)}}
}

// infraIPEntryResults reports entries that can never match an address. CSM
// skips them, so the host they were meant to protect can be blocked. It also
// reports an entry that matches a whole address family. Load only
// warns, so a config an older release accepted still starts; Settings save
// refuses. firewall.infra_ips is not in the Settings page, so it only warns: an
// error would block every other firewall edit there.
func infraIPEntryResults(level, field string, entries []string) []ValidationResult {
	var results []ValidationResult
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" || validHostname(entry) {
			continue
		}
		network, err := firewall.ParseOutAllowDst(entry)
		if err != nil {
			results = append(results, ValidationResult{level, field, fmt.Sprintf("%q is not an IP address, CIDR range or hostname, so it protects nothing", entry)})
			continue
		}
		if ones, _ := network.Mask.Size(); ones == 0 {
			family := "IPv4"
			if network.IP.To4() == nil {
				family = "IPv6"
			}
			results = append(results, ValidationResult{level, field, fmt.Sprintf("%q covers every %s address, so CSM can block none of them and the firewall accepts them on every port", entry, family)})
		}
	}
	return results
}

// A resolver can look up names with a numeric final label. Keep dotted
// numbers and numeric address ranges out of the hostname fallback.
func validHostname(name string) bool {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	if len(labels) == 1 {
		return strings.Trim(name, "0123456789") != ""
	}
	return strings.Trim(name, "0123456789.-") != ""
}

// phpShieldExemptAccountResults reports names that cannot be a hosting
// account. Load only warns, so a config an older release accepted still
// starts; Settings save refuses.
func phpShieldExemptAccountResults(cfg *Config, level string) []ValidationResult {
	var results []ValidationResult
	for _, name := range cfg.PHPShield.ExemptAccounts {
		if !phpshield.ValidAccountName(name) {
			results = append(results, ValidationResult{level, "php_shield.exempt_accounts", fmt.Sprintf("%q is not an account name", name)})
		}
	}
	return results
}

// systemdUnitFile is the installed service unit the sandbox probe reads.
var systemdUnitFile = "/etc/systemd/system/csm.service"

// probeStatePathSandbox checks that the daemon, not just this CLI process,
// can write state_path: under ProtectSystem=strict only StateDirectory and
// ReadWritePaths grants are writable, and a state_path outside them makes
// the daemon crash-loop on its first write while validate passes.
func probeStatePathSandbox(statePath string) []ValidationResult {
	unit, err := readSystemdUnitAndDropIns(systemdUnitFile)
	if err != nil {
		return nil
	}
	covered, known := unitCoversStatePath(unit, statePath)
	if !known || covered {
		return nil
	}
	return []ValidationResult{{"error", "state_path", fmt.Sprintf("%s is not writable under the service unit's ProtectSystem and ReadWritePaths settings (unit: %s)", statePath, systemdUnitFile)}}
}

// #nosec G304 -- path is the installed service unit's package-constant path,
// and the drop-ins come from globbing that unit's own .d directory.
func readSystemdUnitAndDropIns(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var unit strings.Builder
	unit.Write(data)
	matches, err := filepath.Glob(filepath.Join(path+".d", "*.conf"))
	if err != nil {
		return "", err
	}
	for _, dropIn := range matches {
		data, err = os.ReadFile(dropIn)
		if err != nil {
			return "", err
		}
		unit.WriteByte('\n')
		unit.Write(data)
	}
	return unit.String(), nil
}

// unitCoversStatePath parses a systemd unit and reports whether statePath
// is writable to the service: covered is true when ProtectSystem is not
// strict or the path sits under a StateDirectory or ReadWritePaths grant;
// known is false when the unit text carries no sandbox directives at all.
func unitCoversStatePath(unit, statePath string) (covered, known bool) {
	statePath = filepath.Clean(statePath)
	protectSystem := "false"
	var stateGrants, pathGrants []string
	section := ""
	for _, raw := range systemdLogicalLines(unit) {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		if section != "service" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch key {
		case "ProtectSystem":
			known = true
			protectSystem = strings.ToLower(strings.Trim(value, "\"'"))
		case "StateDirectory":
			known = true
			if value == "" {
				stateGrants = nil
				continue
			}
			words, valid := splitSystemdWords(value)
			if !valid {
				continue
			}
			for _, name := range words {
				name, _, _ = strings.Cut(name, ":")
				if name != "" {
					stateGrants = append(stateGrants, filepath.Join("/var/lib", name))
				}
			}
		case "ReadWritePaths":
			known = true
			if value == "" {
				pathGrants = nil
				continue
			}
			words, valid := splitSystemdWords(value)
			if !valid {
				continue
			}
			for _, p := range words {
				p = strings.TrimLeft(p, "-+!")
				if p != "" {
					pathGrants = append(pathGrants, filepath.Clean(p))
				}
			}
		}
	}
	if !known {
		return false, false
	}
	for _, g := range append(stateGrants, pathGrants...) {
		if pathContains(g, statePath) {
			return true, true
		}
	}
	switch protectSystem {
	case "strict":
		return false, true
	case "full":
		return !pathUnderAny(statePath, "/usr", "/boot", "/efi", "/etc"), true
	case "true", "yes":
		return !pathUnderAny(statePath, "/usr", "/boot", "/efi"), true
	default:
		return true, true
	}
}

func systemdLogicalLines(unit string) []string {
	var lines []string
	var logical strings.Builder
	for _, raw := range strings.Split(unit, "\n") {
		raw = strings.TrimSuffix(raw, "\r")
		trailingSlashes := 0
		for i := len(raw) - 1; i >= 0 && raw[i] == '\\'; i-- {
			trailingSlashes++
		}
		continued := trailingSlashes%2 == 1
		if continued {
			raw = raw[:len(raw)-1]
		}
		logical.WriteString(raw)
		if continued {
			logical.WriteByte(' ')
			continue
		}
		lines = append(lines, logical.String())
		logical.Reset()
	}
	if logical.Len() > 0 {
		lines = append(lines, logical.String())
	}
	return lines
}

func splitSystemdWords(value string) ([]string, bool) {
	var words []string
	var word strings.Builder
	var quote byte
	escaped := false
	flush := func() {
		if word.Len() > 0 {
			words = append(words, word.String())
			word.Reset()
		}
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if escaped {
			word.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				word.WriteByte(c)
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == ' ' || c == '\t' {
			flush()
			continue
		}
		word.WriteByte(c)
	}
	if escaped {
		word.WriteByte('\\')
	}
	if quote != 0 {
		return nil, false
	}
	flush()
	return words, true
}

func pathContains(parent, child string) bool {
	return safepath.Within(child, parent)
}

func pathUnderAny(path string, roots ...string) bool {
	for _, root := range roots {
		if pathContains(root, path) {
			return true
		}
	}
	return false
}

// probeStatePath checks that the state directory exists and is writable.
func probeStatePath(path string) []ValidationResult {
	info, err := os.Stat(path)
	if err != nil {
		return []ValidationResult{{"error", "state_path", fmt.Sprintf("directory not found: %s", path)}}
	}
	if !info.IsDir() {
		return []ValidationResult{{"error", "state_path", fmt.Sprintf("not a directory: %s", path)}}
	}

	probe := filepath.Join(path, ".csm-validate-probe")
	// #nosec G304 -- filepath.Join under operator-configured statePath.
	f, err := os.Create(probe)
	if err != nil {
		return []ValidationResult{{"error", "state_path", fmt.Sprintf("directory not writable: %s", path)}}
	}
	f.Close()
	_ = os.Remove(probe)

	return []ValidationResult{{"ok", "state_path", path}}
}

// probeRulesDir checks that the rules directory exists and contains rule files.
func probeRulesDir(path string) []ValidationResult {
	info, err := os.Stat(path)
	if err != nil {
		return []ValidationResult{{"error", "signatures.rules_dir", fmt.Sprintf("directory not found: %s", path)}}
	}
	if !info.IsDir() {
		return []ValidationResult{{"error", "signatures.rules_dir", fmt.Sprintf("not a directory: %s", path)}}
	}

	// Check for rule files
	for _, pattern := range []string{"*.yaml", "*.yml", "*.yar", "*.yara"} {
		matches, _ := filepath.Glob(filepath.Join(path, pattern))
		if len(matches) > 0 {
			return []ValidationResult{{"ok", "signatures.rules_dir", fmt.Sprintf("%s (%d rule files)", path, len(matches))}}
		}
	}

	return []ValidationResult{{"error", "signatures.rules_dir", fmt.Sprintf("no rule files (.yaml/.yml/.yar/.yara) found in %s", path)}}
}

// probeSMTP attempts a TCP dial to the SMTP server.
func probeSMTP(raw string) []ValidationResult {
	addr := SMTPRelayAddress(raw)
	if addr == "" {
		return []ValidationResult{{"error", "alerts.email.smtp", invalidSMTPRelay}}
	}
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return []ValidationResult{{"error", "alerts.email.smtp", fmt.Sprintf("cannot connect to %s: %v", addr, err)}}
	}
	_ = conn.Close()
	return []ValidationResult{{"ok", "alerts.email.smtp", fmt.Sprintf("connected to %s", addr)}}
}

// probeClamd attempts to connect to the ClamAV unix socket, falling back to the
// well-known locations so a host whose setting names the wrong path is told
// which one actually answers instead of only that mail is not being scanned.
func probeClamd(socket string) []ValidationResult {
	resolved, discovered := ResolveClamdSocket(socket)
	if !discovered && socket != "" && !clamdSocketTrusted(socket) {
		return []ValidationResult{{"error", "email_av.clamd_socket", fmt.Sprintf(
			"%s is in a directory other accounts can write to, so what answers there is not necessarily clamd; move the socket somewhere only root or the clamd service account can write",
			socket)}}
	}
	conn, err := net.DialTimeout("unix", resolved, 3*time.Second)
	if err != nil {
		return []ValidationResult{{"error", "email_av.clamd_socket", fmt.Sprintf("cannot connect to %s: %v", resolved, err)}}
	}
	_ = conn.Close()
	if discovered {
		return []ValidationResult{{"warn", "email_av.clamd_socket", fmt.Sprintf(
			"nothing is listening on the configured %s; using %s, which is answering. Set clamd_socket to it so the fallback is not needed",
			socket, resolved)}}
	}
	return []ValidationResult{{"ok", "email_av.clamd_socket", fmt.Sprintf("connected to %s", resolved)}}
}

// probeWebhook performs an HTTP HEAD request to verify the webhook endpoint is reachable.
// DNS/TCP/TLS failures are errors; HTTP status codes (even 401/403/404/405) mean reachable.
func probeWebhook(rawURL string) []ValidationResult {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Head(rawURL)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return []ValidationResult{{"error", "alerts.webhook.url", fmt.Sprintf("cannot reach %s: %v", RedactURL(rawURL), err)}}
	}
	resp.Body.Close()
	return []ValidationResult{{"ok", "alerts.webhook.url", fmt.Sprintf("reachable (HTTP %d)", resp.StatusCode)}}
}

// validateBrowserOrigin checks that raw has the shape of a browser Origin
// header value the web UI can match: https://host[:port] and nothing else.
func validateBrowserOrigin(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("parse: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("must be an https origin")
	}
	if u.Hostname() == "" {
		return fmt.Errorf("missing host")
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("must be a bare https://host[:port] origin")
	}
	return nil
}

func validateSignatureURL(raw string, allowTemplates bool) error {
	candidate := strings.TrimSpace(raw)
	if allowTemplates {
		candidate = sampleSignatureURLTemplate(candidate)
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return fmt.Errorf("parse: %w", err)
	}
	// Signed content and the rollback guard bound what a tampered download
	// can do, but a plain-http mirror still hands an on-path attacker every
	// old signed release to replay and every request to observe.
	if strings.ToLower(u.Scheme) != "https" {
		return fmt.Errorf("signatures URL must be an https URL")
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("missing host in %q", raw)
	}
	return validateSignaturesHost(host)
}

func (cfg *Config) advisoryMirrorNeedsKey() bool {
	return cfg.Advisories.SigningKey == "" && !cfg.usesProjectAdvisoryFeed()
}

func validateAdvisories(cfg *Config) []ValidationResult {
	var results []ValidationResult
	fail := func(field, message string) {
		results = append(results, ValidationResult{"error", "advisories." + field, message})
	}
	a := cfg.Advisories
	if a.URL != "" {
		if err := validateSignatureURL(a.URL, true); err != nil {
			fail("url", err.Error())
		} else if !strings.Contains(a.URL, "/{version}/") {
			fail("url", "must hold a {version} directory, with a file named latest beside the versions")
		} else if cfg.AdvisoriesEnabled() && cfg.advisoryMirrorNeedsKey() {
			results = append(results, ValidationResult{"warn", "advisories.signing_key", "CSM will not contact the custom advisory mirror without its public key"})
		}
	}
	if a.SigningKey != "" {
		if key, err := hex.DecodeString(a.SigningKey); err != nil || len(key) != ed25519.PublicKeySize {
			fail("signing_key", "must be a 64-character hex Ed25519 public key")
		}
	}
	if a.MaxAge != "" {
		if d, err := time.ParseDuration(a.MaxAge); err != nil || d <= 0 {
			fail("max_age", fmt.Sprintf("not a positive duration: %s", a.MaxAge))
		}
	}
	return results
}

func sampleSignatureURLTemplate(raw string) string {
	raw = strings.ReplaceAll(raw, "{tier}", "core")
	raw = strings.ReplaceAll(raw, "{version}", "v1.0.0")
	return raw
}

// validateSignaturesHost rejects URL hosts that point at loopback,
// link-local, or RFC1918 / ULA ranges. Scoped IPv6 literals are valid URL
// hosts, so use netip instead of net.ParseIP to keep the zone intact.
func validateSignaturesHost(host string) error {
	lower := strings.TrimSuffix(strings.ToLower(host), ".")
	if lower == "localhost" || lower == "localhost.localdomain" {
		return fmt.Errorf("signatures URL host %q is loopback; refuse for production downloads", host)
	}
	if addr, err := netip.ParseAddr(lower); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() {
			return fmt.Errorf("signatures URL host %s is loopback", host)
		}
		if addr.IsPrivate() {
			return fmt.Errorf("signatures URL host %s is RFC1918 / ULA private", host)
		}
		if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
			return fmt.Errorf("signatures URL host %s is link-local", host)
		}
		if addr.IsUnspecified() {
			return fmt.Errorf("signatures URL host %s is unspecified", host)
		}
	}
	return nil
}

// probeGeoIPDBs checks that expected GeoIP database files exist on disk. A
// missing one is reported at level, with advice added to the message.
func probeGeoIPDBs(statePath string, editions []string, level, advice string) []ValidationResult {
	var results []ValidationResult
	allOK := true
	for _, edition := range editions {
		dbPath := filepath.Join(statePath, "geoip", edition+".mmdb")
		if _, err := os.Stat(dbPath); err != nil {
			results = append(results, ValidationResult{level, "geoip", fmt.Sprintf("database not found: %s%s", dbPath, advice)})
			allOK = false
		}
	}
	if allOK {
		results = append(results, ValidationResult{"ok", "geoip", fmt.Sprintf("all %d edition databases present", len(editions))})
	}
	return results
}

// validateDOSExemptRanges checks each entry in the dos_exempt_ranges list.
// Per entry: whitespace is trimmed; empty entries are rejected; CIDR notation
// is parsed via net.ParseCIDR and default routes (/0) are rejected; bare IP
// addresses are accepted as /32 or /128 equivalents; anything else is an error.
// Each error string is prefixed with "firewall.dos_exempt_ranges[<i>]:".
func validateDOSExemptRanges(entries []string) []string {
	var errs []string
	for i, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			errs = append(errs, fmt.Sprintf("firewall.dos_exempt_ranges[%d]: empty entry", i))
			continue
		}
		if _, ipnet, err := net.ParseCIDR(entry); err == nil {
			ones, _ := ipnet.Mask.Size()
			if ones == 0 {
				errs = append(errs, fmt.Sprintf("firewall.dos_exempt_ranges[%d]: %s is a default route and cannot be used as an exempt range", i, entry))
			}
			continue
		}
		if net.ParseIP(entry) != nil {
			continue
		}
		errs = append(errs, fmt.Sprintf("firewall.dos_exempt_ranges[%d]: %q is not a valid CIDR or IP address", i, entry))
	}
	return errs
}

// validateFirewallConfig validates firewall fields that are checked at load
// time to prevent invalid configuration from reaching the daemon. It returns
// the first multi-error joined string so LoadBytes can return a single error.
func validateFirewallConfig(cfg *Config) error {
	if cfg.Firewall == nil {
		return nil
	}
	errs := validateDOSExemptRanges(cfg.Firewall.DOSExemptRanges)
	if _, err := firewall.ParseLocalPortLocks(cfg.Firewall.LocalPortLocks); err != nil {
		errs = append(errs, "firewall.local_port_locks: "+err.Error())
	}
	if len(errs) == 0 {
		return nil
	}
	return errors.New(strings.Join(errs, "; "))
}
