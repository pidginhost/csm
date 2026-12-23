package state

import (
	"maps"
	"strings"
)

// baselineAction is what a baseline does with a stored internal value.
type baselineAction int

const (
	// baselineKeep leaves the value as it is.
	baselineKeep baselineAction = iota
	// baselineRecord hides the value from the baseline scan, so the check
	// records the host as on its first run instead of reporting what changed
	// before the baseline. A value the scan did not record again comes back: the
	// check could not look, and forgetting its reference would hide a change.
	baselineRecord
	// baselineClear drops the value.
	baselineClear
)

// baselineRule decides what a baseline does with one internal key, or with
// every key below a prefix that ends in a colon.
type baselineRule struct {
	key    string
	action baselineAction
	// listedBy is the key a check records only after it listed the whole set. A
	// member that such a scan did not record is gone from the host. It must be
	// forgotten, or its return after the baseline would look known.
	listedBy string
	reason   string
}

// baselineRules covers every internal key of the state file. Reference values
// that checks keep in the database are not here, because a baseline does not
// touch the database: mail forwarders, mail filters, audited mail passwords and
// external scripts are recorded there under names that already identify the
// entry, so accepting one does not hide another.
var baselineRules = []baselineRule{
	{key: "_shadow_mtime", action: baselineRecord, reason: "reference for password changes"},
	{key: "_shadow_hash", action: baselineRecord, reason: "reference for password changes"},
	{key: "_shadow_user:", action: baselineRecord, reason: "reference that names the changed accounts"},
	{key: "_ssh_root_keys_hash", action: baselineRecord, reason: "reference for root SSH keys"},
	{key: "_ssh_user_keys:", action: baselineRecord, reason: "reference for account SSH keys; a file that returns is compared with its last content"},
	{key: "_whm_api_tokens_state", action: baselineRecord, reason: "reference for root API tokens"},
	{key: "_whm_api_tokens_hash", action: baselineRecord, listedBy: "_whm_api_tokens_state", reason: "older token reference, outdated once the token list is recorded"},
	{key: "_mysql_super_users", action: baselineRecord, reason: "reference for MySQL superusers"},
	{key: "_sshd_config_hash", action: baselineRecord, reason: "reference for the SSH server settings"},
	{key: "_sshd_passwordauthentication", action: baselineRecord, reason: "reference for the SSH server settings"},
	{key: "_sshd_permitrootlogin", action: baselineRecord, reason: "reference for the SSH server settings"},
	{key: "_crontab_root_hash", action: baselineRecord, reason: "reference for the root crontab"},
	{key: "_crond:_baseline_complete", action: baselineRecord, reason: "marks that every cron.d file is recorded"},
	{key: "_crond:", action: baselineRecord, listedBy: "_crond:_baseline_complete", reason: "reference for cron.d files"},
	{key: "_crond_schedule:", action: baselineRecord, listedBy: "_crond:_baseline_complete", reason: "schedule that belongs to a recorded cron.d file"},
	{key: "_sensitive_file_hash:__baseline_complete", action: baselineRecord, reason: "marks that the sensitive files are recorded; one the scan could not read is reported as new later"},
	{key: "_sensitive_file_hash:", action: baselineRecord, listedBy: "_sensitive_file_hash:__baseline_complete", reason: "reference for sensitive files"},
	{key: "_sensitive_file_schedule:", action: baselineRecord, listedBy: "_sensitive_file_hash:__baseline_complete", reason: "schedule that belongs to a recorded sensitive file"},
	{key: "_kmod_baseline_set", action: baselineRecord, reason: "marks that every kernel module is recorded"},
	{key: "_kmod:", action: baselineRecord, listedBy: "_kmod_baseline_set", reason: "reference for kernel modules"},
	{key: "_nftables_rules_hash", action: baselineRecord, reason: "reference for the firewall rules"},
	{key: "_dns_zone:", action: baselineRecord, reason: "reference for DNS zones"},
	{key: "_ssl_autossl_count", action: baselineRecord, reason: "reference for certificate logs"},
	{key: "_phpini:", action: baselineRecord, reason: "reference for account PHP settings"},
	{key: "_cmsadmin_baseline:v2:", action: baselineRecord, reason: "marks that every administrator of a site is recorded"},
	{key: "_cmsadmin:v2:", action: baselineRecord, reason: "administrators seen; the key does not name its site, so one the scan did not see stays known"},
	{key: "_pssuperadmin:v1:", action: baselineRecord, reason: "reference for PrestaShop promotions"},
	{key: "_site_dropped_known", action: baselineRecord, reason: "sites found; the baseline accepts that earlier ones are gone"},

	{key: "_kmod_last_scan", action: baselineKeep, reason: "time of the last module scan, not a reference"},
	{key: "_selfwrite:", action: baselineKeep, reason: "proves which file content CSM wrote; without it a CSM write looks foreign"},
	{key: "_ssh_login_follow", action: baselineKeep, reason: "log position; a reset would report logins from before the baseline again"},
	{key: "_ftp_fail_tracker", action: baselineKeep, reason: "log position and failure counts; a reset would hide an attack in progress"},
	{key: "_af_alg_last_seen", action: baselineKeep, reason: "log position; a reset would report every past event again"},
	{key: "_c2_sockets_seen", action: baselineKeep, reason: "time a connection was first seen, which names the observation"},
	{key: "_reputation_health:", action: baselineKeep, reason: "paces a daily reminder; a baseline must not repeat it"},
	{key: "_perf_wp_loopback", action: baselineKeep, reason: "request counts so far; a reset would delay the finding"},
	{key: "_perf_error_log_sizes", action: baselineKeep, reason: "sizes that give the growth rate shown in a finding"},
	{key: "_wpcron_scan_cursor", action: baselineKeep, reason: "position of a scan that takes several runs"},

	{key: "_throttle:", action: baselineClear, reason: "the next scan runs every check, so a new change does not wait out an interval"},
	{key: baselineAtMetaKey, action: baselineKeep, reason: "time CSM first started on this host"},
	{key: emailGateMetaKey, action: baselineKeep, reason: "marks the format of the alert state"},
}

// baselineRuleFor returns the rule of an internal key. An unknown key, as one a
// newer release left behind, has none and is kept.
func baselineRuleFor(key string) (rule baselineRule, ok bool) {
	for _, r := range baselineRules {
		if r.key == key {
			return r, true
		}
		if strings.HasSuffix(r.key, ":") && strings.HasPrefix(key, r.key) {
			rule, ok = r, true
		}
	}
	return rule, ok
}

func baselineRecords(key string, _ *Entry) bool {
	rule, _ := baselineRuleFor(key)
	return rule.action == baselineRecord
}

// BeginBaseline hides the reference values of the checks, so the scan that
// follows records the current host as known. SetBaseline ends it.
// AbandonBaseline undoes it. Until then the state file keeps the earlier
// values, so a daemon that stops halfway has lost nothing.
func (s *Store) BeginBaseline() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = s.durableEntriesLocked()
	s.baselinePrior = make(map[string]*Entry)
	for key, entry := range s.entries {
		if baselineRecords(key, entry) {
			s.baselinePrior[key] = entry
			delete(s.entries, key)
		}
	}
}

// AbandonBaseline restores the reference values from before a baseline that
// SetBaseline did not finish. It does nothing outside of one.
func (s *Store) AbandonBaseline() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = s.durableEntriesLocked()
	s.baselinePrior = nil
}

// durableEntriesLocked returns the entries as they are without an unfinished
// baseline.
func (s *Store) durableEntriesLocked() map[string]*Entry {
	if s.baselinePrior == nil {
		return s.entries
	}
	entries := maps.Clone(s.entries)
	maps.DeleteFunc(entries, baselineRecords)
	maps.Copy(entries, s.baselinePrior)
	return entries
}

// baselineInternalLocked returns the internal entries a finished baseline
// leaves.
func (s *Store) baselineInternalLocked() map[string]*Entry {
	entries := make(map[string]*Entry)
	for key, entry := range s.entries {
		if !strings.HasPrefix(key, "_") {
			continue
		}
		if rule, _ := baselineRuleFor(key); rule.action != baselineClear {
			entries[key] = entry
		}
	}
	for key, entry := range s.baselinePrior {
		if _, recorded := s.entries[key]; recorded {
			continue
		}
		rule, _ := baselineRuleFor(key)
		if _, listed := s.entries[rule.listedBy]; listed {
			continue
		}
		entries[key] = entry
	}
	return entries
}
