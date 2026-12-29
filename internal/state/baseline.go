package state

import (
	"errors"
	"maps"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/store"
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

// baselineRules covers the raw state file keys. Database writes for the
// same scan are staged in store.BaselineBatch.
var baselineRules = []baselineRule{
	{key: "_shadow_mtime", action: baselineRecord, reason: "reference for password changes"},
	{key: "_shadow_hash", action: baselineRecord, reason: "reference for password changes"},
	{key: "_shadow_user:", action: baselineRecord, listedBy: "_shadow_hash", reason: "reference that names the changed accounts"},
	{key: "_shadow_events", action: baselineRecord, reason: "log lines that already explained a password change"},
	{key: "_shadow_look", action: baselineRecord, reason: "log lines that can no longer explain a password change"},
	{key: "_ssh_root_keys_hash", action: baselineRecord, reason: "reference for root SSH keys"},
	{key: "_ssh_user_keys_complete", action: baselineRecord, reason: "marks a complete inventory of account SSH keys"},
	{key: "_ssh_user_keys:", action: baselineRecord, listedBy: "_ssh_user_keys_complete", reason: "reference for account SSH keys"},
	{key: "_whm_api_tokens_state", action: baselineRecord, reason: "reference for root API tokens"},
	{key: "_whm_api_tokens_hash", action: baselineRecord, listedBy: "_whm_api_tokens_state", reason: "older token reference, outdated once the token list is recorded"},
	{key: "_mysql_super_users", action: baselineRecord, reason: "reference for MySQL superusers"},
	{key: "_sshd_config_files", action: baselineRecord, reason: "identifies which SSH server configuration file changed"},
	{key: "_sshd_config_hash", action: baselineRecord, reason: "reference for the SSH server settings"},
	{key: "_sshd_passwordauthentication", action: baselineRecord, reason: "reference for the SSH server settings"},
	{key: "_sshd_permitrootlogin", action: baselineRecord, reason: "reference for the SSH server settings"},
	{key: "_crontab_root_hash", action: baselineRecord, reason: "reference for the root crontab"},
	{key: "_crond:_baseline_complete", action: baselineRecord, reason: "marks that every cron.d file is recorded"},
	{key: "_crond:", action: baselineRecord, listedBy: "_crond:_baseline_complete", reason: "reference for cron.d files"},
	{key: "_crond_schedule:", action: baselineRecord, listedBy: "_crond:_baseline_complete", reason: "schedule that belongs to a recorded cron.d file"},
	{key: "_root_persistence:__baseline_complete", action: baselineRecord, reason: "generation of root persistence files recorded by either watcher"},
	{key: "_root_persistence:", action: baselineRecord, listedBy: "_root_persistence:__baseline_complete", reason: "content and path identity of root persistence files"},
	{key: "_sensitive_file_hash:__baseline_complete", action: baselineRecord, reason: "marks a completed inventory of sensitive files"},
	{key: "_sensitive_file_hash:", action: baselineRecord, listedBy: "_sensitive_file_hash:__baseline_complete", reason: "reference for sensitive files"},
	{key: "_sensitive_file_schedule:", action: baselineRecord, listedBy: "_sensitive_file_hash:__baseline_complete", reason: "schedule that belongs to a recorded sensitive file"},
	{key: "_ld_preload_entries", action: baselineRecord, reason: "preload entries that are not new; the baseline accepts the present ones"},
	{key: "_kmod_baseline_set", action: baselineRecord, reason: "marks that every kernel module is recorded"},
	{key: "_kmod:", action: baselineRecord, listedBy: "_kmod_baseline_set", reason: "reference for kernel modules"},
	{key: "_nftables_rules_hash", action: baselineRecord, reason: "reference for the firewall rules"},
	{key: "_dns_zone:", action: baselineRecord, reason: "reference for DNS zones"},
	{key: "_ssl_autossl_count", action: baselineRecord, reason: "domains whose certificates are not new, and how far their logs were read"},
	{key: "_phpini:", action: baselineRecord, reason: "reference for account PHP settings"},
	{key: "_cmsadmin_baseline:v2:", action: baselineRecord, reason: "marks that every administrator of a site is recorded"},
	{key: "_cmsadmin:v2:", action: baselineRecord, reason: "site inventory that last included this administrator"},
	{key: "_pssuperadmin:v1:", action: baselineRecord, reason: "reference for PrestaShop promotions"},
	{key: "_site_dropped_known", action: baselineRecord, reason: "sites found; the baseline accepts that earlier ones are gone"},

	{key: "_kmod_last_scan", action: baselineKeep, reason: "time of the last module scan, not a reference"},
	{key: "_selfwrite:", action: baselineKeep, reason: "proves which file content CSM wrote; without it a CSM write looks foreign"},
	{key: "_ssh_login_follow", action: baselineKeep, reason: "log position; a reset would report logins from before the baseline again"},
	{key: "_ftp_fail_tracker", action: baselineKeep, reason: "log position and failure counts; a reset would hide an attack in progress"},
	{key: "_af_alg_last_seen", action: baselineKeep, reason: "log position; a reset would report every past event again"},
	{key: "_c2_sockets_seen", action: baselineKeep, reason: "time a connection was first seen, which names the observation"},
	{key: "_reputation_health:", action: baselineKeep, reason: "paces a daily reminder; a baseline must not repeat it"},
	{key: "_smtp_block_reported", action: baselineKeep, reason: "mail restriction already announced; a baseline must not announce it again"},
	{key: "_ld_preload_answers", action: baselineKeep, reason: "who owns a preload entry; a reset would take a packaged one off the list again"},
	{key: "_hardening_drift", action: baselineKeep, reason: "retry limits and undone fixes, which only an operator applying the fix may reset"},
	{key: "_perf_wp_loopback", action: baselineKeep, reason: "request counts so far; a reset would delay the finding"},
	{key: "_perf_error_log_sizes", action: baselineKeep, reason: "sizes that give the growth rate shown in a finding"},
	{key: "_wpcron_scan_cursor", action: baselineKeep, reason: "position of a scan that takes several runs"},
	{key: "_phishing_cursor", action: baselineKeep, reason: "position of a scan that takes several runs"},
	{key: "_exposed_files_cursor", action: baselineKeep, reason: "position of a scan that takes several runs"},

	{key: "_throttle:", action: baselineClear, reason: "the next scan runs every check, so a new change does not wait out an interval"},
	{key: "_watched_files_reported", action: baselineClear, reason: "the baseline accepts the files as they are, so no report is outstanding"},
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

// A baseline has a private write set. The live store continues to compare
// against the previous references, including while a worker outlives its
// deadline. Only the snapshot is shared between workers.
type baselineScan struct {
	live     *Store
	prior    map[string]Entry
	preserve map[string]bool
	worker   bool
	cursors  map[string]bool
	db       *store.BaselineBatch
}

// BeginBaseline returns the store to pass to the scan. Dropping this view
// abandons the baseline without affecting the daemon.
func (s *Store) BeginBaseline() *Store {
	s.mu.RLock()
	defer s.mu.RUnlock()
	prior := make(map[string]Entry, len(s.entries))
	for key, entry := range s.entries {
		prior[key] = *entry
	}
	return baselineView(s, prior)
}

func baselineView(live *Store, prior map[string]Entry) *Store {
	return &Store{
		path: live.path, entries: make(map[string]*Entry),
		baseline: &baselineScan{live: live, prior: prior, cursors: make(map[string]bool), db: store.NewBaselineBatch(store.Global())},
	}
}

// Baselining distinguishes the forced dry run from an ordinary dry run.
func (s *Store) Baselining() bool { return s != nil && s.baseline != nil }

// BaselineBatch stages database references in the same scope as raw keys.
func (s *Store) BaselineBatch() *store.BaselineBatch {
	if !s.Baselining() {
		return nil
	}
	return s.baseline.db
}

// BaselineCheck isolates the writes of one worker until it returns in budget.
func (s *Store) BaselineCheck() *Store {
	if !s.Baselining() {
		return s
	}
	check := baselineView(s.baseline.live, s.baseline.prior)
	check.baseline.worker = true
	return check
}

// AcceptCheck merges a completed worker. No worker writes directly to the
// scan, so an incomplete check can neither overwrite nor undo another.
func (s *Store) AcceptCheck(check *Store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key := range check.baseline.cursors {
		old, exists := check.baseline.prior[key]
		current := check.entries[key]
		if current == nil && !exists || current != nil && exists && *current == old {
			delete(check.entries, key)
			continue
		}
		s.baseline.cursors[key] = true
		delete(s.entries, key)
	}
	maps.Copy(s.entries, check.entries)
	s.baseline.db.Merge(check.baseline.db)
}

// PreserveChecks keeps alert history for checks that did not finish.
func (s *Store) PreserveChecks(names map[string]bool) {
	s.baseline.preserve = names
}

// KeepReference distinguishes an unreadable member of a listed set from
// one that is known to have gone away.
func (s *Store) KeepReference(key string) {
	if s.Baselining() {
		if entry, ok := s.baseline.prior[key]; ok {
			s.mu.Lock()
			s.entries[key] = &entry
			s.mu.Unlock()
		}
	}
}

// A worker reads cursors from the snapshot on first access. Keep the
// copy private until completion, including an explicit cursor deletion.
func (s *Store) rawStore(key string) *Store {
	run := s.baseline
	if run == nil {
		return s
	}
	if rule, _ := baselineRuleFor(key); rule.action != baselineKeep {
		return s
	}
	if !run.worker {
		return run.live
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !run.cursors[key] {
		run.cursors[key] = true
		if entry, ok := run.prior[key]; ok {
			s.entries[key] = &entry
		}
	}
	return s
}

// CommitBaseline publishes only references that the scan actually recorded.
// A live update or deletion since the snapshot wins over a stale scan.
func (s *Store) CommitBaseline(findings []alert.Finding) error {
	live := s
	run := s.baseline
	if run != nil {
		live = run.live
	}
	live.mu.Lock()
	defer live.mu.Unlock()
	previous := live.entries
	next := make(map[string]*Entry, len(previous))
	changed := func(key string) bool {
		if run == nil {
			return false
		}
		old, ok := run.prior[key]
		current, exists := previous[key]
		return ok != exists || exists && old != *current
	}
	for key, entry := range previous {
		if changed(key) {
			next[key] = entry
			continue
		}
		if !strings.HasPrefix(key, "_") {
			check, _, _ := strings.Cut(strings.TrimPrefix(key, "dedup:"), ":")
			if run != nil && run.preserve[check] {
				next[key] = entry
			}
			continue
		}
		rule, _ := baselineRuleFor(key)
		if rule.action == baselineClear || run != nil && run.cursors[key] {
			continue
		}
		if run != nil && rule.listedBy != "" && s.entries[rule.listedBy] != nil {
			continue
		}
		next[key] = entry
	}
	if run != nil {
		for key, entry := range s.entries {
			if rule, _ := baselineRuleFor(key); (rule.action == baselineRecord || run.cursors[key]) && !changed(key) {
				copy := *entry
				next[key] = &copy
			}
		}
	}

	now := time.Now()
	for _, f := range findings {
		key := findingKey(f)
		if f.ScanCarryForward {
			if next[key] == nil && previous[key] != nil {
				next[key] = previous[key]
			}
			continue
		}
		if changed(key) || run != nil && run.preserve[f.Check] {
			continue
		}
		content := f.ContentSHA256
		observed := observedFileTime(f)
		if content == "" {
			entry := next[key]
			if entry == nil {
				entry = previous[key]
			}
			if entry != nil {
				content = entry.ContentSHA256
				observed = entry.ContentObservedAt
			}
		}
		next[key] = &Entry{
			Hash: findingHash(f), FirstSeen: now, LastSeen: now, IsBaseline: true,
			ContentSHA256: content, ContentObservedAt: observed,
		}
	}
	save := func() error {
		live.entries = next
		return live.save()
	}
	var err error
	if run == nil {
		err = save()
	} else {
		err = run.db.Commit(save)
	}
	if err != nil {
		// Directory sync or the database commit can fail after rename.
		// Force the old view back to disk even if its digest is cached.
		live.entries = previous
		live.savedHash = ""
		live.dirty = true
		return errors.Join(err, live.save())
	}
	return nil
}

// RawKeys lists the references a watcher may have to retire after a
// complete inventory. A baseline view contains only its own observations.
func (s *Store) RawKeys(prefix string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var keys []string
	for key := range s.entries {
		if strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
		}
	}
	return keys
}
