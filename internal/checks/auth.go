package checks

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"gopkg.in/yaml.v3"
)

func CheckShadowChanges(ctx context.Context, cfg *config.Config, store *state.Store) []alert.Finding {
	findings, err := reportScheduledChange(ctx, cfg, store, shadowPath, judgeShadow)
	markScanReadError(ctx, "shadow_changes", err)
	return findings
}

func judgeShadow(ctx context.Context, cfg *config.Config, store *state.Store, _ string) (fileJudgement, error) {
	look := newShadowLook(ctx)
	info, err := osFS.Stat(shadowPath)
	if err != nil {
		return fileJudgement{}, err
	}
	data, err := osFS.ReadFile(shadowPath)
	if err != nil {
		return fileJudgement{}, err
	}

	mtime := info.ModTime()
	mtimeKey := "_shadow_mtime"
	hashKey := "_shadow_hash"
	eventsKey := "_shadow_events"
	lookKey := "_shadow_look"

	// Load current shadow entries (user:hash pairs, no sensitive data stored)
	currentEntries := parseShadowUsers(data)
	currentHash := hashBytes([]byte(fmt.Sprintf("%v", currentEntries)))

	// The log lines that already explained a change.
	var spent map[string]bool
	if raw, ok := store.GetRaw(eventsKey); ok {
		_ = json.Unmarshal([]byte(raw), &spent)
	}

	var removed []string
	for _, key := range store.RawKeys("_shadow_user:") {
		if _, ok := currentEntries[strings.TrimPrefix(key, "_shadow_user:")]; !ok {
			removed = append(removed, key)
		}
	}
	j := fileJudgement{
		digests: map[string]string{shadowPath: hashBytes(data)},
		accept: func() {
			mtimeData, _ := json.Marshal(mtime)
			store.SetRaw(mtimeKey, string(mtimeData))
			store.SetRaw(hashKey, currentHash)
			// Store per-user hashes for diff next time
			for user, hash := range currentEntries {
				store.SetRaw("_shadow_user:"+user, hash)
			}
			for _, key := range removed {
				store.DeleteRaw(key)
			}
			eventsData, _ := json.Marshal(spent)
			store.SetRaw(eventsKey, string(eventsData))
			lookData, _ := json.Marshal(look)
			store.SetRaw(lookKey, string(lookData))
		},
	}

	prevMtimeRaw, mtimeExists := store.GetRaw(mtimeKey)
	prevHash, hashExists := store.GetRaw(hashKey)
	var lastMtime time.Time
	dated := mtimeExists && json.Unmarshal([]byte(prevMtimeRaw), &lastMtime) == nil
	if !dated || !mtime.After(lastMtime) && (!hashExists || prevHash == currentHash) {
		return j, nil
	}

	// Shadow file was modified - find what changed
	changed, prior := diffShadowChanges(store, currentEntries)
	// Older baselines retained hashes of accounts already gone. If the
	// remaining accounts reconstruct the last snapshot, none just left.
	if len(removed) > 0 && hashExists && prevHash != currentHash && prevHash != hashBytes([]byte(fmt.Sprintf("%v", prior))) {
		for _, key := range removed {
			changed = append(changed, strings.TrimPrefix(key, "_shadow_user:")+" (removed)")
		}
	}
	sort.Strings(changed)
	details := fmt.Sprintf("Previous: %s\nCurrent: %s",
		lastMtime.Format("2006-01-02 15:04:05"),
		mtime.Format("2006-01-02 15:04:05"))
	if hashExists && prevHash != currentHash && len(changed) > 0 {
		details += "\nAccounts changed: " + strings.Join(changed, ", ")
	}

	// Check if within upcp window
	sev := alert.Critical
	if inUPCPWindow(cfg.Suppressions.UPCPWindowStart, cfg.Suppressions.UPCPWindowEnd, time.Now()) {
		sev = alert.Warning
	}

	// Suppress alerts for password changes made by infra IPs
	// (admin-initiated password resets via WHM/xml-api), but only
	// when the explaining log event is newer than the shadow file's
	// last-seen mtime and was not judged with an earlier change. A stale
	// infra event must not mask a fresh, unexplained /etc/shadow edit.
	events, allInfra := infraShadowEvents(cfg, lastMtime)
	var last shadowLook
	if raw, ok := store.GetRaw(lookKey); ok {
		_ = json.Unmarshal([]byte(raw), &last)
	}
	var unexplained []string
	unexplained, spent = explainShadowChanges(changed, events, spent, last)
	if allInfra {
		if len(unexplained) == 0 {
			return j, nil
		}
		if len(unexplained) < len(changed) {
			details += "\nNot explained by trusted requests: " + strings.Join(unexplained, ", ")
		}
		changed = unexplained
	}

	userCount := 0
	for _, c := range changed {
		if shadowAccount(c) != "root" {
			userCount++
		}
	}
	// The root password outranks everything else that changed with it.
	if userCount < len(changed) {
		j.findings = append(j.findings, alert.Finding{
			Severity: alert.Critical,
			Check:    "root_password_change",
			Message:  "Root password changed",
			Details:  details,
			FilePath: shadowPath,
		})
	}

	// Bulk password changes (5+ accounts at once)
	if userCount >= 5 {
		j.findings = append(j.findings, alert.Finding{
			Severity: alert.High,
			Check:    "bulk_password_change",
			Message:  fmt.Sprintf("Bulk password change: %d accounts modified", userCount),
			Details:  details,
			FilePath: shadowPath,
		})
	} else {
		j.findings = append(j.findings, alert.Finding{
			Severity: sev,
			Check:    "shadow_change",
			Message:  "/etc/shadow modified",
			Details:  details,
			FilePath: shadowPath,
		})
	}
	return j, nil
}

// parseShadowUsers returns a map of user -> password hash.
// Only stores a hash of the hash, not the actual password hash.
func parseShadowUsers(data []byte) map[string]string {
	entries := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) < 2 || parts[0] == "" {
			continue
		}
		// Store a hash of the password field, not the field itself. The
		// first line of a user is the one in force, so a line put before
		// the old one has to change the entry too.
		field := parts[1]
		if earlier, ok := entries[parts[0]]; ok {
			field = earlier + ":" + field
		}
		entries[parts[0]] = hashBytes([]byte(field))
	}
	return entries
}

// diffShadowChanges compares current entries against stored per-user hashes.
func diffShadowChanges(store *state.Store, current map[string]string) ([]string, map[string]string) {
	var changed []string
	prior := make(map[string]string, len(current))
	for user, hash := range current {
		prev, exists := store.GetRaw("_shadow_user:" + user)
		if exists {
			prior[user] = prev
		}
		if exists && prev != hash {
			changed = append(changed, user)
		} else if !exists {
			changed = append(changed, user+" (new)")
		}
	}
	return changed, prior
}

// decodeHexString tries to decode a hex-encoded string (auditd encodes some comm fields).
func decodeHexString(s string) string {
	if len(s)%2 != 0 || len(s) < 4 {
		return ""
	}
	// Check if it looks like hex (all hex chars)
	for _, c := range s {
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return ""
		}
	}
	var result []byte
	for i := 0; i < len(s); i += 2 {
		// #nosec G115 -- hexVal returns 0..15; (h<<4)|h fits in a byte.
		b := byte(hexVal(s[i])<<4 | hexVal(s[i+1]))
		if b == 0 {
			break
		}
		result = append(result, b)
	}
	if len(result) == 0 {
		return ""
	}
	return string(result)
}

func CheckUID0Accounts(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
	var findings []alert.Finding

	data, err := osFS.ReadFile("/etc/passwd")
	if err != nil {
		// Every host has this file, so its absence is no answer either.
		markCheckIncomplete(ctx, "uid0_accounts")
		return nil
	}

	for _, line := range strings.Split(string(data), "\n") {
		user, unauthorized := classifyUID0Line(line)
		if unauthorized {
			findings = append(findings, alert.Finding{
				Severity: alert.Critical,
				Check:    "uid0_account",
				Message:  fmt.Sprintf("Unauthorized UID 0 account: %s", user),
				Details:  line,
			})
		}
	}

	return findings
}

func CheckSSHKeys(ctx context.Context, cfg *config.Config, store *state.Store) []alert.Finding {
	if ctx == nil {
		ctx = context.Background()
	}
	var findings []alert.Finding

	// Check root authorized_keys
	if hash, err := hashFileContent(rootAuthorizedKeys); err == nil {
		key := "_ssh_root_keys_hash"
		prev, exists := store.GetRaw(key)
		changed := exists && prev != hash
		if changed {
			findings = append(findings, alert.Finding{
				Severity: alert.Critical,
				Check:    "ssh_keys",
				Message:  "Root authorized_keys modified",
				Details:  fmt.Sprintf("File: %s", rootAuthorizedKeys),
				FilePath: rootAuthorizedKeys,
			})
		}
		recordScanReference(ctx, store, key, prev, hash, changed)
	} else if !os.IsNotExist(err) {
		markCheckIncomplete(ctx, "ssh_keys")
	} else if store.Baselining() {
		store.SetRaw("_ssh_root_keys_hash", "absent")
	}

	// Check for new authorized_keys in /home. Rank by mtime desc so
	// recently-touched accounts are processed first when the check timeout
	// cuts iteration short.
	homes, complete := inventoryHomeGlob(ctx, store.Baselining(), ".ssh", "authorized_keys")
	if !complete {
		markCheckIncomplete(ctx, "ssh_keys")
	}
	_, listed := store.GetRaw("_ssh_user_keys_complete")
	ranked := rankPathsByMtimeDesc(ctx, homes, accountScanMaxFiles(ctx, cfg))
	for _, keyFile := range ranked {
		if ctx.Err() != nil {
			break
		}
		key := fmt.Sprintf("_ssh_user_keys:%s", keyFile)
		hash, readErr := hashFileContent(keyFile)
		if readErr != nil {
			markTenantReadError(ctx, "ssh_keys", readErr)
			store.KeepReference(key)
			continue
		}
		prev, exists := store.GetRaw(key)
		changed := (exists || listed) && prev != hash
		if changed {
			findings = append(findings, alert.Finding{
				Severity: alert.High,
				Check:    "ssh_keys",
				Message:  fmt.Sprintf("User authorized_keys modified: %s", keyFile),
			})
		}
		recordScanReference(ctx, store, key, prev, hash, changed)
	}
	if store.Baselining() && complete && ctx.Err() == nil && len(ranked) == len(homes) {
		store.SetRaw("_ssh_user_keys_complete", "1")
	}

	return findings
}

func CheckAPITokens(ctx context.Context, cfg *config.Config, store *state.Store) []alert.Finding {
	if ctx == nil {
		ctx = context.Background()
	}
	var findings []alert.Finding

	// WHM root API tokens
	if f, fire := checkWHMRootAPITokens(ctx, store); fire {
		findings = append(findings, f)
	}

	// User API tokens - read directly from disk instead of spawning uapi per user.
	// Token files are JSON at /home/<user>/.cpanel/api_tokens/<token_name>.
	// Rank account dirs by mtime desc so recently touched accounts are processed
	// first when the check timeout cuts iteration short.
	tokenDirs, err := accountHomeGlob("*/.cpanel/api_tokens")
	markScanReadError(ctx, "api_tokens", err)
	for _, tokenDir := range rankPathsByMtimeDesc(ctx, tokenDirs, accountScanMaxFiles(ctx, cfg)) {
		if ctx.Err() != nil {
			break
		}
		user := filepath.Base(filepath.Dir(filepath.Dir(tokenDir)))
		tokenFiles, err := osFS.Glob(filepath.Join(quoteGlobPath.Replace(tokenDir), "*"))
		markScanReadError(ctx, "api_tokens", err)
		for _, tokenFile := range tokenFiles {
			if ctx.Err() != nil {
				return findings
			}
			tokenName := filepath.Base(tokenFile)
			data, err := osFS.ReadFile(tokenFile)
			if err != nil {
				markTenantReadError(ctx, "api_tokens", err)
				continue
			}
			content := string(data)

			// Check for full access with no IP whitelist
			hasFullAccess := strings.Contains(content, `"has_full_access":1`) ||
				strings.Contains(content, `"has_full_access": 1`)
			noWhitelist := strings.Contains(content, `"whitelist_ips":null`) ||
				strings.Contains(content, `"whitelist_ips": null`) ||
				strings.Contains(content, `"whitelist_ips":[]`) ||
				strings.Contains(content, `"whitelist_ips": []`) ||
				!strings.Contains(content, "whitelist_ips")

			if hasFullAccess && noWhitelist {
				known := false
				for _, t := range cfg.Suppressions.KnownAPITokens {
					if tokenName == t {
						known = true
						break
					}
				}
				if !known {
					findings = append(findings, alert.Finding{
						Severity: alert.High,
						Check:    "api_tokens",
						Message:  fmt.Sprintf("User %s has full-access API token '%s' with no IP whitelist", user, tokenName),
						Details:  fmt.Sprintf("File: %s", tokenFile),
					})
				}
			}
		}
	}

	return findings
}

const (
	whmAPITokensStateKey = "_whm_api_tokens_state" // #nosec G101 -- bbolt state-store key name, not a credential
	whmAPITokensHashKey  = "_whm_api_tokens_hash"  // #nosec G101 -- bbolt state-store key name, not a credential
)

type whmMetadata struct {
	Result *int `json:"result" yaml:"result"`
}

func (m whmMetadata) failed() bool {
	return m.Result != nil && *m.Result != 1
}

// WHM may exit successfully with a failed API result in either output
// format. Older text responses have no metadata.
func whmReportedFailure(out []byte) bool {
	var response struct {
		Metadata whmMetadata `yaml:"metadata"`
	}
	if err := yaml.Unmarshal(out, &response); err != nil {
		return false
	}
	return response.Metadata.failed()
}

func checkWHMRootAPITokens(ctx context.Context, store *state.Store) (alert.Finding, bool) {
	out, err := runCmd("whmapi1", "api_token_list", "--output=json")
	if err == nil {
		if cur, ok := parseWHMTokenSig(out); ok {
			return checkStructuredWHMRootAPITokens(ctx, store, cur, nil)
		}
	}
	return checkWHMRootAPITokensLegacyHash(ctx, store)
}

// whmTokenListText lists the tokens as text. A host without WHM has none; any
// other failure, a timeout included, leaves the tokens unknown.
func whmTokenListText(ctx context.Context) ([]byte, bool) {
	out, err := runCmd("whmapi1", "api_token_list")
	if commandAbsent(err) {
		return nil, false
	}
	// A command that timed out has no output and no error.
	if err != nil || strings.TrimSpace(string(out)) == "" || whmReportedFailure(out) {
		markCheckIncomplete(ctx, "api_tokens")
		return nil, false
	}
	return out, true
}

func checkWHMRootAPITokensLegacyHash(ctx context.Context, store *state.Store) (alert.Finding, bool) {
	out, ok := whmTokenListText(ctx)
	if !ok {
		return alert.Finding{}, false
	}
	if cur, ok := parseWHMTokenSigYAML(out); ok {
		return checkStructuredWHMRootAPITokens(ctx, store, cur, out)
	}
	return checkWHMRootAPITokensLegacyHashOutput(ctx, store, out)
}

func checkStructuredWHMRootAPITokens(ctx context.Context, store *state.Store, cur tokenSig, legacyOut []byte) (alert.Finding, bool) {
	structured, hadStructuredState := store.GetRaw(whmAPITokensStateKey)
	legacy, hadLegacyState := store.GetRaw(whmAPITokensHashKey)
	finding, fire := diffWHMTokens(store, cur)
	switch {
	case !hadStructuredState && hadLegacyState:
		// Migrating from the legacy hash: the tokens were already vetted under
		// the old scheme, so diff against the legacy hash rather than
		// re-flagging the whole set as new.
		if legacyOut == nil {
			var ok bool
			legacyOut, ok = whmTokenListText(ctx)
			if !ok {
				// Retry the comparison before accepting a structured baseline.
				markCheckIncomplete(ctx, "api_tokens")
				return alert.Finding{}, false
			}
		}
		legacyFinding, legacyFire := checkWHMRootAPITokensLegacyHashOutput(ctx, store, legacyOut)
		if legacyFire {
			finding, fire = legacyFinding, true
		}
	case !hadStructuredState && !hadLegacyState:
		// True first run with no prior state of any kind. A root API token
		// created by an attacker before CSM was installed would otherwise be
		// baselined as "known" and never alert. Surface the pre-existing
		// operator tokens for review.
		finding, fire = baselineWHMTokens(cur)
	}
	recordScanReference(ctx, store, whmAPITokensStateKey, structured, marshalTokenSig(cur), fire)
	if legacyOut != nil {
		recordScanReference(ctx, store, whmAPITokensHashKey, legacy, hashBytes(legacyOut), fire)
	}
	return finding, fire
}

func checkWHMRootAPITokensLegacyHashOutput(ctx context.Context, store *state.Store, out []byte) (alert.Finding, bool) {
	hash := hashBytes(out)
	prev, exists := store.GetRaw(whmAPITokensHashKey)
	changed := exists && prev != hash
	recordScanReference(ctx, store, whmAPITokensHashKey, prev, hash, changed)
	if changed {
		return alert.Finding{
			Severity: alert.Critical,
			Check:    "api_tokens",
			Message:  "WHM root API tokens changed",
			Details:  "Run 'whmapi1 api_token_list' to review",
		}, true
	}
	return alert.Finding{}, false
}

// baselineWHMTokens reports pre-existing root API tokens on the very first
// scan. Routine cluster-managed trust tokens churn on their own and are
// expected, so a baseline made up only of those stays silent; any
// operator/full-access token present at baseline is surfaced for review so a
// token planted before CSM was installed cannot pass as "known".
func baselineWHMTokens(cur tokenSig) (alert.Finding, bool) {
	var operator []string
	for name, info := range cur {
		if isClusterManagedToken(info) || isClusterManagedTokenAddition(name, info) {
			continue
		}
		operator = append(operator, name)
	}
	if len(operator) == 0 {
		return alert.Finding{}, false
	}
	sort.Strings(operator)
	return alert.Finding{
		Severity: alert.High,
		Check:    "api_tokens",
		Message:  "Pre-existing WHM root API tokens present at baseline",
		Details:  "Review with 'whmapi1 api_token_list': " + strings.Join(operator, "; "),
	}, true
}

// tokenSig maps each WHM root API token name to the security traits compared
// between scans.
type tokenSig map[string]tokenInfo

type tokenInfo struct {
	FullAccess     bool `json:"full_access"`
	ClusterManaged bool `json:"cluster_managed"`
}

// isClusterManagedToken reports whether cPanel owns the token's lifecycle.
// DNS clustering creates, rotates, and deletes these on its own:
//   - reverse_trust_<uuid>: trust granted to a remote WHM peer
//   - <host>-trust (e.g. ns2-trust): local end of a trust relationship
//
// Their churn is routine and must not page like an attacker-created token.
func isClusterManagedToken(info tokenInfo) bool {
	return info.ClusterManaged && !info.FullAccess
}

func isClusterManagedTokenAddition(name string, info tokenInfo) bool {
	return strings.HasPrefix(name, "reverse_trust_") && isClusterManagedToken(info)
}

func clusterManagedFromACLs(name string, acls map[string]bool) bool {
	if strings.HasPrefix(name, "reverse_trust_") {
		return true
	}
	return strings.HasSuffix(name, "-trust") && acls["clustering"]
}

// parseWHMTokenSig decodes `whmapi1 api_token_list --output=json` into a
// tokenSig. A token whose value is not a JSON object or whose ACLs cannot be
// read is kept with FullAccess=false, so an unparsable entry never hides a
// token's presence. ok=false means the caller should use the legacy hash path.
func parseWHMTokenSig(out []byte) (tokenSig, bool) {
	var env struct {
		Metadata whmMetadata `json:"metadata"`
		Data     struct {
			Tokens map[string]json.RawMessage `json:"tokens"`
		} `json:"data"`
	}
	if err := json.Unmarshal(out, &env); err != nil || env.Data.Tokens == nil || env.Metadata.failed() {
		return nil, false
	}
	sig := make(tokenSig, len(env.Data.Tokens))
	for name, raw := range env.Data.Tokens {
		var t struct {
			ACLs map[string]json.RawMessage `json:"acls"`
		}
		_ = json.Unmarshal(raw, &t)
		acls := decodeWHMTokenACLs(t.ACLs)
		sig[name] = tokenInfo{
			FullAccess:     acls["all"],
			ClusterManaged: clusterManagedFromACLs(name, acls),
		}
	}
	return sig, true
}

func parseWHMTokenSigYAML(out []byte) (tokenSig, bool) {
	type yamlToken struct {
		ACLs map[string]any `yaml:"acls"`
	}
	type yamlTokenData struct {
		Tokens map[string]yamlToken `yaml:"tokens"`
	}
	var env struct {
		Data   yamlTokenData `yaml:"data"`
		Result struct {
			Data yamlTokenData `yaml:"data"`
		} `yaml:"result"`
	}
	if err := yaml.Unmarshal(out, &env); err != nil {
		return nil, false
	}
	tokens := env.Data.Tokens
	if tokens == nil {
		tokens = env.Result.Data.Tokens
	}
	if tokens == nil {
		return nil, false
	}

	sig := make(tokenSig, len(tokens))
	for name, raw := range tokens {
		acls := decodeWHMTokenYAMLACLs(raw.ACLs)
		sig[name] = tokenInfo{
			FullAccess:     acls["all"],
			ClusterManaged: clusterManagedFromACLs(name, acls),
		}
	}
	return sig, true
}

func decodeWHMTokenACLs(raw map[string]json.RawMessage) map[string]bool {
	acls := make(map[string]bool, len(raw))
	for name, value := range raw {
		acls[name] = decodeWHMTokenACL(value)
	}
	return acls
}

func decodeWHMTokenYAMLACLs(raw map[string]any) map[string]bool {
	acls := make(map[string]bool, len(raw))
	for name, value := range raw {
		acls[name] = decodeWHMTokenYAMLACL(value)
	}
	return acls
}

func decodeWHMTokenACL(raw json.RawMessage) bool {
	switch strings.TrimSpace(string(raw)) {
	case "1", "true", `"1"`, `"true"`:
		return true
	case "0", "false", `"0"`, `"false"`, "null", "":
		return false
	}

	var n json.Number
	if err := json.Unmarshal(raw, &n); err == nil {
		return n.String() == "1"
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s == "1" || strings.EqualFold(s, "true")
	}
	var b bool
	return json.Unmarshal(raw, &b) == nil && b
}

func decodeWHMTokenYAMLACL(raw any) bool {
	switch v := raw.(type) {
	case bool:
		return v
	case int:
		return v == 1
	case int64:
		return v == 1
	case uint64:
		return v == 1
	case float64:
		return v == 1
	case string:
		s := strings.TrimSpace(v)
		return s == "1" || strings.EqualFold(s, "true")
	default:
		return false
	}
}

// marshalTokenSig serializes a tokenSig deterministically (encoding/json sorts
// map keys), so an unchanged set always produces an identical stored string.
func marshalTokenSig(sig tokenSig) string {
	b, _ := json.Marshal(sig)
	return string(b)
}

func unmarshalTokenSig(raw string) (tokenSig, bool) {
	var sig tokenSig
	if err := json.Unmarshal([]byte(raw), &sig); err == nil {
		return sig, true
	}

	var legacy map[string]bool
	if err := json.Unmarshal([]byte(raw), &legacy); err != nil {
		return nil, false
	}
	sig = make(tokenSig, len(legacy))
	for name, all := range legacy {
		sig[name] = tokenInfo{
			FullAccess:     all,
			ClusterManaged: !all && (strings.HasPrefix(name, "reverse_trust_") || strings.HasSuffix(name, "-trust")),
		}
	}
	return sig, true
}

// diffWHMTokens compares the current token set against the previously stored
// one and returns a single finding when something changed. Severity splits on
// intent:
//   - Critical: any token added outside generated reverse_trust churn, any
//     non-cluster token removed, or ANY token gaining the full-access "all" ACL.
//   - Warning: only generated reverse_trust additions/removals or recorded
//     cluster trust removals changed. cPanel does this during normal DNS
//     clustering and it must not page.
//
// The first scan after the key is introduced just records a baseline.
func diffWHMTokens(store *state.Store, cur tokenSig) (alert.Finding, bool) {
	raw, exists := store.GetRaw(whmAPITokensStateKey)
	if !exists {
		return alert.Finding{}, false
	}
	prev, ok := unmarshalTokenSig(raw)
	if !ok {
		return alert.Finding{}, false
	}

	var critical, cluster []string
	for name, info := range cur {
		prevInfo, had := prev[name]
		if !had {
			if isClusterManagedTokenAddition(name, info) {
				cluster = append(cluster, "added "+name)
			} else {
				critical = append(critical, "added "+name)
			}
			continue
		}
		if info.FullAccess && !prevInfo.FullAccess {
			critical = append(critical, "escalated "+name+" to full access")
		}
	}
	for name, info := range prev {
		if _, still := cur[name]; still {
			continue
		}
		if isClusterManagedToken(info) {
			cluster = append(cluster, "removed "+name)
		} else {
			critical = append(critical, "removed "+name)
		}
	}

	switch {
	case len(critical) > 0:
		sort.Strings(critical)
		return alert.Finding{
			Severity: alert.Critical,
			Check:    "api_tokens",
			Message:  "WHM root API tokens changed",
			Details:  "Review with 'whmapi1 api_token_list': " + strings.Join(critical, "; "),
		}, true
	case len(cluster) > 0:
		sort.Strings(cluster)
		return alert.Finding{
			Severity: alert.Warning,
			Check:    "api_tokens",
			Message:  "WHM root cluster trust tokens changed",
			Details:  "cPanel DNS clustering churn (expected): " + strings.Join(cluster, "; "),
		}, true
	}
	return alert.Finding{}, false
}

// shadowMutatingWHMEndpoints lists WHM JSON-API endpoints whose handlers
// rewrite /etc/shadow as a side effect:
//   - suspendacct/unsuspendacct: lock/unlock password field, swap login shell
//   - passwd/forcepasswordchange: set or expire user password
//   - createacct/removeacct/killacct: add or remove the shadow entry entirely
//
// Hits on these endpoints from infra IPs explain shadow mtime changes
// without involving an attacker; hits from non-infra IPs do not.
var shadowMutatingWHMEndpoints = []string{
	"/json-api/suspendacct",
	"/json-api/unsuspendacct",
	"/json-api/passwd",
	"/json-api/forcepasswordchange",
	"/json-api/createacct",
	"/json-api/removeacct",
	"/json-api/killacct",
}

// shadowLogTail is how many lines of each log are searched. Every changed
// account needs its own line, and other API calls share the log.
const shadowLogTail = 5000

const whmAPILogPath = "/usr/local/cpanel/logs/api_tokens_log"

// shadowLogDelay is how long after its log line a request can still change
// /etc/shadow.
const shadowLogDelay = 2 * time.Minute

// shadowLook is what a completed look at /etc/shadow leaves for the next one:
// when it began and how much of each log there was.
type shadowLook struct {
	At      time.Time         `json:"at"`
	Session shadowLogPosition `json:"session"`
	API     shadowLogPosition `json:"api"`
}

type shadowLogPosition struct {
	Stream string `json:"stream"`
	Size   int64  `json:"size"`
}

func newShadowLook(ctx context.Context) shadowLook {
	position := func(path string) shadowLogPosition {
		info, err := osFS.Stat(path)
		if err != nil {
			markScanReadError(ctx, "shadow_changes", err)
			return shadowLogPosition{}
		}
		p := shadowLogPosition{Size: info.Size()}
		if id, ok := selfWriteIdentityFromFileInfo(info); ok {
			p.Stream = alert.FileStream(id.Device, id.Inode)
		}
		return p
	}
	return shadowLook{At: time.Now(), Session: position(sessionLogPath), API: position(whmAPILogPath)}
}

// A rotated file can reuse an offset. A partial line can finish after
// the previous look even if it started before it.
func (l shadowLook) judged(e infraShadowEvent) bool {
	p := l.API
	if e.session {
		p = l.Session
	}
	return e.stream == p.Stream && e.end <= p.Size && e.at.Before(l.At.Add(-shadowLogDelay))
}

type infraShadowEvent struct {
	id, stream     string
	account        string
	at             time.Time
	end            int64
	session, prior bool
}

// Keep just the record identity: the log text can contain a password.
func shadowEvent(record syslogRecord, at time.Time, account string, session, prior bool) infraShadowEvent {
	return infraShadowEvent{
		id:     fmt.Sprintf("%t %s %d %d", session, record.stream, at.Unix(), record.offset),
		stream: record.stream, account: account, at: at, session: session, prior: prior,
		end: record.offset + int64(len(record.text)) + 1,
	}
}

// sameShadowRequest is how far apart cPanel can log one request in its two
// logs, or the end of each session of one account.
const sameShadowRequest = 5 * time.Second

// A password request can appear in the API log and once per ended
// session. Keep the line IDs together even if one arrived a scan later.
type shadowRequest struct {
	account string
	at      time.Time
	ids     []string
}

func shadowRequests(events []infraShadowEvent) []shadowRequest {
	events = slices.Clone(events)
	slices.SortStableFunc(events, func(a, b infraShadowEvent) int {
		return cmp.Or(a.at.Compare(b.at), cmp.Compare(a.end, b.end))
	})
	var requests []shadowRequest
	last := make(map[string]int)
	taken := make(map[string]bool)
	for _, s := range events {
		if !s.session || strings.Contains(s.account, "@") {
			continue
		}
		if i, ok := last[s.account]; ok && s.at.Sub(requests[i].at) <= sameShadowRequest {
			requests[i].ids = append(requests[i].ids, s.id)
			continue
		}
		r := shadowRequest{s.account, s.at, []string{s.id}}
		match := ""
		for _, e := range events {
			if e.session || taken[e.id] || e.at.Sub(s.at).Abs() > sameShadowRequest {
				continue
			}
			if e.account == s.account {
				match = e.id
				break
			}
			if e.account == "" && match == "" {
				match = e.id
			}
		}
		if match != "" {
			taken[match] = true
			r.ids = append(r.ids, match)
		}
		last[s.account] = len(requests)
		requests = append(requests, r)
	}
	for _, e := range events {
		if !e.session && !taken[e.id] {
			requests = append(requests, shadowRequest{e.account, e.at, []string{e.id}})
		}
	}
	slices.SortStableFunc(requests, func(a, b shadowRequest) int { return a.at.Compare(b.at) })
	return requests
}

func shadowAccount(change string) string {
	return strings.TrimSuffix(strings.TrimSuffix(change, " (new)"), " (removed)")
}

// infraShadowEvents returns the recent log signals that could explain a
// /etc/shadow modification, newest first, and whether every one was
// originated by an infra IP. It fuses two sources:
//
//  1. session_log PURGE password_change events (WHM/cPanel sets a new
//     password, which goes through the session machinery).
//  2. successful api_tokens_log entries for shadow-mutating WHM JSON-API endpoints
//     (suspendacct, passwd, createacct, ...). The cPanel session log does
//     NOT record these because they are not session events, so the older
//     session-only check fired on every internal `suspendacct` call.
//
// allInfra is true only if at least one such event was seen AND every event in
// both sources came from an infra IP (or loopback / "internal"). Any
// successful external API call or unparseable source short-circuits to false
// so a stolen token or compromised neighbour does not get a free suppression.
// since is the shadow file's previously recorded mtime. Only log events newer
// than since can explain the modification under investigation; stale tail lines
// (a legit infra password change from days ago) must not suppress a fresh,
// unrelated /etc/shadow edit.
func infraShadowEvents(cfg *config.Config, since time.Time) (events []infraShadowEvent, allInfra bool) {
	sessEvents, sessAllInfra := scanSessionLogShadow(cfg, since)
	tokEvents, tokAllInfra := scanAPITokensLogShadow(cfg, since)
	events = slices.Concat(sessEvents, tokEvents)
	return events, sessAllInfra && tokAllInfra && slices.ContainsFunc(events, func(e infraShadowEvent) bool { return !e.prior })
}

// explainShadowChanges returns the changed accounts no event accounts for and
// the ids of the events that can explain nothing further. An event explains
// the account it names. One that names none (the account of a POST is in the
// body) explains one account, but never root, and none when a session line
// names the account of the same request. An event the last look at the file
// judged explains nothing.
func explainShadowChanges(changed []string, events []infraShadowEvent, spent map[string]bool, last shadowLook) ([]string, map[string]bool) {
	// A line just before the file write can still identify a late copy
	// of a spent request, but cannot explain a new change.
	events = slices.DeleteFunc(events, func(e infraShadowEvent) bool { return e.prior && !spent[e.id] })
	next := make(map[string]bool)
	for _, e := range events {
		if spent[e.id] || last.judged(e) {
			next[e.id] = true
		}
	}
	spend := func(r shadowRequest) {
		for _, id := range r.ids {
			next[id] = true
		}
	}
	named := make(map[string]shadowRequest)
	var unnamed []shadowRequest
	for _, r := range shadowRequests(events) {
		switch {
		case slices.ContainsFunc(r.ids, func(id string) bool { return next[id] }):
			spend(r)
		case r.account == "":
			unnamed = append(unnamed, r)
		case named[r.account].ids == nil:
			// A later request may still be in progress.
			named[r.account] = r
		}
	}

	var root, others []string
	for _, c := range changed {
		account := shadowAccount(c)
		if r, ok := named[account]; ok {
			spend(r)
			delete(named, account)
		} else if account == "root" {
			root = append(root, c)
		} else {
			others = append(others, c)
		}
	}
	for _, r := range unnamed[:min(len(others), len(unnamed))] {
		spend(r)
	}
	if len(others) <= len(unnamed) {
		others = nil
	}
	return append(root, others...), next
}

func cpanelShadowLogAfterSince(ts, since time.Time) bool {
	if since.IsZero() {
		return true
	}
	// cPanel logs only whole seconds, while shadow mtimes can carry
	// subsecond precision. Treat the stored mtime's logged second as
	// in-window so an infra event at 10:00:00.900 is not rejected just
	// because the prior mtime was 10:00:00.500.
	return !ts.Before(since.Truncate(time.Second))
}

// scanSessionLogShadow walks the cPanel session log for PURGE password_change
// events and returns those seen, newest first, and whether every non-loopback,
// non-"internal" source IP belonged to the infra allowlist.
func scanSessionLogShadow(cfg *config.Config, since time.Time) (events []infraShadowEvent, allInfra bool) {
	records, err := tailFileRecordsChecked(sessionLogPath, shadowLogTail)
	if err != nil && !os.IsNotExist(err) {
		return nil, false
	}
	for i := len(records) - 1; i >= 0; i-- {
		line := records[i].text
		r, ok := ParseSessionRecord(line)
		if !ok {
			if strings.Contains(line, "PURGE") && strings.Contains(line, "password_change") {
				// An unreadable line naming a password change cannot prove
				// it came from infra. Fail toward alerting.
				return events, false
			}
			continue
		}
		if r.Event != "PURGE" || r.Reason() != "password_change" {
			continue
		}
		if r.At.IsZero() {
			// A shadow-mutating line without a usable timestamp cannot prove
			// it is stale. Fail toward alerting instead of suppressing.
			return events, false
		}
		prior := !cpanelShadowLogAfterSince(r.At, since)
		if prior && !cpanelShadowLogAfterSince(r.At, since.Add(-sameShadowRequest)) {
			continue
		}
		// Only the admin services record who asked for the change.
		var ip string
		switch r.Service {
		case "xml-api", "whostmgr", "security":
			ip = r.Origin
		}
		if !prior && ip != "internal" && !IsLocalOrInfraIP(ip, cfg) {
			return events, false
		}
		events = append(events, shadowEvent(records[i], r.At, r.Account, true, prior))
	}
	return events, true
}

// scanAPITokensLogShadow walks the WHM api_tokens_log for recent calls to
// JSON-API endpoints that rewrite /etc/shadow. Its results have
// the semantics of scanSessionLogShadow.
func scanAPITokensLogShadow(cfg *config.Config, since time.Time) (events []infraShadowEvent, allInfra bool) {
	records, err := tailFileRecordsChecked(whmAPILogPath, shadowLogTail)
	if err != nil && !os.IsNotExist(err) {
		return nil, false
	}
	for i := len(records) - 1; i >= 0; i-- {
		line := records[i].text
		if !lineHitsShadowEndpoint(line) {
			continue
		}
		if !apiTokensHTTPStatusOK(line) {
			continue
		}
		ts, ok := CPanelLogTime(line)
		if !ok {
			// A shadow-mutating line without a usable timestamp cannot prove
			// it is stale. Fail toward alerting instead of suppressing.
			return events, false
		}
		prior := !cpanelShadowLogAfterSince(ts, since)
		if prior && !cpanelShadowLogAfterSince(ts, since.Add(-sameShadowRequest)) {
			continue
		}
		ip := extractAPITokensHost(line)
		if !prior && ip != "internal" && !IsLocalOrInfraIP(ip, cfg) {
			return events, false
		}
		account, valid := apiTokensRequestAccount(line)
		if !valid {
			continue
		}
		events = append(events, shadowEvent(records[i], ts, account, false, prior))
	}
	return events, true
}

// A missing account can be in the POST body. An ambiguous query
// cannot establish which account changed.
func apiTokensRequestAccount(line string) (string, bool) {
	fields := strings.Fields(extractAPITokensField(line, "Request: ['"))
	if len(fields) < 2 {
		return "", false
	}
	_, query, _ := strings.Cut(fields[1], "?")
	values, err := url.ParseQuery(query)
	if err != nil {
		return "", false
	}
	names := slices.Concat(values["user"], values["username"])
	if len(names) == 0 {
		return "", true
	}
	if len(names) != 1 || names[0] == "" {
		return "", false
	}
	return names[0], true
}

func lineHitsShadowEndpoint(line string) bool {
	path := extractAPITokensRequestPath(line)
	if path == "" {
		return false
	}
	for _, ep := range shadowMutatingWHMEndpoints {
		if path == ep {
			return true
		}
	}
	return false
}

func apiTokensHTTPStatusOK(line string) bool {
	status := extractAPITokensField(line, "HTTP Status: ['")
	return strings.HasPrefix(status, "2")
}

// extractAPITokensHost pulls the source IP out of the api_tokens_log line
// shape used by whostmgrd:
//
//	[ts] info [whostmgrd] Host: ['<ip>'] HTTP Status: [...], ...
func extractAPITokensHost(line string) string {
	return extractAPITokensField(line, "Host: ['")
}

func extractAPITokensRequestPath(line string) string {
	request := extractAPITokensField(line, "Request: ['")
	fields := strings.Fields(request)
	if len(fields) < 2 {
		return ""
	}
	path := fields[1]
	if idx := strings.IndexByte(path, '?'); idx >= 0 {
		path = path[:idx]
	}
	return path
}

func extractAPITokensField(line, marker string) string {
	idx := strings.Index(line, marker)
	if idx < 0 {
		return ""
	}
	rest := line[idx+len(marker):]
	end := strings.Index(rest, "']")
	if end < 0 {
		return ""
	}
	return rest[:end]
}

// IsLocalOrInfraIP reports whether ip is this host or infrastructure.
func IsLocalOrInfraIP(ip string, cfg *config.Config) bool {
	parsed := net.ParseIP(ip)
	if parsed != nil && parsed.IsLoopback() {
		return true
	}
	return isInfraIP(ip, cfg.InfraIPs)
}

// inUPCPWindow reports whether now is in the cPanel update window. A window
// whose end is earlier than its start runs past midnight.
func inUPCPWindow(windowStart, windowEnd string, now time.Time) bool {
	start, startOK := parseTimeMin(windowStart)
	end, endOK := parseTimeMin(windowEnd)
	if !startOK || !endOK {
		return false
	}
	nowMin := now.Hour()*60 + now.Minute()
	if start <= end {
		return nowMin >= start && nowMin <= end
	}
	return nowMin >= start || nowMin <= end
}

func parseTimeMin(s string) (int, bool) {
	t, err := time.Parse("15:04", strings.TrimSpace(s))
	if err != nil {
		return 0, false
	}
	return t.Hour()*60 + t.Minute(), true
}
