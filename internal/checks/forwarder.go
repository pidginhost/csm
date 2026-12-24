package checks

import (
	"bufio"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

// splitValiasLine splits a valiases line "key: destinations" into its key
// and raw, still-quoted destination list. Returns empty strings for
// comments, blank lines, or malformed lines.
func splitValiasLine(line string) (key, rawDest string) {
	line = strings.Trim(line, " \t\r\n\v\f")
	if line == "" || strings.HasPrefix(line, "#") {
		return "", ""
	}
	idx := strings.IndexByte(line, ':')
	if idx < 0 {
		return "", ""
	}
	return strings.TrimSpace(line[:idx]), strings.Trim(line[idx+1:], " \t\r\n\v\f")
}

// ValiasEntry is one destination of one valiases alias.
type ValiasEntry struct {
	LocalPart string
	Domain    string
	Dest      string
}

// ParseValiasEntries reads a valiases file for fileDomain and returns one
// entry per destination. cPanel keys aliases by full address
// ("bob@example.com"); a bare key ("bob", "*") belongs to fileDomain.
// A file whose entries repeat more text than an account file may hold is
// refused as too large: every entry can become a finding with its own copy.
func ParseValiasEntries(r io.Reader, fileDomain string) ([]ValiasEntry, error) {
	const entryOverhead = 128
	budget := accountFileMaxBytes
	var entries []ValiasEntry
	// Callers already bound the file. A smaller line limit would drop
	// every alias following a long line.
	reader := bufio.NewReader(r)
	var err error
	for err == nil {
		var line string
		line, err = reader.ReadString('\n')
		key, rawDest := splitValiasLine(line)
		if key == "" || rawDest == "" {
			continue
		}
		localPart, domain := key, fileDomain
		if at := strings.LastIndexByte(key, '@'); at > 0 && at < len(key)-1 {
			localPart, domain = key[:at], key[at+1:]
		}
		for _, d := range splitValiasDests(rawDest) {
			if d == "" {
				continue
			}
			if budget -= entryOverhead + len(key) + len(d); budget < 0 {
				return nil, errAccountFileTooLarge
			}
			entries = append(entries, ValiasEntry{LocalPart: localPart, Domain: domain, Dest: d})
		}
	}
	if err == io.EOF {
		err = nil
	}
	return entries, err
}

// unquoteValiasDest strips one layer of matching double or single quotes.
// cPanel writes pipe and command destinations quoted ("|/path args"), and
// the pipe detector keys on the leading "|".
func unquoteValiasDest(s string) string {
	s = strings.Trim(s, " \t\r\n\v\f")
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		quote := s[0]
		s = strings.Trim(s[1:len(s)-1], " \t\r\n\v\f")
		// The redirect router removes one backslash layer in double-quoted
		// pipes/files before the pipe transport splits command arguments.
		if quote == '"' && (strings.HasPrefix(s, "|") || strings.HasPrefix(s, "/")) {
			var b strings.Builder
			for i := 0; i < len(s); i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				b.WriteByte(s[i])
			}
			return b.String()
		}
	}
	return s
}

// splitValiasDests splits a comma-separated destination list, keeping
// commas inside quotes with their destination, and unquotes each item.
func splitValiasDests(dest string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(dest); i++ {
		c := dest[i]
		switch {
		case quote != 0:
			if quote == '"' && c == '\\' && i+1 < len(dest) {
				cur.WriteByte(c)
				i++
				cur.WriteByte(dest[i])
				continue
			}
			if c == quote {
				quote = 0
			}
			cur.WriteByte(c)
		case c == '"' || c == '\'':
			quote = c
			cur.WriteByte(c)
		case c == ',':
			out = append(out, unquoteValiasDest(cur.String()))
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	if quote != 0 {
		// A malformed unmatched quote must not turn every later comma into
		// quoted data and hide a pipe or external forwarder. Fall back to a
		// conservative raw split; false positives are preferable to dropping
		// the rest of an attacker-controlled valias line.
		parts := strings.Split(dest, ",")
		out = out[:0]
		for _, part := range parts {
			part = strings.Trim(part, " \t\r\n\v\f")
			part = strings.Trim(strings.Trim(part, "\"'"), " \t\r\n\v\f")
			out = append(out, part)
		}
		return out
	}
	out = append(out, unquoteValiasDest(cur.String()))
	return out
}

// IsPipeForwarder returns true if the destination is a pipe forwarder,
// excluding pipes whose executed command is a cPanel built-in.
func IsPipeForwarder(dest string) bool {
	return strings.HasPrefix(dest, "|") && !isSafePipe(dest)
}

// isDevNullForwarder returns true if the destination is /dev/null.
func isDevNullForwarder(dest string) bool {
	return dest == "/dev/null"
}

// IsExternalDest returns true if the destination is an email address
// with a domain not in the local domains set. A pipe is a command, even when
// its arguments contain an address.
func IsExternalDest(dest string, localDomains map[string]bool) bool {
	if strings.HasPrefix(dest, "|") {
		return false
	}
	atIdx := strings.LastIndexByte(dest, '@')
	if atIdx < 0 || atIdx >= len(dest)-1 {
		return false
	}
	domain := strings.ToLower(dest[atIdx+1:])
	return !localDomains[domain]
}

// parseVfilterExternalDests extracts external email destinations from vfilter content.
// Looks for `to "dest@domain"` directives.
func parseVfilterExternalDests(content string, localDomains map[string]bool) []string {
	var external []string
	lines := strings.Split(content, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		// Look for: to "email@domain"
		if !strings.HasPrefix(line, "to ") && !strings.HasPrefix(line, "to\t") {
			continue
		}
		// Extract the quoted destination
		quoteStart := strings.IndexByte(line, '"')
		if quoteStart < 0 {
			continue
		}
		rest := line[quoteStart+1:]
		quoteEnd := strings.IndexByte(rest, '"')
		if quoteEnd < 0 {
			continue
		}
		dest := rest[:quoteEnd]
		if IsExternalDest(dest, localDomains) {
			external = append(external, dest)
		}
	}
	return external
}

// parseLocalDomainsContent parses the content of /etc/localdomains or /etc/virtualdomains.
func parseLocalDomainsContent(content string) map[string]bool {
	domains := make(map[string]bool)
	lines := strings.Split(content, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// virtualdomains format: "domain: user" - take domain part
		if idx := strings.IndexByte(line, ':'); idx > 0 {
			line = strings.TrimSpace(line[:idx])
		}
		domains[strings.ToLower(line)] = true
	}
	return domains
}

// loadLocalDomains reads /etc/localdomains and /etc/virtualdomains.
func loadLocalDomains() map[string]bool {
	domains := make(map[string]bool)
	for _, path := range []string{"/etc/localdomains", "/etc/virtualdomains"} {
		data, err := osFS.ReadFile(path)
		if err != nil {
			continue
		}
		for k, v := range parseLocalDomainsContent(string(data)) {
			domains[k] = v
		}
	}
	return domains
}

// IsKnownForwarder checks if a forwarder rule matches the known forwarders suppression list.
func IsKnownForwarder(localPart, domain, dest string, knownForwarders []string) bool {
	entry := fmt.Sprintf("%s@%s: %s", localPart, domain, dest)
	for _, known := range knownForwarders {
		if strings.EqualFold(strings.TrimSpace(known), entry) {
			return true
		}
	}
	return false
}

// fileContentHash returns the SHA256 hex hash of a file's content.
func fileContentHash(path string) (string, error) {
	data, err := osFS.ReadFile(path)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(data)
	return fmt.Sprintf("%x", h[:]), nil
}

// CheckForwarders audits all valiases and vfilters files for dangerous forwarder
// patterns. Uses internal throttle: skips if last refresh was less than
// password_check_interval_min ago (reuses the same interval).
func CheckForwarders(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
	if ctx == nil {
		ctx = context.Background()
	}
	db := store.Global()
	if db == nil {
		markCheckIncomplete(ctx, "email_forwarder_audit")
		return nil
	}

	ctx = withBaselineBatch(ctx, st)
	// Internal throttle (24h) - reuse PasswordCheckIntervalMin
	if !st.Baselining() && !ForceAll {
		lastRefreshStr := db.GetMetaString("email:fwd_last_refresh")
		if lastRefreshStr != "" {
			if lastRefresh, err := time.Parse(time.RFC3339, lastRefreshStr); err == nil {
				interval := time.Duration(cfg.EmailProtection.PasswordCheckIntervalMin) * time.Minute
				if time.Since(lastRefresh) < interval {
					// A skipped cycle examined nothing, so it must not let the
					// runner retire what the last run found.
					markCheckSkipped(ctx, "email_forwarder_audit")
					return nil
				}
			}
		}
	}
	if ctx.Err() != nil {
		return nil
	}

	retireMissing := st.BaselineBatch().ForwarderInventory()
	localDomains := loadLocalDomains()
	var findings []alert.Finding

	// Audit valiases. Rank by mtime desc so recently-changed mail
	// domains process first when the check timeout cuts iteration short.
	if ctx.Err() != nil {
		return findings
	}
	maxFiles := accountScanMaxFiles(ctx, cfg)
	valiasFiles, baselineComplete := inventoryGlob(st.Baselining(), "/etc/valiases/*")
	if !baselineComplete {
		markCheckIncomplete(ctx, "email_forwarder_audit")
	}
	baselineComplete = baselineComplete && scanCoversAllFiles(valiasFiles, maxFiles)
	rankedValiasFiles := rankPathsByMtimeDesc(ctx, valiasFiles, maxFiles)
	if ctx.Err() != nil {
		return findings
	}
	for _, path := range rankedValiasFiles {
		if ctx.Err() != nil {
			return findings
		}
		domain := filepath.Base(path)
		entries, ok := auditValiasFileWithStatus(ctx, path, domain, localDomains, cfg)
		if !ok {
			baselineComplete = false
		}
		findings = append(findings, entries...)
	}

	// Audit vfilters
	if ctx.Err() != nil {
		return findings
	}
	vfilterFiles, complete := inventoryGlob(st.Baselining(), "/etc/vfilters/*")
	if !complete {
		markCheckIncomplete(ctx, "email_forwarder_audit")
	}
	baselineComplete = baselineComplete && complete
	baselineComplete = baselineComplete && scanCoversAllFiles(vfilterFiles, maxFiles)
	rankedVfilterFiles := rankPathsByMtimeDesc(ctx, vfilterFiles, maxFiles)
	if ctx.Err() != nil {
		return findings
	}
	for _, path := range rankedVfilterFiles {
		if ctx.Err() != nil {
			return findings
		}
		domain := filepath.Base(path)
		entries, ok := auditVfilterFileWithStatus(ctx, path, domain, localDomains, cfg)
		if !ok {
			baselineComplete = false
		}
		findings = append(findings, entries...)
	}

	if ctx.Err() != nil {
		return findings
	}
	if baselineComplete {
		retireMissing()
	}
	baselineExists := db.GetMetaString("email:fwd_last_refresh") != ""
	if baselineComplete || baselineExists {
		_ = st.BaselineBatch().Refresh(db, "email:fwd_last_refresh")
	}

	return findings
}

// forwarderFileIsNew reports whether a forwarder/filter file should be
// treated as newly added. A stored hash that differs means the file changed.
// No stored hash means one of two things: before the first complete audit
// (no baseline marker) it is pre-existing install backlog and stays quiet;
// after the baseline it genuinely appeared post-audit -- the classic BEC
// drop the first-sight suppression used to silence forever, because the
// next scan saw an unchanged hash.
func forwarderFileIsNew(db *store.DB, baselineKey, hashKey, currentHash string) bool {
	old, found := db.GetForwarderHash(hashKey)
	if found {
		return old != currentHash
	}
	return db.GetMetaString(baselineKey) != ""
}

func scanCoversAllFiles(paths []string, maxFiles int) bool {
	return maxFiles <= 0 || len(paths) <= maxFiles
}

// auditValiasFileWithStatus parses a valiases file and returns findings for
// dangerous entries, and whether the audit completed.
func auditValiasFileWithStatus(ctx context.Context, path, domain string, localDomains map[string]bool, cfg *config.Config) ([]alert.Finding, bool) {
	f, err := osFS.Open(path)
	if err != nil {
		markTenantReadError(ctx, "email_forwarder_audit", err)
		return nil, false
	}
	defer f.Close()
	r, err := ownedFileReader(f)
	var entries []ValiasEntry
	h := sha256.New()
	if err == nil {
		// A second open could baseline a different file than the one audited.
		entries, err = ParseValiasEntries(io.TeeReader(r, h), domain)
	}
	if finding, oversized := OversizedFileFinding("email_suspicious_forwarder", path, err); oversized {
		recordCoverageGapPaths(ctx, "email_forwarder_audit", coveragePathAliases(path))
		finding.Domain, finding.TenantID = domain, MailOwner(domain)
		return []alert.Finding{finding}, baselineBatch(ctx) == nil
	}

	db := store.Global()
	var findings []alert.Finding
	complete := err == nil
	markTenantReadError(ctx, "email_forwarder_audit", err)
	if !complete && baselineBatch(ctx) != nil {
		return nil, false
	}
	hashKey := "valiases:" + domain
	currentHash := fmt.Sprintf("%x", h.Sum(nil))
	isNew := baselineBatch(ctx) != nil || db != nil && forwarderFileIsNew(db, "email:fwd_last_refresh", hashKey, currentHash)
	for _, e := range entries {
		localPart, mailDomain, d := e.LocalPart, e.Domain, e.Dest

		if IsKnownForwarder(localPart, mailDomain, d, cfg.EmailProtection.KnownForwarders) {
			continue
		}

		// Pipes and blackholes report on every audit. A file-wide
		// change does not make an existing destination new.
		if IsPipeForwarder(d) {
			findings = append(findings, alert.Finding{
				Severity: alert.Critical,
				Check:    "email_pipe_forwarder",
				FilePath: path,
				Message:  fmt.Sprintf("Pipe forwarder detected: %s@%s -> %s", localPart, mailDomain, d),
				Details:  fmt.Sprintf("Domain: %s\nLocal part: %s\nDestination: %s\nFile: %s\nPipe forwarders execute arbitrary commands on incoming mail.", mailDomain, localPart, d, path),
				Domain:   domain,
				TenantID: MailOwner(domain),
			})
			continue
		}

		if isDevNullForwarder(d) {
			findings = append(findings, alert.Finding{
				Severity: alert.High,
				Check:    "email_suspicious_forwarder",
				FilePath: path,
				Message:  fmt.Sprintf("Mail blackhole: %s@%s -> /dev/null", localPart, mailDomain),
				Details:  fmt.Sprintf("Domain: %s\nLocal part: %s\nDestination: /dev/null\nFile: %s\nAll mail to this address is silently discarded.", mailDomain, localPart, path),
				Domain:   domain,
				TenantID: MailOwner(domain),
			})
			continue
		}

		if IsExternalDest(d, localDomains) && isNew {
			severity := alert.High
			msg := fmt.Sprintf("External forwarder: %s@%s -> %s (newly added)", localPart, mailDomain, d)
			if localPart == "*" {
				msg = fmt.Sprintf("Wildcard catch-all to external: *@%s -> %s (newly added)", mailDomain, d)
			}
			findings = append(findings, alert.Finding{
				Severity: severity,
				Check:    "email_suspicious_forwarder",
				FilePath: path,
				Message:  msg,
				Details:  fmt.Sprintf("Domain: %s\nLocal part: %s\nDestination: %s\nFile: %s", mailDomain, localPart, d, path),
				Domain:   domain,
				TenantID: MailOwner(domain),
			})
		}
	}

	if complete && db != nil {
		if err := baselineBatch(ctx).SetForwarderHash(db, hashKey, currentHash); err != nil {
			complete = false
		}
	}

	return findings, complete
}

// auditVfilterFileWithStatus parses a vfilters file and returns findings for
// external destinations, and whether the audit completed.
func auditVfilterFileWithStatus(ctx context.Context, path, domain string, localDomains map[string]bool, cfg *config.Config) ([]alert.Finding, bool) {
	data, err := osFS.ReadFile(path)
	if finding, oversized := OversizedFileFinding("email_suspicious_forwarder", path, err); oversized {
		recordCoverageGapPaths(ctx, "email_forwarder_audit", coveragePathAliases(path))
		finding.Domain, finding.TenantID = domain, MailOwner(domain)
		return []alert.Finding{finding}, baselineBatch(ctx) == nil
	}
	if err != nil {
		markTenantReadError(ctx, "email_forwarder_audit", err)
		return nil, false
	}

	db := store.Global()
	content := string(data)
	complete := true

	// Same newness logic as valiases above.
	isNew := false
	if db != nil {
		currentHash := fmt.Sprintf("%x", sha256.Sum256(data))
		isNew = baselineBatch(ctx) != nil || forwarderFileIsNew(db, "email:fwd_last_refresh", "vfilters:"+domain, currentHash)
		if err := baselineBatch(ctx).SetForwarderHash(db, "vfilters:"+domain, currentHash); err != nil {
			complete = false
		}
	}

	externalDests := parseVfilterExternalDests(content, localDomains)
	var findings []alert.Finding

	for _, dest := range externalDests {
		// Suppression check - use "*" as localPart for vfilter entries
		if IsKnownForwarder("*", domain, dest, cfg.EmailProtection.KnownForwarders) {
			continue
		}

		// Only alert when the vfilter file actually changed; existing forwarders
		// are normal customer configuration, not an attack indicator.
		if !isNew {
			continue
		}

		findings = append(findings, alert.Finding{
			Severity: alert.High,
			Check:    "email_suspicious_forwarder",
			FilePath: path,
			Message:  fmt.Sprintf("External destination in vfilter: %s -> %s (newly added)", domain, dest),
			Details:  fmt.Sprintf("Domain: %s\nDestination: %s\nFile: %s\nA mail filter rule forwards messages to an external address.", domain, dest, path),
		})
	}

	return findings, complete
}
