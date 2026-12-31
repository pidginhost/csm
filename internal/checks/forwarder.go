package checks

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

const eximSpace = " \t\r\n\v\f"

// valiasDestOverhead is room for what a caller adds to each destination, such as
// the domain.
const valiasDestOverhead = 384

// splitValiasLine splits the first line of a valiases entry into its key and
// raw, still-quoted destination list. As in Exim's lsearch lookup, the key ends
// at a colon or white space unless it is quoted, and the colon is optional.
// Returns empty strings for comments and blank lines.
func splitValiasLine(line string) (key, rawDest string) {
	line = strings.Trim(line, eximSpace)
	if line == "" || line[0] == '#' {
		return "", ""
	}
	if line[0] == '"' {
		key, line = readEximQuoted(line)
		key = printableMailText(key)
	} else {
		end := strings.IndexAny(line, ":"+eximSpace)
		if end < 0 {
			return line, ""
		}
		key, line = line[:end], line[end:]
	}
	line = strings.TrimPrefix(strings.TrimLeft(line, eximSpace), ":")
	return key, strings.TrimLeft(line, eximSpace)
}

// ReadValiases calls visit with the key and raw, still-quoted destination list
// of every valiases entry, joining lines the way Exim's lsearch lookup does: a
// line that starts with white space continues the entry above it.
// A file whose entries repeat more text than an account file may hold is
// refused as too large: a caller keeps the key once per destination.
func ReadValiases(r io.Reader, visit func(key, rawDest string) error) error {
	// Exim reads a line in pieces of this size and sees each only up to a NUL.
	// A piece that lost its line end that way is joined to the next one.
	const eximPiece = 4095

	budget := accountFileMaxBytes

	reader := bufio.NewReader(r)
	var key string
	var dest strings.Builder
	flush := func() error {
		rawDest := strings.Trim(dest.String(), eximSpace)
		dest.Reset()
		if key == "" || rawDest == "" {
			return nil
		}
		// Charge the key per actual destination. Quoted commas and
		// rejection messages can occupy much of a single item.
		budget -= len(rawDest)
		if !strings.Contains(rawDest, ",") {
			budget -= valiasDestOverhead + len(key)
		} else {
			walkMailList(rawDest, func(item string, _ bool) bool {
				if strings.Trim(item, eximSpace) != "" {
					budget -= valiasDestOverhead + len(key)
				}
				return budget >= 0
			})
		}
		if budget < 0 {
			return errAccountFileTooLarge
		}
		return visit(key, rawDest)
	}
	lineStart, comment := true, false
	var err error
	for err == nil {
		// Callers already bound the file. A smaller line limit would drop
		// every alias following a long line.
		var line string
		line, err = reader.ReadString('\n')
		for line != "" {
			piece := line
			if strings.IndexByte(line, 0) >= 0 {
				piece = line[:min(len(line), eximPiece)]
			}
			line = line[len(piece):]
			text, _, cut := strings.Cut(piece, "\x00")
			ended := !cut && strings.HasSuffix(text, "\n")
			if ended {
				text = strings.TrimRight(text, eximSpace)
			}
			switch {
			case !lineStart:
				if !comment {
					dest.WriteString(text)
				}
			case text == "" || text[0] == '#':
				// Keep the key: Exim documents these lines as ignored inside
				// an entry, so a line continuing it is still reported.
				comment = true
				if visitErr := flush(); visitErr != nil {
					return visitErr
				}
			case strings.IndexByte(eximSpace, text[0]) >= 0:
				comment = false
				dest.WriteByte(' ')
				dest.WriteString(strings.TrimLeft(text, eximSpace))
			default:
				comment = false
				if visitErr := flush(); visitErr != nil {
					return visitErr
				}
				var rest string
				key, rest = splitValiasLine(text)
				dest.WriteString(rest)
			}
			lineStart = ended
		}
	}
	if visitErr := flush(); visitErr != nil {
		return visitErr
	}
	if err == io.EOF {
		err = nil
	}
	return err
}

// ValiasEntry is one destination of one valiases alias.
type ValiasEntry struct {
	LocalPart string
	Domain    string
	Dest      string
	// ListFile is the included file that holds the destination, or "".
	ListFile string
}

// IsExternal reports whether the destination leaves the server or may do so. An
// include that is still there could not be read.
func (e ValiasEntry) IsExternal(localDomains map[string]bool) bool {
	return strings.HasPrefix(e.Dest, valiasInclude) || IsExternalDest(e.Dest, localDomains)
}

// ListDetails says where an included destination comes from, for a finding.
func (e ValiasEntry) ListDetails() string {
	switch {
	case e.ListFile == "":
		return ""
	case strings.HasPrefix(e.Dest, valiasInclude):
		return "\nThe included file could not be checked, so review it."
	}
	return "\nIncluded file: " + printableMailText(e.ListFile)
}

const (
	valiasInclude         = ":include:"
	maxValiasIncludeDepth = 8
	// valiasIncludeCost is the least that reading one file takes from the budget.
	valiasIncludeCost = 4096
)

// ExpandValiasIncludes replaces every include by the destinations its file
// lists. One stays when its file is outside the home of the domain's account or
// goes past a limit. The files of one valiases file share a budget, repeats
// included, because many aliases can name the same large list.
func ExpandValiasIncludes(entries []ValiasEntry, fileDomain string) []ValiasEntry {
	if !slices.ContainsFunc(entries, func(e ValiasEntry) bool { return strings.HasPrefix(e.Dest, valiasInclude) }) {
		return entries
	}
	home := ""
	if owner := MailOwner(fileDomain); filepath.IsLocal(owner) && filepath.Base(owner) == owner && owner != "." {
		home = accountHomeDir(owner)
	}
	budget := newFilterBudget()
	out := make([]ValiasEntry, 0, len(entries))
	for _, e := range entries {
		out = expandValiasInclude(out, e, home, &budget)
	}
	return out
}

func expandValiasInclude(out []ValiasEntry, e ValiasEntry, home string, budget *filterBudget) []ValiasEntry {
	path, ok := strings.CutPrefix(e.Dest, valiasInclude)
	if !ok {
		return append(out, e)
	}
	type include struct {
		path  string
		depth int
	}
	path = strings.Trim(path, eximSpace)
	queue := []include{{path, 1}}
	// A file that comes up again adds no destination, so a loop ends here.
	seen := map[string]bool{path: true}
	for len(queue) > 0 {
		file := queue[0]
		queue = queue[1:]
		e.ListFile = file.path
		complete := false
		if file.depth <= maxValiasIncludeDepth {
			text, err := readValiasInclude(home, file.path, budget)
			if errors.Is(err, os.ErrNotExist) {
				continue // Exim forwards nothing
			}
			complete = err == nil
			parseIncludedList(text, func(dest string) bool {
				// Every finding repeats the address and the source of the list.
				complete = budget.take(1, valiasDestOverhead+len(e.LocalPart)+len(e.Domain)+len(file.path)+len(dest))
				if !complete {
					return false
				}
				if nested, ok := strings.CutPrefix(dest, valiasInclude); ok {
					nested = strings.Trim(nested, eximSpace)
					if !seen[nested] {
						seen[nested] = true
						queue = append(queue, include{nested, file.depth + 1})
					}
					return true
				}
				e.Dest = dest
				out = append(out, e)
				return true
			})
		}
		if !complete {
			e.Dest = valiasInclude + file.path
			out = append(out, e)
		}
	}
	return out
}

// readValiasInclude reads an included file. The daemon can read more than the
// account, so the file must lie in the account's home, also behind links.
func readValiasInclude(home, path string, budget *filterBudget) (string, error) {
	if home == "" || !strings.HasPrefix(path, home+"/") {
		return "", os.ErrPermission
	}
	if !budget.take(1, valiasIncludeCost) || budget.text == 0 {
		return "", errAccountFileTooLarge
	}
	data, err := readFilterMessage(home, path, min(budget.text, maxFilterScriptBytes))
	within := budget.take(0, len(data)) && len(data) <= maxFilterScriptBytes
	if err != nil {
		return "", err
	}
	if !within {
		return "", errAccountFileTooLarge
	}
	return string(data), nil
}

// parseIncludedList visits each destination of an included file, unquoted. The
// file holds one address list per line, and a line can be a comment.
func parseIncludedList(content string, visit func(dest string) bool) {
	// Exim holds the file as a C string.
	content, _, _ = strings.Cut(content, "\x00")
	for content != "" {
		line, rest, _ := strings.Cut(content, "\n")
		first, ended := true, false
		closed := walkMailList(line, func(item string, _ bool) bool {
			ended = ended || first && isMailDirective(bareMailItem(item))
			first = false
			return true
		})
		if !closed {
			// Exim can join an open quote, comment or backslash with the next lines.
			line, rest = strings.ReplaceAll(content, "\n", ","), ""
		}
		for dest := range SplitValiasDests(line) {
			if dest != "" && !visit(dest) {
				return
			}
		}
		if ended {
			return
		}
		content = rest
	}
}

// ValiasIncludeState compares what the included files of one valiases file add
// with the last audit, because they can change while that file stays the same.
// The key is "" when there is nothing to record.
func ValiasIncludeState(db *store.DB, domain string, entries []ValiasEntry) (key, hash string, isNew bool) {
	h := sha256.New()
	found := false
	for _, e := range entries {
		if e.ListFile != "" {
			found = true
			_, _ = fmt.Fprintf(h, "%s@%s: %s\n", e.LocalPart, e.Domain, e.Dest)
		}
	}
	key, hash = "valiases:"+domain+":include", fmt.Sprintf("%x", h.Sum(nil))
	if found {
		return key, hash, forwarderFileIsNew(db, "email:fwd_last_refresh", key, hash)
	}
	if _, known := db.GetForwarderHash(key); !known {
		return "", "", false
	}
	return key, hash, false
}

// ParseValiasEntries reads a valiases file for fileDomain and returns one
// entry per destination. cPanel keys aliases by full address
// ("bob@example.com"); a bare key ("bob", "*") belongs to fileDomain.
func ParseValiasEntries(r io.Reader, fileDomain string) ([]ValiasEntry, error) {
	var entries []ValiasEntry
	err := ReadValiases(r, func(key, rawDest string) error {
		localPart, domain := key, fileDomain
		if at := strings.LastIndexByte(key, '@'); at > 0 && at < len(key)-1 {
			localPart, domain = key[:at], key[at+1:]
		}
		for d := range SplitValiasDests(rawDest) {
			if d != "" {
				entries = append(entries, ValiasEntry{LocalPart: localPart, Domain: domain, Dest: d})
			}
		}
		return nil
	})
	if errors.Is(err, errAccountFileTooLarge) {
		return nil, err
	}
	return entries, err
}

// unquoteValiasDest strips one pair of double or single quotes that encloses
// the whole destination. cPanel writes pipe and command destinations quoted
// ("|/path args"). Any other quotes stay, and mark a pipe as not from cPanel.
func unquoteValiasDest(s string) string {
	s = strings.Trim(s, eximSpace)
	if s == "" || s[0] != '"' && s[0] != '\'' {
		return s
	}
	quote, end := s[0], 1
	for end < len(s) && s[end] != quote {
		if s[end] == '\\' {
			end++
		}
		end++
	}
	if end != len(s)-1 {
		return s
	}
	bare := strings.Trim(s[1:end], eximSpace)
	if quote == '\'' || !strings.HasPrefix(bare, "|") && !strings.HasPrefix(bare, "/") || !strings.Contains(bare, `\`) {
		return bare
	}
	// Exim removes one backslash layer from a pipe or file, but first tries the
	// text as an address. Decode only what is reported either way.
	var b strings.Builder
	for i := 0; i < len(bare); i++ {
		if bare[i] == '\\' && i+1 < len(bare) {
			i++
		}
		b.WriteByte(bare[i])
	}
	if decoded := b.String(); IsPipeForwarder(decoded) || isDevNullForwarder(decoded) {
		return decoded
	}
	return s
}

// SplitValiasDests visits every destination in a raw valiases list, unquoted.
// Stream the destinations so the entry budget applies before a long list
// of commas can allocate a slice for every field.
func SplitValiasDests(dest string) iter.Seq[string] {
	return func(yield func(string) bool) {
		walkMailList(dest, func(item string, _ bool) bool { return yield(unquoteValiasDest(item)) })
	}
}

// ValiasAddresses visits the destinations of a raw valiases list that Exim may
// read as an address, unquoted, and whether nothing in the list can keep
// the mail from it.
func ValiasAddresses(dest string) iter.Seq2[string, bool] {
	return func(yield func(string, bool) bool) {
		walkMailList(dest, func(item string, certain bool) bool {
			// Look before escapes are gone: they can join a pipe into an address.
			return !mayBeAddress(bareMailItem(item)) || yield(unquoteValiasDest(item), certain)
		})
	}
}

// bareMailItem strips the double quotes that Exim ignores around a whole item.
func bareMailItem(item string) string {
	item = strings.Trim(item, eximSpace)
	if len(item) > 1 && item[0] == '"' && item[len(item)-1] == '"' {
		item = strings.Trim(item[1:len(item)-1], eximSpace)
	}
	return item
}

// isMailDirective reports whether an item is one that ends the list for Exim.
// All text after it is a message for the sender.
func isMailDirective(bare string) bool {
	return strings.HasPrefix(bare, ":fail:") || strings.HasPrefix(bare, ":defer:") || strings.HasPrefix(bare, ":blackhole:")
}

// mayHideNext reports whether Exim can drop an item with the ones after it, as a
// comment, a directive or a broken address does.
func mayHideNext(item string) bool {
	item = bareMailItem(item)
	if strings.Contains(item, "<") {
		_, _, plain := SplitMailAddress(item)
		return !plain
	}
	return item != "" && strings.IndexByte("#:@", item[0]) >= 0
}

// walkMailList visits each item of an address list and reports whether the last
// one is closed. Commas count for nothing after a backslash, in double quotes
// and in comments, in which quotes mean nothing. Single quotes have no meaning.
// A list that starts with "#" is a comment, and one that starts with a directive
// ends there. After any other item both can be a part of a broken one, so the
// items behind them are visited too, but not as certain to get the mail.
func walkMailList(list string, visit func(item string, certain bool) bool) (closed bool) {
	list = strings.TrimLeft(list, eximSpace+",")
	if strings.HasPrefix(list, "#") {
		return true
	}
	start, depth := 0, 0
	quoted, escaped, certain := false, false, true
	for i := 0; i < len(list); i++ {
		switch c := list[i]; {
		case c == '\\':
			i++
			escaped = i == len(list)
		case c == '(' && !quoted:
			depth++
		case depth > 0:
			if c == ')' {
				depth--
			}
		case c == '"':
			quoted = !quoted
		case c == ',' && !quoted:
			item := list[start:i]
			certain = certain && !mayHideNext(item)
			if !visit(item, certain) {
				return false
			}
			if start == 0 && isMailDirective(bareMailItem(item)) {
				return true
			}
			start = i + 1
		}
	}
	last := list[start:]
	return visit(last, certain && !mayHideNext(last)) && (!quoted && !escaped && depth == 0 || start == 0 && isMailDirective(bareMailItem(last)))
}

// Exim delivers a pipe that is also a valid address to that address, as in
// "|/program <user@example.com>" or "|/program@example.com".
var pipeReadAsAddress = regexp.MustCompile(`[<(]|[ \t\r\n\v\f][@.]|^(?:\\(?s:.)|"(?:\\(?s:.)|[^"\\])*"|[^ \t\r\n\v\f"\\])*@`)

// mayBeAddress reports whether Exim may read a destination as an address.
func mayBeAddress(dest string) bool {
	switch {
	case !strings.Contains(dest, "@"):
		// A bare name is a local mailbox.
		return dest != "" && strings.IndexByte(`|/:"(`, dest[0]) < 0
	case dest[0] == '|':
		return pipeReadAsAddress.MatchString(dest)
	}
	return !isMailDirective(dest)
}

// isPipeDest also accepts a pipe that kept its quotes.
func isPipeDest(dest string) bool {
	return strings.HasPrefix(strings.TrimLeft(dest, `"'`+eximSpace), "|")
}

// IsPipeForwarder returns true if the destination is a pipe forwarder,
// excluding pipes whose executed command is a cPanel built-in. cPanel leaves no
// quote open in those.
func IsPipeForwarder(dest string) bool {
	return isPipeDest(dest) && (dest[0] != '|' || !isSafePipe(dest) || pipeReadAsAddress.MatchString(dest) ||
		!walkMailList(dest, func(string, bool) bool { return true }))
}

// isDevNullForwarder returns true if the destination is /dev/null.
func isDevNullForwarder(dest string) bool {
	return dest == "/dev/null"
}

// IsExternalDest returns true unless the destination is proven to stay on the
// server: a name, pipe, file or directive that Exim cannot read as an address
// with a domain, or a plain address in one of the local domains.
func IsExternalDest(dest string, localDomains map[string]bool) bool {
	at := strings.IndexByte(dest, '@')
	if at < 0 || at == len(dest)-1 || !mayBeAddress(dest) {
		return false
	}
	_, domain, ok := SplitMailAddress(dest)
	return !ok || !localDomains[domain]
}

// mailSpecials cannot stand in the domain or an unquoted local part of a plain
// address.
var mailSpecials = func() string {
	specials := "\x7f\"\\()<>@,:;[]"
	for c := rune(0); c <= ' '; c++ {
		specials += string(c)
	}
	return specials
}()

// plainName matches the name that can stand before an address in angle brackets.
var plainName = regexp.MustCompile(`^(?:"[^"\\]*"|[^"\\()<>@,:;])*$`)

// SplitMailAddress returns the local part, unquoted, and the lower-case domain
// of a plain address, which may follow a name in angle brackets. Exim reads
// comments, backslashes and routes too, but what they hide is easy to get wrong,
// so such an address proves nothing.
func SplitMailAddress(address string) (local, domain string, ok bool) {
	address = strings.Trim(address, eximSpace)
	if inner, angled := strings.CutSuffix(address, ">"); angled {
		open := strings.LastIndexByte(inner, '<')
		if open < 0 || !plainName.MatchString(inner[:open]) {
			return "", "", false
		}
		address = inner[open+1:]
	}
	at := strings.LastIndexByte(address, '@')
	if at < 1 || at == len(address)-1 {
		return "", "", false
	}
	local, domain, forbidden := address[:at], address[at+1:], mailSpecials
	if len(local) > 1 && local[0] == '"' && local[len(local)-1] == '"' {
		local, forbidden = local[1:len(local)-1], "\"\\"
	}
	if strings.ContainsAny(local, forbidden) || strings.ContainsAny(domain, mailSpecials) {
		return "", "", false
	}
	return local, strings.ToLower(domain), true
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
		_ = finishMailAudit(ctx, st, db, "email:fwd_last_refresh")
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
		entries = ExpandValiasIncludes(entries, domain)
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
	var includeKey, includeHash string
	includeNew := baselineBatch(ctx) != nil
	if db != nil {
		var changed bool
		includeKey, includeHash, changed = ValiasIncludeState(db, domain, entries)
		includeNew = includeNew || changed
	}
	for _, e := range entries {
		localPart, mailDomain, d := e.LocalPart, e.Domain, e.Dest
		added := isNew
		if e.ListFile != "" {
			added = includeNew
		}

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
				Details:  fmt.Sprintf("Domain: %s\nLocal part: %s\nDestination: %s\nFile: %s\nPipe forwarders execute arbitrary commands on incoming mail.%s", mailDomain, localPart, d, path, e.ListDetails()),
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
				Details:  fmt.Sprintf("Domain: %s\nLocal part: %s\nDestination: /dev/null\nFile: %s\nAll mail to this address is silently discarded.%s", mailDomain, localPart, path, e.ListDetails()),
				Domain:   domain,
				TenantID: MailOwner(domain),
			})
			continue
		}

		if e.IsExternal(localDomains) && added {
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
				Details:  fmt.Sprintf("Domain: %s\nLocal part: %s\nDestination: %s\nFile: %s%s", mailDomain, localPart, d, path, e.ListDetails()),
				Domain:   domain,
				TenantID: MailOwner(domain),
			})
		}
	}

	if complete && db != nil {
		if err := recordMailRuleHash(ctx, db, hashKey, currentHash, isNew); err != nil {
			complete = false
		}
		if includeKey != "" {
			if err := recordMailRuleHash(ctx, db, includeKey, includeHash, includeNew); err != nil {
				complete = false
			}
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
		if err := recordMailRuleHash(ctx, db, "vfilters:"+domain, currentHash, isNew); err != nil {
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
