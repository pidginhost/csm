package webui

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/integrity"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/safepath"
)

// jsonForScript marshals v to JSON and returns it as template.JS suitable
// for direct substitution into a <script> block. json.Marshal already
// escapes < > & U+2028 U+2029 to \uXXXX form, so the output cannot break
// out of the surrounding <script> tag or trigger JS line-terminator
// parsing quirks. On marshal failure the fallback is the JS literal
// "null" so the enclosing template still parses.
func jsonForScript(v interface{}) template.JS {
	b, err := json.Marshal(v)
	if err != nil {
		return template.JS("null")
	}
	// Defense-in-depth: Go's json.Marshal has historically escaped these
	// by default, but an explicit pass guarantees the contract even if
	// that default ever changes or the input arrived pre-encoded.
	b = bytes.ReplaceAll(b, []byte("<"), []byte(`\u003c`))
	b = bytes.ReplaceAll(b, []byte(">"), []byte(`\u003e`))
	b = bytes.ReplaceAll(b, []byte("&"), []byte(`\u0026`))
	b = bytes.ReplaceAll(b, []byte("\u2028"), []byte(`\u2028`))
	b = bytes.ReplaceAll(b, []byte("\u2029"), []byte(`\u2029`))
	// #nosec G203 -- Output is JSON bytes with HTML/JS-dangerous codepoints
	// escaped above; safe to hand to html/template as JS.
	return template.JS(b)
}

func decodeJSONBodyLimited(w http.ResponseWriter, r *http.Request, limit int64, dst interface{}) error {
	if limit <= 0 {
		limit = 64 * 1024
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return fmt.Errorf("request body must contain a single JSON value")
	}
	return nil
}

// validateEximMessageID rejects message ids that would be unsafe to
// interpolate into filesystem paths. Real Exim ids are of the form
// 6-6-2 on Exim 4.96 and older, and 6-11-4 on Exim 4.97 and newer. The
// validator accepts anything with the same character class so callers can use
// shorter fixtures in tests while still blocking `..`, `/`, `\`, dots, NUL
// bytes, and other shell / path-traversal metacharacters even if the inner
// Quarantine layer's filepath.Base() guard regresses.
func validateEximMessageID(id string) error {
	if id == "" {
		return fmt.Errorf("message id is required")
	}
	if len(id) > 32 {
		return fmt.Errorf("message id too long (%d chars, max 32)", len(id))
	}
	for _, c := range id {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
			return fmt.Errorf("message id contains invalid character: %q", c)
		}
	}
	return nil
}

// mustBeWithin resolves candidate against root and reports whether the
// result still lives inside root after symlink and `..` resolution.
// Returns the cleaned absolute path on success. Defense-in-depth for any
// handler that takes a user-supplied path fragment, joins it under a
// trusted root, and hands the result to os.Remove / os.RemoveAll / etc.
func mustBeWithin(root, candidate string) (string, error) {
	if root == "" {
		return "", fmt.Errorf("root is required")
	}
	absRoot, err := filepath.Abs(filepath.Clean(root))
	if err != nil {
		return "", fmt.Errorf("resolve root: %w", err)
	}
	absRoot, err = filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", fmt.Errorf("resolve root symlinks: %w", err)
	}

	abs, err := resolvePathUnderRoot(absRoot, rootRelativeCandidate(candidate))
	if err != nil {
		return "", err
	}
	if !isPathWithin(abs, absRoot) {
		return "", fmt.Errorf("path %q escapes root %q", candidate, absRoot)
	}
	return abs, nil
}

func rootRelativeCandidate(candidate string) string {
	if volume := filepath.VolumeName(candidate); volume != "" {
		candidate = strings.TrimPrefix(candidate, volume)
	}
	candidate = strings.TrimLeft(candidate, string(filepath.Separator))
	if candidate == "" {
		return "."
	}
	return candidate
}

func resolvePathUnderRoot(root, rel string) (string, error) {
	parts := pathParts(rel)
	current := root
	symlinkCount := 0

	for i := 0; i < len(parts); i++ {
		part := parts[i]
		switch part {
		case ".", "":
			continue
		case "..":
			current = filepath.Dir(current)
			if !isPathWithin(current, root) {
				return "", fmt.Errorf("path %q escapes root %q", rel, root)
			}
			continue
		}

		next := filepath.Join(current, part)
		info, err := os.Lstat(next)
		if err != nil {
			if os.IsNotExist(err) {
				current = next
				continue
			}
			return "", fmt.Errorf("stat candidate: %w", err)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			current = next
			continue
		}

		symlinkCount++
		if symlinkCount > 255 {
			return "", fmt.Errorf("too many symlinks resolving %q", rel)
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", fmt.Errorf("read symlink: %w", err)
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(next), target)
		}
		target = filepath.Clean(target)
		targetRel, err := filepath.Rel(root, target)
		if err != nil {
			return "", fmt.Errorf("resolve symlink target: %w", err)
		}
		nextParts := append([]string{}, pathParts(targetRel)...)
		nextParts = append(nextParts, parts[i+1:]...)
		parts = nextParts
		current = root
		i = -1
	}

	return filepath.Clean(current), nil
}

func pathParts(path string) []string {
	if path == "" || path == "." {
		return nil
	}
	raw := strings.Split(path, string(filepath.Separator))
	parts := make([]string, 0, len(raw))
	for _, part := range raw {
		if part != "" && part != "." {
			parts = append(parts, part)
		}
	}
	return parts
}

// validateAccountName checks that name is a valid cPanel account name:
// 1-64 characters, alphanumeric and underscore only.
func validateAccountName(name string) error {
	if name == "" {
		return fmt.Errorf("account name is required")
	}
	if len(name) > 64 {
		return fmt.Errorf("account name too long (%d chars, max 64)", len(name))
	}
	if (name[0] < 'a' || name[0] > 'z') && (name[0] < 'A' || name[0] > 'Z') {
		return fmt.Errorf("account name must start with a letter")
	}
	for _, c := range name {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return fmt.Errorf("account name contains invalid character: %c", c)
		}
	}
	return nil
}

// parseAndValidateIP parses an IP string and rejects non-routable addresses
// (loopback, private RFC 1918, link-local, multicast, unspecified, broadcast).
// RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
// are intentionally allowed.
func parseAndValidateIP(s string) (net.IP, error) {
	ip, err := parseRecordedIP(s)
	if err != nil {
		return nil, err
	}
	if ip.IsPrivate() {
		return nil, fmt.Errorf("private address not allowed: %s", strings.TrimSpace(s))
	}
	return ip, nil
}

// parseAllowIP validates an address for an allow action. A private address is
// internal infrastructure: an allow rule does not stop CSM from flagging it,
// infra_ips does.
func parseAllowIP(s string) (net.IP, error) {
	ip, err := parseRecordedIP(s)
	if err != nil {
		return nil, err
	}
	if ip.IsPrivate() {
		return nil, fmt.Errorf("private address not allowed: %s; list internal addresses in infra_ips and restart CSM", strings.TrimSpace(s))
	}
	return ip, nil
}

// parseRecordedIP accepts any address CSM can record as an attack source or
// list in the firewall: the routable ones parseAndValidateIP accepts plus
// private addresses, which internal hosts missing from infra_ips get recorded
// under. Actions that only release an address use it.
func parseRecordedIP(s string) (net.IP, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("IP address is required")
	}

	ip := net.ParseIP(s)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP address: %s", s)
	}

	if ip.IsLoopback() {
		return nil, fmt.Errorf("loopback address not allowed: %s", s)
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return nil, fmt.Errorf("link-local address not allowed: %s", s)
	}
	if ip.IsMulticast() {
		return nil, fmt.Errorf("multicast address not allowed: %s", s)
	}
	if ip.IsUnspecified() {
		return nil, fmt.Errorf("unspecified address not allowed: %s", s)
	}
	// Broadcast: 255.255.255.255
	if ip.Equal(net.IPv4bcast) {
		return nil, fmt.Errorf("broadcast address not allowed: %s", s)
	}

	return ip, nil
}

// validateCIDR parses a CIDR string and rejects overly broad prefixes
// (/0 through /7; minimum allowed is /8).
func validateCIDR(s string) (*net.IPNet, error) {
	if s == "" {
		return nil, fmt.Errorf("CIDR is required")
	}

	_, ipNet, err := net.ParseCIDR(s)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR: %w", err)
	}

	ones, bits := ipNet.Mask.Size()
	minPrefix := 8
	if bits == 128 { // IPv6
		minPrefix = 32
	}
	if ones < minPrefix {
		return nil, fmt.Errorf("CIDR prefix /%d is too broad (minimum /%d)", ones, minPrefix)
	}

	return ipNet, nil
}

// parseDuration parses a human-friendly duration string from the web UI.
// Supported formats: "24h", "7d", "30d", "0" (permanent), "" (permanent).
// Zero means permanent in the block/allow contexts that consume this.
// Unparseable, negative, or out-of-range input is an error to keep a typo or
// integer overflow from silently becoming a permanent rule.
func parseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return 0, nil
	}
	if strings.HasPrefix(s, "-") {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	if strings.HasSuffix(s, "d") {
		num := strings.TrimSuffix(s, "d")
		if num == "" {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		for _, c := range num {
			if c < '0' || c > '9' {
				return 0, fmt.Errorf("invalid duration %q", s)
			}
		}
		days, err := strconv.ParseUint(num, 10, 64)
		const maxDuration = time.Duration(1<<63 - 1)
		if err != nil || days > uint64(maxDuration/(24*time.Hour)) {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d == 0 && strings.ContainsAny(s, "123456789") {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}

// operatorFacingCheck reports whether findings of a check belong in the
// finding lists operators act on. auto_response and auto_block record what
// CSM already did; check_timeout and health describe CSM itself.
func operatorFacingCheck(check string) bool {
	switch check {
	case "auto_response", "auto_block", "check_timeout", "health":
		return false
	}
	return true
}

// isPathUnder returns true if the cleaned path is strictly under the base
// directory. It prevents path traversal via ".." and prefix tricks
// (e.g., /home/username is not under /home/user).
func isPathUnder(path, base string) bool {
	cleanPath := filepath.Clean(path)
	cleanBase := filepath.Clean(base)

	// Ensure base ends with separator so "/home/user" doesn't match "/home/username"
	prefix := cleanBase + string(filepath.Separator)
	return strings.HasPrefix(cleanPath, prefix)
}

func isPathWithin(path, base string) bool {
	return safepath.Within(path, base)
}

// hashLiveStateFile hashes a file for quarantineLiveState; a var so tests
// can count reads.
var hashLiveStateFile = checks.HashAccountFile

// liveStates remembers how a quarantine archive compared with its live file,
// keyed by both files' change keys, so the list does not hash every pair on
// every request. It is cleared when it grows past liveStatesMax entries.
var (
	liveStatesMu sync.Mutex
	liveStates   = map[string]liveStateResult{}
)

const liveStatesMax = 10000

type liveStateResult struct {
	keys  string
	state string
}

func quarantineLiveState(archivePath, originalPath string) string {
	origInfo, err := os.Stat(originalPath)
	if os.IsNotExist(err) {
		return "original_missing"
	}
	if err != nil {
		return "unknown"
	}
	if !origInfo.Mode().IsRegular() {
		return "original_not_file"
	}
	archInfo, err := os.Stat(archivePath)
	if os.IsNotExist(err) {
		return "archive_missing"
	}
	if err != nil {
		return "unknown"
	}
	if !archInfo.Mode().IsRegular() {
		return "archive_not_file"
	}
	if origInfo.Size() != archInfo.Size() {
		return "live_differs"
	}
	pair := archivePath + "\x00" + originalPath
	keys := integrity.FileChangeKey(origInfo) + "|" + integrity.FileChangeKey(archInfo)
	liveStatesMu.Lock()
	cached, ok := liveStates[pair]
	liveStatesMu.Unlock()
	if ok && cached.keys == keys {
		return cached.state
	}
	origHash, err := hashLiveStateFile(originalPath)
	if err != nil {
		return "unknown"
	}
	archHash, err := hashLiveStateFile(archivePath)
	if err != nil {
		return "unknown"
	}
	state := "live_differs"
	if origHash == archHash {
		state = "restored_identical"
	}
	liveStatesMu.Lock()
	if len(liveStates) >= liveStatesMax {
		liveStates = map[string]liveStateResult{}
	}
	liveStates[pair] = liveStateResult{keys: keys, state: state}
	liveStatesMu.Unlock()
	return state
}

const preCleanQuarantineIDPrefix = "pre_clean:"

type quarantineEntryRef struct {
	ID       string
	ItemPath string
	MetaPath string
}

func quarantineEntryID(metaPath string) string {
	id := strings.TrimSuffix(filepath.Base(metaPath), ".meta")
	if filepath.Clean(filepath.Dir(metaPath)) == filepath.Join(quarantineDir, "pre_clean") {
		return preCleanQuarantineIDPrefix + id
	}
	return id
}

// reservedQuarantineNames are subtrees of the quarantine root that are not
// entries: the pre-clean backups and the email quarantine. An ID naming one
// of them resolves to the subtree itself and must never be deleted.
var reservedQuarantineNames = map[string]bool{"pre_clean": true, "email": true}

// quarantineEntryDeletable reports whether an ID resolved to a real
// quarantine entry: not a reserved subtree, and carrying the metadata
// sidecar every quarantined item is written with.
func quarantineEntryDeletable(entry quarantineEntryRef) bool {
	if reservedQuarantineNames[filepath.Base(entry.ItemPath)] {
		return false
	}
	_, err := os.Stat(entry.MetaPath)
	return err == nil
}

func resolveQuarantineEntry(id string) (quarantineEntryRef, error) {
	rawID := strings.TrimSpace(id)
	if rawID == "" {
		return quarantineEntryRef{}, fmt.Errorf("quarantine ID is required")
	}

	baseDir := quarantineDir
	name := rawID
	if strings.HasPrefix(rawID, preCleanQuarantineIDPrefix) {
		baseDir = filepath.Join(quarantineDir, "pre_clean")
		name = strings.TrimPrefix(rawID, preCleanQuarantineIDPrefix)
	}
	name = filepath.Base(name)
	if name == "" || name == "." || name == ".." {
		return quarantineEntryRef{}, fmt.Errorf("invalid quarantine ID")
	}

	itemPath := filepath.Join(baseDir, name)
	if !isPathWithin(itemPath, baseDir) {
		return quarantineEntryRef{}, fmt.Errorf("invalid quarantine ID")
	}

	return quarantineEntryRef{
		ID:       rawID,
		ItemPath: itemPath,
		MetaPath: itemPath + ".meta",
	}, nil
}

// readQuarantineMeta reads and parses a quarantine .meta JSON file.
func readQuarantineMeta(metaPath string) (*checks.QuarantineMeta, error) {
	data, err := checks.ReadAccountFile(metaPath)
	if err != nil {
		return nil, fmt.Errorf("read quarantine meta: %w", err)
	}

	var meta checks.QuarantineMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, fmt.Errorf("parse quarantine meta: %w", err)
	}

	return &meta, nil
}

// listMetaFiles returns the full paths of all .meta files in dir (non-recursive).
// Returns nil on any error (e.g., directory does not exist).
func listMetaFiles(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}

	var metas []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(e.Name(), ".meta") {
			metas = append(metas, filepath.Join(dir, e.Name()))
		}
	}
	return metas
}

// Tests redirect platform and scratch roots without changing the config scope.
var quarantineRestoreRoots []string

func quarantineRootsForConfig(cfg *config.Config) ([]string, error) {
	roots := slices.Clone(quarantineRestoreRoots)
	aliasRoots := roots
	if roots == nil {
		scratch := []string{"/tmp", "/dev/shm", "/var/tmp"}
		roots = append(checks.AccountHomeRoots(), scratch...)
		// Only the platform defaults and scratch directories support aliases.
		// A previously discovered partition may have been replaced since refresh.
		aliasRoots = append(platform.Detect().AccountHomeRoots(), scratch...)
	}
	for _, root := range aliasRoots {
		if resolved, err := filepath.EvalSymlinks(root); err == nil && resolved != root {
			roots = append(roots, resolved)
		}
	}
	if cfg != nil {
		configured, err := platform.ResolveAccountRoots(cfg.AccountRoots)
		return append(roots, configured...), err
	}
	return roots, nil
}

var errOutsideRestoreRoots = errors.New("restore path is outside the allowed restore roots")

func validateQuarantineRestorePath(path string, roots []string) (string, error) {
	cleanPath := filepath.Clean(strings.TrimSpace(path))
	if cleanPath == "" {
		return "", fmt.Errorf("restore path is required")
	}
	if !filepath.IsAbs(cleanPath) {
		return "", fmt.Errorf("restore path must be absolute")
	}
	if checks.InJailMount(cleanPath) {
		return "", fmt.Errorf("restore path is inside a jailed-shell mount: %s", cleanPath)
	}
	if !pathWithinAny(cleanPath, roots) {
		return "", fmt.Errorf("%w: %s", errOutsideRestoreRoots, cleanPath)
	}

	ancestor, err := nearestExistingAncestor(cleanPath)
	if err != nil {
		return "", err
	}
	resolvedAncestor, err := filepath.EvalSymlinks(ancestor)
	if err != nil {
		return "", fmt.Errorf("cannot validate restore path: %w", err)
	}
	// The file and some parents can be missing after quarantine. Reattach
	// that suffix to the resolved ancestor to check the actual destination.
	suffix, err := filepath.Rel(ancestor, cleanPath)
	if err != nil {
		return "", err
	}
	if checks.InJailMount(filepath.Join(resolvedAncestor, suffix)) {
		return "", fmt.Errorf("restore path resolves inside a jailed-shell mount: %s", cleanPath)
	}
	if !pathWithinAny(resolvedAncestor, roots) {
		return "", fmt.Errorf("restore path escapes the allowed restore roots: %s", cleanPath)
	}
	if accountRoot := homeAccountRoot(cleanPath); accountRoot != "" && !isPathWithin(resolvedAncestor, accountRoot) {
		return "", fmt.Errorf("restore path escapes the account boundary: %s", cleanPath)
	}

	return cleanPath, nil
}

func pathWithinAny(path string, bases []string) bool {
	for _, base := range bases {
		if isPathWithin(path, base) {
			return true
		}
	}
	return false
}

func nearestExistingAncestor(path string) (string, error) {
	current := filepath.Clean(path)
	for {
		if _, err := os.Lstat(current); err == nil {
			return current, nil
		} else if !os.IsNotExist(err) {
			return "", fmt.Errorf("cannot stat restore path: %w", err)
		}

		parent := filepath.Dir(current)
		if parent == current {
			return "", fmt.Errorf("restore path has no existing ancestor: %s", path)
		}
		current = parent
	}
}

func homeAccountRoot(path string) string {
	return checks.RemediationAccountBoundary(path)
}
