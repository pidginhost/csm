package checks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

// CheckOpenBasedir verifies that each cPanel account has proper PHP
// isolation via CageFS and/or open_basedir.
// Flags accounts where CageFS is disabled AND open_basedir is not set.
func CheckOpenBasedir(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
	var findings []alert.Finding

	// Check global CageFS mode
	cageFSMode, err := getCageFSMode()
	if err != nil {
		// Without the mode every account would look like it has no CageFS.
		markCheckIncomplete(ctx, "open_basedir")
		return nil
	}

	// Get list of disabled CageFS users (if mode is "Enable All", check exceptions)
	disabledUsers, err := getCageFSDisabledUsers(ctx, cageFSMode)
	if err != nil {
		markCheckIncomplete(ctx, "open_basedir")
	}

	users, err := cPanelUsersForOpenBasedirScan(ctx)
	markScanReadError(ctx, "open_basedir", err)
	if cageFSMode == "unknown" && len(disabledUsers) == 0 {
		for _, user := range users {
			disabledUsers[user] = true
		}
	}

	// For users without CageFS, check if open_basedir is set
	for _, user := range users {
		// Skip if CageFS is active for this user
		if !disabledUsers[user] || accountHomeDir(user) == "" {
			continue
		}

		// CageFS is disabled for this user - check open_basedir
		if !hasOpenBasedir(user) {
			findings = append(findings, alert.Finding{
				Severity: alert.High,
				Check:    "open_basedir",
				Message:  fmt.Sprintf("Account %s has no PHP isolation: CageFS disabled and no open_basedir", user),
				Details:  "This account's PHP scripts can read any file on the server including other accounts' wp-config.php and /etc/shadow",
			})
		}
	}

	return findings
}

func cPanelUsersForOpenBasedirScan(ctx context.Context) ([]string, error) {
	if account := AccountFromContext(ctx); account != "" {
		if _, err := osFS.Stat(filepath.Join("/var/cpanel/users", account)); err != nil {
			return nil, err
		}
		return []string{account}, nil
	}

	userDirs, err := osFS.ReadDir("/var/cpanel/users")
	users := make([]string, 0, len(userDirs))
	for _, userEntry := range userDirs {
		users = append(users, userEntry.Name())
	}
	return users, err
}

func getCageFSMode() (string, error) {
	// CageFS mode file
	data, err := osFS.ReadFile("/etc/cagefs/cagefs.mp")
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	content := strings.TrimSpace(string(data))
	if content != "" {
		return "enabled", nil
	}
	return "unknown", nil
}

// getCageFSDisabledUsers returns an error when CageFS is on and its exceptions
// are not known. Without CageFS every user counts as one.
func getCageFSDisabledUsers(ctx context.Context, mode string) (map[string]bool, error) {
	disabled := make(map[string]bool)

	// Check cagefsctl --list-disabled
	out, err := cmdExec.RunContextStdout(ctx, "cagefsctl", "--list-disabled")
	if commandOutputLimited(err) {
		return disabled, err
	}
	if err != nil && (mode != "enabled" || commandAbsent(err)) {
		return disabled, nil
	}
	if out != nil {
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			user := strings.TrimSpace(line)
			if user != "" {
				disabled[user] = true
			}
		}
	}

	return disabled, err
}

// hasOpenBasedir reports whether an open_basedir that is in effect keeps the
// account's PHP out of /. The account can write two of the files, so a value
// there that lifts the restriction beats one set elsewhere.
func hasOpenBasedir(user string) bool {
	restricted := false
	docRoot := filepath.Join(accountHomeDir(user), "public_html")
	for name, read := range map[string]func([]byte) (restricted, lifted bool){
		".user.ini": iniOpenBasedir,
		".htaccess": htaccessOpenBasedir,
	} {
		data, err := readLinkedTenantSettings(filepath.Join(docRoot, name))
		if err != nil {
			continue
		}
		limits, lifted := read(data)
		if lifted {
			return false
		}
		restricted = restricted || limits
	}
	if restricted {
		return true
	}

	// Check per-user PHP config set via cPanel MultiPHP
	phpConfDirs, _ := osFS.Glob("/opt/cpanel/ea-php*/root/etc/php.d/")
	for _, confDir := range phpConfDirs {
		userConf := filepath.Join(confDir, "local.ini")
		if data, err := osFS.ReadFile(userConf); err == nil {
			if limits, lifted := iniOpenBasedir(data); limits && !lifted {
				return true
			}
		}
	}

	return false
}

func iniOpenBasedir(content []byte) (restricted, lifted bool) {
	// A [PATH=] or [HOST=] section covers only part of the server and stays
	// open to the end of the file.
	global := content[:0]
	for line := range bytes.Lines(content) {
		if heading := bytes.TrimSpace(line); bytes.HasPrefix(heading, []byte("[")) && phpshield.INISection(heading, "") != "" {
			break
		}
		global = content[:len(global)+len(line)]
	}
	for _, directives := range parsePHPIniDirectiveSets(string(global)) {
		if value, ok := directives["open_basedir"]; ok {
			off := openBasedirUnrestricted(value)
			lifted = lifted || off
			restricted = restricted || !off
		}
	}
	return restricted, lifted
}

func htaccessOpenBasedir(content []byte) (restricted, lifted bool) {
	var scopes shieldApacheScopes
	for _, logical := range htaccessLogicalByteLines(content) {
		text := strings.TrimSpace(logical.text)
		if strings.HasPrefix(text, "<") {
			scopes.consume(text, platform.WSApache)
			continue
		}
		fields, valid := parseApacheDirectiveFields(text)
		if !valid || len(fields) != 3 || fields[1] != "open_basedir" ||
			!strings.EqualFold(fields[0], "php_value") && !strings.EqualFold(fields[0], "php_admin_value") {
			continue
		}
		if openBasedirUnrestricted(fields[2]) {
			lifted = true
		} else if !scopes.restricted && !scopes.invalid {
			restricted = true
		}
	}
	return restricted, lifted
}

// CheckSymlinkAttacks detects symbolic links inside user public_html
// directories that point outside the account's own directory.
// This is a classic shared hosting attack to read other users' files.
func CheckSymlinkAttacks(ctx context.Context, _ *config.Config, st *state.Store) []alert.Finding {
	var findings []alert.Finding

	for _, homeEntry := range scanHomeDirsWithCoverage(ctx, "symlink_attacks") {
		if !homeEntry.IsDir() {
			continue
		}
		homeDir := scanHomeDirPath(homeEntry)
		findings = append(findings, scanSite(ctx, homeDir, func(ctx context.Context) []alert.Finding {
			return accountSymlinkAttacks(ctx, st, homeEntry.Name(), homeDir)
		})...)
	}

	return findings
}

func accountSymlinkAttacks(ctx context.Context, st *state.Store, user, homeDir string) []alert.Finding {
	var findings []alert.Finding
	docRoot := filepath.Join(homeDir, "public_html")

	scan := newSymlinkScan(ctx, user, homeDir, &findings)
	// The document root can be the link that leaves the account.
	info, err := osFS.Lstat(docRoot)
	markTenantReadError(ctx, "symlink_attacks", err)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		docRoot = scan.follow(docRoot)
	}
	if docRoot != "" {
		scan.directory(docRoot, 4, scan.outside(docRoot))
	}
	if scan.stopped {
		scan.keepEarlier(st)
	}
	return findings
}

func scanForMaliciousSymlinks(ctx context.Context, dir, user, homeDir string, maxDepth int, findings *[]alert.Finding) {
	newSymlinkScan(ctx, user, homeDir, findings).directory(dir, maxDepth, false)
}

const (
	symlinkMaxHops = 40 // the kernel refuses a longer chain
	// symlinkMaxSteps bounds the path components looked up for one link. No
	// ordinary link comes near it.
	symlinkMaxSteps = 1024
	// symlinkMaxFindings bounds what one account can put in the list of
	// findings, which all accounts share.
	symlinkMaxFindings = 100
)

// symlinkMaxWork bounds the bytes of path handled for the links of one account,
// so that an account full of slow ones cannot use up the time of the check. A
// site with hundreds of thousands of ordinary links stays below it. A var so
// that tests can shrink it.
var symlinkMaxWork = 1 << 28

// symlinkScan judges the links an account's web server can follow.
type symlinkScan struct {
	ctx           context.Context
	user, homeDir string
	findings      *[]alert.Finding
	scanned       map[string]int // directory -> depth it was scanned to
	reported      map[string]bool
	work          int  // counts up to symlinkMaxWork
	stopped       bool // the rest of the account is not checked
}

func newSymlinkScan(ctx context.Context, user, homeDir string, findings *[]alert.Finding) *symlinkScan {
	return &symlinkScan{
		ctx: ctx, user: user, homeDir: homeDir, findings: findings,
		scanned: make(map[string]int), reported: make(map[string]bool),
	}
}

// spend counts n bytes of path handled. It returns false, after a
// finding, when the account has used up its share.
func (s *symlinkScan) spend(n int) bool {
	if s.stopped {
		return false
	}
	if s.work += n; s.work > symlinkMaxWork {
		s.stop("Symlinks take too long to follow")
	}
	return !s.stopped
}

// stop ends the check of the account. The finding names the home, because the
// link where it stops can differ at the next scan.
func (s *symlinkScan) stop(reason string) {
	s.stopped = true
	s.add(reason+", the rest were not checked: "+s.homeDir, "User: "+s.user, s.homeDir)
}

// keepEarlier reports again what was found in the account before, the oldest
// first, because the scan stopped before it could look at every link.
func (s *symlinkScan) keepEarlier(st *state.Store) {
	if st == nil {
		return
	}
	earlier := st.LatestFindings()
	slices.SortStableFunc(earlier, func(a, b alert.Finding) int { return a.FirstSeen.Compare(b.FirstSeen) })
	kept := 0
	for _, f := range earlier {
		if kept == symlinkMaxFindings {
			return
		}
		if f.Check != "symlink_attack" || f.TenantID != s.user || s.reported[f.FilePath] {
			continue
		}
		info, err := osFS.Lstat(f.FilePath)
		markTenantReadError(s.ctx, "symlink_attacks", err)
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			s.add(f.Message, f.Details, f.FilePath)
			kept++
		}
	}
}

func (s *symlinkScan) outside(dir string) bool {
	_, user, _ := accountRootOf(filepath.Join(dir, "x"))
	return user != s.user && !strings.HasPrefix(dir+"/", s.homeDir+"/")
}

// directory scans dir. Outside the account, root's own links do not count. Any
// other user's do: it can be a second account of the same attacker.
func (s *symlinkScan) directory(dir string, maxDepth int, outside bool) {
	if maxDepth <= s.scanned[dir] || s.ctx.Err() != nil || s.stopped {
		return
	}
	s.scanned[dir] = maxDepth

	entries, err := osFS.ReadDir(dir)
	markTenantReadError(s.ctx, "symlink_attacks", err)
	if s.beyondPathMax(dir, dir, err) {
		return
	}

	for _, entry := range entries {
		if s.ctx.Err() != nil || s.stopped {
			return
		}
		fullPath := filepath.Join(dir, entry.Name())
		if outside && !s.spend(len(fullPath)) {
			return
		}
		if entry.Type()&os.ModeSymlink == 0 {
			if entry.IsDir() {
				s.directory(fullPath, maxDepth-1, outside)
			}
			continue
		}
		// A shorter route to the directory can reveal more children,
		// but links reported on the first visit have already counted.
		if s.reported[fullPath] || outside && rootOwnsLink(fullPath) {
			continue
		}
		target := s.follow(fullPath)
		if target == "" || strings.HasPrefix(target+"/", "/proc/") {
			continue
		}
		info, err := osFS.Lstat(target)
		markTenantReadError(s.ctx, "symlink_attacks", err)
		if err != nil || !info.IsDir() {
			continue
		}
		// What a linked directory holds is within reach too.
		s.directory(target, maxDepth-1, s.outside(target))
	}
}

// follow resolves link the way the kernel does and judges the path after every
// hop, because a link inside the account can lead on to one that leaves it. It
// returns what the link leads to, or "" after a finding, for a dangling link
// and when the account has used up its share of the check.
func (s *symlinkScan) follow(link string) string {
	cur, rest := filepath.Dir(link), filepath.Base(link)
	hops := 0
	// Cleaning before expanding a directory link can put its parent in
	// another account. Judge each hop as soon as its last ".." resolves.
	// Every expanded target has a trailing slash, even at the last hop.
	pending := false
	judgeHop := func() bool {
		pending = strings.HasPrefix(rest, "../") || strings.Contains(rest, "/../")
		return !pending && s.judge(link, filepath.Join(cur, rest))
	}
	for steps := 0; rest != ""; steps++ {
		if steps == symlinkMaxSteps {
			s.report("Symlink path too long to follow: "+link, "User: "+s.user, link)
			return ""
		}
		var name string
		name, rest, _ = strings.Cut(rest, "/")
		if !s.spend(len(cur) + len(name)) {
			return ""
		}
		switch name {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			if pending && judgeHop() {
				return ""
			}
			continue
		}
		next := filepath.Join(cur, name)
		// /proc/self would name CSM instead of the process that opens the link.
		// What its links lead to is known without reading them.
		procLink := true
		switch {
		case procRootPrefix.FindString(next) == next:
			cur = "/"
		case next == "/proc/thread-self":
			cur = "/proc/self/task/0"
		case procOpen.MatchString(next):
			if rest == "" && procStdio.MatchString(next) {
				return ""
			}
			s.report("Symlink through the working directory or an open file of a process: "+link, "User: "+s.user+"\nWhat it opens depends on the process that follows it", link)
			return ""
		default:
			procLink = false
		}
		if procLink {
			if judgeHop() {
				return ""
			}
			continue
		}
		// A home can itself be root's link to another volume. A process that is
		// not running now can be when the link is opened.
		if strings.HasPrefix(s.homeDir+"/", next+"/") || strings.HasPrefix(next, "/proc/self") || procDirectory.MatchString(next) {
			cur = next
			continue
		}
		target, err := osFS.Readlink(next)
		if errors.Is(err, syscall.EINVAL) { // not a link
			cur = next
			continue
		}
		if err != nil {
			if !s.beyondPathMax(link, next, err) {
				markTenantReadError(s.ctx, "symlink_attacks", err)
				if pending {
					s.judge(link, filepath.Join(next, rest))
				}
			}
			return ""
		}
		if hops++; hops > symlinkMaxHops {
			return ""
		}
		if filepath.IsAbs(target) {
			cur = "/"
		}
		// A system directory that root moved elsewhere, such as the MySQL
		// data to a home partition, is still that system directory.
		moved := isSystemLinkTarget(filepath.Join(next, rest)) &&
			!symlinkTargetSensitive(filepath.Join(cur, target)) && rootOwnsLink(next)
		rest = target + "/" + rest
		if !s.spend(len(rest)) {
			return ""
		}
		if moved {
			pending = false
			continue
		}
		if judgeHop() {
			return ""
		}
	}
	return cur
}

// beyondPathMax reports link when err says that path is longer than the kernel
// takes. Links still lead there, because each one starts at its own directory.
func (s *symlinkScan) beyondPathMax(link, path string, err error) bool {
	if !errors.Is(err, syscall.ENAMETOOLONG) || len(path) < unix.PathMax {
		return false // a single name is too long, so nothing can exist there
	}
	s.report("Symlink path too long to follow: "+link, "User: "+s.user, link)
	return true
}

func rootOwnsLink(path string) bool {
	info, err := osFS.Lstat(path)
	if err != nil {
		return false
	}
	owner, _, ok := sensitiveFileOwnership(info)
	return ok && owner == 0
}

// judge reports link when target, a clean path, is out of bounds.
func (s *symlinkScan) judge(link, target string) bool {
	// /proc/<pid>/root is another name for the filesystem root.
	resolved := filepath.Join("/", procRootPrefix.ReplaceAllString(target, ""))

	if isSymlinkSafe(resolved, s.homeDir) {
		return false
	}

	// Check if target points to another user's home. The joined name makes
	// the home directory itself count as inside the account.
	if _, targetUser, ok := accountRootOf(filepath.Join(resolved, "x")); ok && targetUser != s.user {
		s.report(fmt.Sprintf("Symlink to another user's directory: %s -> %s", link, target),
			fmt.Sprintf("User: %s, target user: %s\nThis could be used to read other accounts' files", s.user, targetUser), link)
		return true
	}

	// A process directory holds links to the filesystem root
	if procDirectory.MatchString(resolved) {
		s.report(fmt.Sprintf("Symlink to a process directory: %s -> %s", link, target), "User: "+s.user, link)
		return true
	}

	// Check if target points to sensitive system files, or to a directory
	// that contains them or the accounts
	if symlinkTargetSensitive(resolved) {
		s.report(fmt.Sprintf("Symlink to sensitive system file: %s -> %s", link, target), "User: "+s.user, link)
		return true
	}
	return false
}

func (s *symlinkScan) report(message, details, link string) {
	if len(*s.findings) == symlinkMaxFindings {
		s.stop("Too many dangerous symlinks")
		return
	}
	s.add(message, details, link)
}

func (s *symlinkScan) add(message, details, path string) {
	s.reported[path] = true
	*s.findings = append(*s.findings, alert.Finding{
		Severity: alert.Critical,
		Check:    "symlink_attack",
		Message:  message,
		Details:  details,
		FilePath: path,
		TenantID: s.user,
	})
}

var (
	procRootPrefix = regexp.MustCompile(`^(?:/proc/(?:self|thread-self|[0-9]+)(?:/task/[0-9]+)?/root)+(?:/|$)`)
	procOpen       = regexp.MustCompile(`^/proc/(?:self|[0-9]+)(?:/task/[0-9]+)?/(?:cwd|fd/[0-9]+)$`)
	// procStdio names the standard streams. They are no directory, and log
	// files are often links to them.
	procStdio     = regexp.MustCompile(`/fd/[012]$`)
	procDirectory = regexp.MustCompile(`^/proc(?:/(?:self|thread-self|[0-9]+)(?:/task(?:/[0-9]+)?|(?:/task/[0-9]+)?/fd)?)?$`)
)

func symlinkTargetSensitive(target string) bool {
	for _, prefix := range []string{"/etc/shadow", "/etc/passwd", "/root/"} {
		if strings.HasPrefix(target, prefix) {
			return true
		}
	}
	parent := strings.TrimSuffix(target, "/") + "/"
	for _, path := range append([]string{"/etc", "/root"}, AccountHomeRoots()...) {
		if strings.HasPrefix(filepath.Clean(path)+"/", parent) {
			return true
		}
	}
	return false
}

func isSymlinkSafe(target, homeDir string) bool {
	// Inside own home directory
	if strings.HasPrefix(target, homeDir+"/") || target == homeDir {
		return true
	}
	return isSystemLinkTarget(target)
}

// isSystemLinkTarget names the standard targets of cPanel-created symlinks.
func isSystemLinkTarget(target string) bool {
	safeTargets := []string{
		"/etc/apache2/logs/",
		"/usr/local/apache/logs/",
		"/var/cpanel/",
		"/opt/cpanel/",
		"/usr/",
		"/var/lib/mysql/",
		"/var/run/",
	}
	for _, safe := range safeTargets {
		if strings.HasPrefix(target, safe) {
			return true
		}
	}

	return false
}
