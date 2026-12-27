package checks

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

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

// openBasedirOff also knows the words PHP reads as an empty value.
func openBasedirOff(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "none", "no", "off", "false", "null":
		return true
	}
	return openBasedirUnrestricted(value)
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
			off := openBasedirOff(value)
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
		if openBasedirOff(fields[2]) {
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
func CheckSymlinkAttacks(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
	var findings []alert.Finding

	for _, homeEntry := range scanHomeDirsWithCoverage(ctx, "symlink_attacks") {
		if !homeEntry.IsDir() {
			continue
		}
		user := homeEntry.Name()
		homeDir := scanHomeDirPath(homeEntry)
		docRoot := filepath.Join(homeDir, "public_html")

		scanForMaliciousSymlinks(ctx, docRoot, user, homeDir, 4, &findings)
	}

	return findings
}

func scanForMaliciousSymlinks(ctx context.Context, dir, user, homeDir string, maxDepth int, findings *[]alert.Finding) {
	if maxDepth <= 0 {
		return
	}

	entries, err := osFS.ReadDir(dir)
	markTenantReadError(ctx, "symlink_attacks", err)

	for _, entry := range entries {
		fullPath := filepath.Join(dir, entry.Name())

		// Check if it's a symlink
		if entry.Type()&os.ModeSymlink == 0 {
			if entry.IsDir() {
				scanForMaliciousSymlinks(ctx, fullPath, user, homeDir, maxDepth-1, findings)
			}
			continue
		}

		// It's a symlink - read the target
		target, err := osFS.Readlink(fullPath)
		if err != nil {
			markTenantReadError(ctx, "symlink_attacks", err)
			continue
		}

		// Resolve relative targets
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(fullPath), target)
		}
		target = filepath.Clean(target)

		// /proc/<pid>/root is another name for the filesystem root.
		resolved := filepath.Join("/", procRootPrefix.ReplaceAllString(target, ""))

		// Check if target is outside the user's home
		if isSymlinkSafe(resolved, homeDir) {
			continue
		}

		// Check if target points to another user's home. The joined name makes
		// the home directory itself count as inside the account.
		if _, targetUser, ok := accountRootOf(filepath.Join(resolved, "x")); ok {
			if targetUser != user {
				*findings = append(*findings, alert.Finding{
					Severity: alert.Critical,
					Check:    "symlink_attack",
					Message:  fmt.Sprintf("Symlink to another user's directory: %s -> %s", fullPath, target),
					Details:  fmt.Sprintf("User: %s, target user: %s\nThis could be used to read other accounts' files", user, targetUser),
					FilePath: fullPath,
					TenantID: user,
				})
				continue
			}
		}

		// Check if target points to sensitive system files, or to a directory
		// that contains them or the accounts
		if symlinkTargetSensitive(resolved) {
			*findings = append(*findings, alert.Finding{
				Severity: alert.Critical,
				Check:    "symlink_attack",
				Message:  fmt.Sprintf("Symlink to sensitive system file: %s -> %s", fullPath, target),
				Details:  fmt.Sprintf("User: %s", user),
				FilePath: fullPath,
				TenantID: user,
			})
		}
	}
}

var procRootPrefix = regexp.MustCompile(`^(?:/proc/(?:self|thread-self|[0-9]+)(?:/task/[0-9]+)?/root)+(?:/|$)`)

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

	// Standard cPanel-created symlinks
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
