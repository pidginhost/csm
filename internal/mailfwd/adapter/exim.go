// Package adapter renders and applies the MTA-native forward-guard rule. On
// cPanel/exim it writes a router + transport into the cPanel-preserved
// /etc/exim.conf.local include sections and regenerates exim.conf via
// buildeximconf, so the rule survives cPanel exim rebuilds. CSM is never in the
// live mail path: exim evaluates the rule and writes held copies to the
// CSM-owned quarantine Maildir itself.
//
// The exact router/transport here was validated on a real cPanel exim 4.99
// host (null-sender forward held while the local copy delivers; normal mail
// forwarded unchanged; Remove restores normal forwarding).
package adapter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/mailfwd/policy"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/systemdrun"
)

// Status reports whether the guard rule is currently installed.
type Status struct {
	Installed bool `json:"installed"`
}

// ForwardGuard renders and (un)installs the MTA forward-guard rule.
type ForwardGuard interface {
	Apply(cfg policy.Config, badIPs []string) error
	Remove() error
	Status() (Status, error)
	RefreshBadIPs(badIPs []string) error
}

// QuarantineDir is the Maildir where the exim transport appends held forward
// copies. The daemon prunes it and the web UI lists it.
const QuarantineDir = "/var/lib/csm/forward_quarantine/held"

// Default on-disk locations (overridable in tests).
const (
	defaultLocalConf     = "/etc/exim.conf.local"
	defaultStateRoot     = "/var/lib/csm"
	defaultBadIPsPath    = "/var/lib/csm/forward_guard/bad_ips"
	defaultQuarantineDir = QuarantineDir
	// transportUser delivers held copies. It must NOT be root: cPanel lists
	// root on exim's never_users, so an appendfile as root fails. mailnull is
	// exim's own non-root identity and exists on every cPanel host.
	transportUser = "mailnull"
)

// Managed-block sentinels. Apply replaces whatever is between them, so a
// re-apply is idempotent and Remove can strip the block cleanly.
const (
	routerBegin    = "# CSM-FORWARD-GUARD ROUTER BEGIN (managed by csm; do not edit)"
	routerEnd      = "# CSM-FORWARD-GUARD ROUTER END"
	transportBegin = "# CSM-FORWARD-GUARD TRANSPORT BEGIN (managed by csm; do not edit)"
	transportEnd   = "# CSM-FORWARD-GUARD TRANSPORT END"
)

// EximAdapter is the cPanel/exim ForwardGuard.
type EximAdapter struct {
	localConf     string
	stateRoot     string
	badIPsPath    string
	quarantineDir string

	// Injected side effects (real implementations on a live host; fakes in tests).
	rebuild  func() error                  // runs buildeximconf
	chown    func(path, user string) error // chowns the quarantine dir
	mkdirAll func(path string, perm os.FileMode) error
}

// NewEximAdapter returns an adapter targeting the standard cPanel locations.
func NewEximAdapter() *EximAdapter {
	return &EximAdapter{
		localConf:     defaultLocalConf,
		stateRoot:     defaultStateRoot,
		badIPsPath:    defaultBadIPsPath,
		quarantineDir: defaultQuarantineDir,
		rebuild:       runBuildEximConf,
		chown:         chownToUser,
		mkdirAll:      os.MkdirAll,
	}
}

// Apply installs (or refreshes) the forward-guard rule for an enabled,
// non-dry-run policy. It is transactional: on any failure the previous
// exim.conf.local is restored and exim is rebuilt back to its prior state, so a
// failed apply never leaves a half-installed rule.
func (a *EximAdapter) Apply(cfg policy.Config, badIPs []string) error {
	if !cfg.Enabled {
		return fmt.Errorf("forward-guard adapter: cannot apply disabled policy")
	}
	if cfg.DryRun {
		return fmt.Errorf("forward-guard adapter: cannot apply dry-run policy")
	}

	router, err := a.renderRouter(cfg.HoldSignals)
	if err != nil {
		return err
	}

	prev, hadPrev, err := a.readLocalConf()
	if err != nil {
		return err
	}

	base := prev
	if !hadPrev || strings.TrimSpace(base) == "" {
		base = platform.EximLocalSkeleton
	}
	next, err := injectBlock(base, "@ROUTERSTART@", router)
	if err != nil {
		return err
	}
	next, err = injectBlock(next, "@TRANSPORTSTART@", a.renderTransport(cfg.HoldSignals))
	if err != nil {
		return err
	}

	// Quarantine dir must exist and be writable by the transport user before
	// exim can deliver into it.
	if err := a.mkdirAll(a.quarantineDir, 0700); err != nil {
		return fmt.Errorf("creating quarantine dir: %w", err)
	}
	if err := a.chown(a.quarantineDir, transportUser); err != nil {
		return fmt.Errorf("chowning quarantine dir to %s: %w", transportUser, err)
	}
	if err := a.writeBadIPs(badIPs); err != nil {
		return err
	}
	// exim appends held copies as the transport user and reads the bad-IP
	// lookup as its own non-root user. Older systemd applies StateDirectoryMode
	// only when it creates the state root, so a host installed while that mode
	// was 0700 keeps a root-only directory above both paths unless opened here.
	for _, dir := range []string{filepath.Dir(a.quarantineDir), filepath.Dir(a.badIPsPath)} {
		if err := makeSearchable(a.stateRoot, dir); err != nil {
			return err
		}
	}

	if err := writeFileAtomic(a.localConf, []byte(next)); err != nil {
		return err
	}
	if err := a.rebuild(); err != nil {
		// Roll back to the prior config so mail keeps flowing as before.
		if restoreErr := a.restore(prev, hadPrev); restoreErr != nil {
			return fmt.Errorf("buildeximconf failed: %w; rollback failed: %v", err, restoreErr)
		}
		return fmt.Errorf("buildeximconf failed, rolled back: %w", err)
	}
	return nil
}

// Remove strips the managed blocks and rebuilds, restoring normal forwarding.
func (a *EximAdapter) Remove() error {
	cur, had, err := a.readLocalConf()
	if err != nil {
		return err
	}
	if !had {
		return nil // nothing installed
	}
	stripped := stripBlock(cur, routerBegin, routerEnd)
	stripped = stripBlock(stripped, transportBegin, transportEnd)
	if stripped == cur {
		return nil // not installed; no rebuild needed
	}
	if err := writeFileAtomic(a.localConf, []byte(stripped)); err != nil {
		return err
	}
	if err := a.rebuild(); err != nil {
		if restoreErr := a.restore(cur, true); restoreErr != nil {
			return fmt.Errorf("buildeximconf failed during remove: %w; rollback failed: %v", err, restoreErr)
		}
		return fmt.Errorf("buildeximconf failed during remove, rolled back: %w", err)
	}
	return nil
}

// Status reports whether both managed blocks are present.
func (a *EximAdapter) Status() (Status, error) {
	cur, had, err := a.readLocalConf()
	if err != nil {
		return Status{}, err
	}
	if !had {
		return Status{}, nil
	}
	routerInstalled := strings.Contains(cur, routerBegin)
	transportInstalled := strings.Contains(cur, transportBegin)
	if routerInstalled != transportInstalled {
		return Status{}, fmt.Errorf("forward-guard adapter: partial install in exim.conf.local (router=%t transport=%t)", routerInstalled, transportInstalled)
	}
	return Status{Installed: routerInstalled}, nil
}

// holdClause is one enabled hold signal and its Exim condition.
type holdClause struct{ reason, cond string }

// holdClauses lists the enabled routing-time signals in a fixed order. The
// router holds when any matches; the transport records the ones that did.
func (a *EximAdapter) holdClauses(sig policy.HoldSignals) []holdClause {
	var out []holdClause
	if sig.BounceBackscatter {
		out = append(out, holdClause{"bounce_backscatter", "eq{$sender_address}{}"})
	}
	if sig.BadSenderIP {
		out = append(out, holdClause{"bad_sender_ip", fmt.Sprintf("eq{${lookup{$sender_host_address}lsearch{%s}{1}{0}}}{1}", a.badIPsPath)})
	}
	if sig.SpamFlagged {
		// Antispam strips inbound X-Spam headers from the mail it scans before
		// tagging; on other mail a forged header holds only the forger's copy.
		// Exim joins repeated headers with newlines. A preceding verdict must
		// not hide a later Yes, and a word starting with Yes is not a verdict.
		out = append(out, holdClause{"spam_flagged", `match{$h_x-spam-status:}{\N(?im)^Yes[[:blank:]]*(,|$)\N}`})
	}
	return out
}

func (a *EximAdapter) renderRouter(sig policy.HoldSignals) (string, error) {
	var clauses []string
	for _, c := range a.holdClauses(sig) {
		clauses = append(clauses, "{"+c.cond+"}")
	}
	if len(clauses) == 0 {
		// Config validation forbids enforce mode with no such signal; guard here
		// so the adapter never installs a router that holds everything or nothing.
		return "", fmt.Errorf("forward-guard adapter: no routing-time-enforceable signal enabled (need bounce_backscatter, bad_sender_ip or spam_flagged)")
	}
	cond := fmt.Sprintf("${if and{ {def:parent_local_part} {or{ %s } } }{yes}{no}}", strings.Join(clauses, " "))
	return strings.Join([]string{
		routerBegin,
		"csm_forward_guard:",
		"  driver = accept",
		"  domains = ! +local_domains",
		"  condition = " + cond,
		"  transport = csm_forward_hold",
		routerEnd,
	}, "\n"), nil
}

func (a *EximAdapter) renderTransport(sig policy.HoldSignals) string {
	var reasons strings.Builder
	for _, c := range a.holdClauses(sig) {
		reasons.WriteString("${if " + c.cond + "{" + c.reason + ",}}")
	}
	headers := strings.Join([]string{
		"X-CSM-Forwarder: $parent_local_part@$parent_domain",
		"X-CSM-Recipient: $local_part@$domain",
		"X-CSM-Sender: $sender_address",
		"X-CSM-Reasons: " + reasons.String(),
	}, "\\n")
	// Exim unquotes the option before expanding it; regex escapes must
	// survive both stages.
	return strings.Join([]string{
		transportBegin,
		"csm_forward_hold:",
		"  driver = appendfile",
		"  directory = " + a.quarantineDir,
		"  maildir_format",
		"  create_directory",
		"  directory_mode = 0700",
		"  mode = 0600",
		"  user = " + transportUser,
		"  headers_add = " + strconv.Quote(headers),
		transportEnd,
	}, "\n")
}

// RefreshBadIPs rewrites only the bad-IP lookup file. exim reads the lsearch
// file at lookup time, so the change takes effect immediately with no rebuild
// or reload -- cheap to call on a schedule as the attack DB changes.
func (a *EximAdapter) RefreshBadIPs(ips []string) error {
	return a.writeBadIPs(ips)
}

func (a *EximAdapter) writeBadIPs(ips []string) error {
	dir := filepath.Dir(a.badIPsPath)
	if err := a.mkdirAll(dir, 0711); err != nil {
		return fmt.Errorf("creating bad IP lookup dir: %w", err)
	}
	// Refresh runs inside the daemon sandbox. It may recreate this directory
	// under a restrictive umask, but must not change the shared state root.
	if err := makeSearchable(dir, dir); err != nil {
		return err
	}

	var buf bytes.Buffer
	for _, ip := range ips {
		addr, err := netip.ParseAddr(strings.TrimSpace(ip))
		if err != nil || addr.Zone() != "" {
			continue
		}
		key := addr.Unmap().String()
		if strings.Contains(key, ":") {
			key = `"` + key + `"` // an unquoted lsearch key ends at a colon
		}
		fmt.Fprintf(&buf, "%s: 1\n", key)
	}
	return writeFileAtomic(a.badIPsPath, buf.Bytes())
}

func (a *EximAdapter) readLocalConf() (string, bool, error) {
	data, err := os.ReadFile(a.localConf) // #nosec G304 -- operator-fixed exim.conf.local path
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("reading %s: %w", a.localConf, err)
	}
	return string(data), true, nil
}

func (a *EximAdapter) restore(prev string, had bool) error {
	if had {
		if err := writeFileAtomic(a.localConf, []byte(prev)); err != nil {
			return fmt.Errorf("restoring exim.conf.local: %w", err)
		}
	} else {
		if err := os.Remove(a.localConf); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("removing new exim.conf.local: %w", err)
		}
	}
	if err := a.rebuild(); err != nil {
		return fmt.Errorf("rebuilding restored exim config: %w", err)
	}
	return nil
}

// makeSearchable adds the group and other search bits to dir and to every
// directory above it up to and including root. It only adds bits, so a mode an
// operator widened on purpose is left alone, and nothing becomes listable.
func makeSearchable(root, dir string) error {
	root, dir = filepath.Clean(root), filepath.Clean(dir)
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%s is not under %s", dir, root)
	}
	var paths []string
	for p := dir; ; p = filepath.Dir(p) {
		paths = append(paths, p)
		if p == root {
			break
		}
	}
	// These are root-controlled directories. Reject symlinks before changing
	// any mode: a link into the private state directory must not expose it.
	modes := make([]os.FileMode, len(paths))
	for i := len(paths) - 1; i >= 0; i-- {
		p := paths[i]
		info, err := os.Lstat(p)
		if err != nil {
			return fmt.Errorf("checking %s: %w", p, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("%s must be a directory, not a symlink or file", p)
		}
		modes[i] = info.Mode()
	}
	for i, p := range paths {
		if modes[i]&0011 != 0011 {
			if err := os.Chmod(p, modes[i]|0011); err != nil {
				return fmt.Errorf("opening %s to the exim user: %w", p, err)
			}
		}
	}
	return nil
}

// injectBlock removes any existing managed block of the same kind, then inserts
// block immediately after the marker line. Idempotent: re-injecting yields the
// same file.
func injectBlock(conf, marker, block string) (string, error) {
	// Strip a prior copy of this block so re-apply doesn't duplicate it.
	begin, end := blockSentinels(block)
	conf = stripBlock(conf, begin, end)

	markerLine := marker + "\n"
	idx := strings.Index(conf, markerLine)
	if idx < 0 {
		return "", fmt.Errorf("exim.conf.local missing %s marker", marker)
	}
	at := idx + len(markerLine)
	return conf[:at] + block + "\n" + conf[at:], nil
}

var blockSentinelRe = regexp.MustCompile(`^(# CSM-FORWARD-GUARD \w+ BEGIN)`)

func blockSentinels(block string) (begin, end string) {
	lines := strings.SplitN(block, "\n", 2)
	begin = lines[0]
	// Derive the END sentinel from the BEGIN kind.
	if m := blockSentinelRe.FindStringSubmatch(begin); m != nil {
		kind := strings.Fields(m[1])[2] // ROUTER or TRANSPORT
		return begin, "# CSM-FORWARD-GUARD " + kind + " END"
	}
	return begin, ""
}

// stripBlock removes the inclusive begin..end region (and a trailing newline).
func stripBlock(conf, begin, end string) string {
	for {
		bi := strings.Index(conf, begin)
		if bi < 0 {
			return conf
		}
		ei := strings.Index(conf[bi:], end)
		if ei < 0 {
			return conf
		}
		stop := bi + ei + len(end)
		if stop < len(conf) && conf[stop] == '\n' {
			stop++
		}
		conf = conf[:bi] + conf[stop:]
	}
}

func writeFileAtomic(path string, data []byte) error {
	return writeFileAtomicMode(path, data, 0644)
}

// writeFileAtomicMode is writeFileAtomic with the file mode chosen by the
// caller, for CSM state that only root reads.
func writeFileAtomicMode(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.csmtmp") // #nosec G304 -- caller owns the destination path
	if err != nil {
		return fmt.Errorf("opening temp file for %s: %w", path, err)
	}
	tmp := f.Name()
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("chmod temp file for %s: %w", path, err)
	}
	if n, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("writing %s: %w", path, err)
	} else if n != len(data) {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("writing %s: %w", path, io.ErrShortWrite)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("closing temp file for %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("committing %s: %w", path, err)
	}
	return nil
}

// buildEximConfScript is cPanel's exim config builder (/scripts is the standard
// symlink to /usr/local/cpanel/scripts on cPanel hosts).
const (
	buildEximConfScript  = "/scripts/buildeximconf"
	buildEximConfTimeout = 120 * time.Second
)

// buildEximConfArgv returns the argv that rebuilds exim. buildeximconf is a
// cPanel script that writes an unbounded set of system paths (exim.conf,
// exim.pl.local, cPanel state, etc.), which csm.service's ProtectSystem=strict
// allow-list cannot reasonably enumerate, so the rebuild runs as a transient
// unit forked by PID 1.
func buildEximConfArgv(systemdRunPath string) (string, []string) {
	return systemdrun.Argv(systemdRunPath, systemdrun.Options{
		RuntimeMax: buildEximConfTimeout,
	}, buildEximConfScript)
}

type commandRunner func(context.Context, string, ...string) ([]byte, error)

func runBuildEximConf() error {
	ctx, cancel := context.WithTimeout(context.Background(), buildEximConfTimeout)
	defer cancel()
	systemdRun, _ := exec.LookPath("systemd-run")
	return runBuildEximConfCommand(ctx, systemdRun, runCommand)
}

func runBuildEximConfCommand(ctx context.Context, systemdRunPath string, run commandRunner) error {
	lookPath := func(string) (string, error) {
		if systemdRunPath == "" {
			return "", exec.ErrNotFound
		}
		return systemdRunPath, nil
	}
	output, err := systemdrun.Run(ctx, lookPath, systemdrun.RunnerFunc(run), systemdrun.Options{
		RuntimeMax: buildEximConfTimeout,
	}, buildEximConfScript)
	if err != nil {
		return commandFailure(buildEximConfScript, output, err)
	}
	return nil
}

func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	// #nosec G204 -- argv is built from fixed constants and the resolved
	// systemd-run path; no attacker-controlled input.
	return systemdrun.CombinedOutput(exec.CommandContext(ctx, name, args...))
}

func commandFailure(name string, output []byte, err error) error {
	trimmed := strings.TrimSpace(string(output))
	if trimmed == "" {
		return fmt.Errorf("%s failed: %w", name, err)
	}
	return fmt.Errorf("%s failed: %w: %s", name, err, trimmed)
}

func chownToUser(path, user string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// #nosec G204 -- user is the constant transportUser ("mailnull") and path is
	// the operator-fixed quarantine dir; neither is attacker-controlled.
	return exec.CommandContext(ctx, "chown", "-R", user+":"+user, path).Run()
}
