package antispam

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path/filepath"
	"slices"

	"github.com/pidginhost/csm/internal/antispam/dovecot"
)

// Severity says what a failed precondition means for an installation.
type Severity int

const (
	// Temporary failures keep an installed integration and are retried.
	Temporary Severity = iota
	// Definite failures refuse a new install and remove an owned one.
	Definite
	// Warning failures are reported only.
	Warning
)

// Problem is one failed precondition. Code is stable for findings; Detail is
// for the operator and never carries file contents or secrets.
type Problem struct {
	Code     string
	Severity Severity
	Detail   string
	// Key separates findings of one code: the feed name, or rspamd_maps
	// for a map redirect.
	Key string
}

// Problem codes.
const (
	CodePlatform       = "platform"
	CodeEximVersion    = "exim_version"
	CodeSpamAssassin   = "spamassassin_enabled"
	CodeGlobalEnable   = "global_enable"
	CodeSocket         = "rspamd_socket"
	CodeRspamdVersion  = "rspamd_version"
	CodeEximOptions    = "exim_options"
	CodeSpamScoreRules = "spam_score_rules"
	CodeCutthrough     = "cutthrough"
	CodeForeignScanner = "foreign_spamd_address"
	CodeMarkers        = "markers"
	CodeNamedList      = "named_list"
	CodeUnverifiable   = "exim_config_unverifiable"
	CodeTargets        = "mutation_target"
	CodeMessageSize    = "message_size"
	CodeEximLog        = "exim_log"
	CodeSystemd        = "systemd"
	CodeFeed           = "feed"
	CodeScores         = "rspamd_scores"
	CodeControllerOpen = "controller_open"
	CodeMilter         = "postfix_milter"
	CodeRspamdLog      = "rspamd_log"
	CodeDryRunRejects  = "dry_run_rejects"
	CodeMilterRejects  = "milter_rejects"
)

const (
	minEximMajor, minEximMinor = 4, 97
	minRspamdMajor             = 3
)

// CommandResult is one command's captured output.
type CommandResult struct {
	Stdout string
	Stderr string
	// Err is a start failure, timeout or non-zero exit.
	Err error
}

// PathFacts is one lstat result.
type PathFacts struct {
	Path string
	UID  int
	GID  int
	// Mode is the full lstat mode, including type bits.
	Mode fs.FileMode
	// ExtACL is true when the object carries a POSIX access or default ACL
	// beyond its mode bits.
	ExtACL bool
}

// SocketFacts describes the scan socket, its parent directories and a probe.
type SocketFacts struct {
	// Err is a stat failure other than absence.
	Err     error
	Missing bool
	Socket  PathFacts
	// Parents are every directory the path walk looked a name up in, in
	// lookup order without repeats: "/" first, including the directory of
	// each symlink followed on the way.
	Parents []PathFacts
	// RspamdUID is the rspamd service user's uid, or -1 when unknown.
	RspamdUID int
	// PingErr is nil when GET /ping over the socket answered pong.
	PingErr error
	// PeerUID is the listener's SO_PEERCRED uid, read during the probe, or -1
	// when unavailable. A failed /ping does not invalidate known credentials.
	PeerUID int
	// EximUID and EximGID are Exim's runtime user and group (exim_user and
	// exim_group, mailnull and mail on cPanel), or -1 when unknown.
	EximUID int
	EximGID int
}

// GroupFile is one rspamd group file as read from the host.
type GroupFile struct {
	Content string
	// Err is a read failure other than the file's absence.
	Err error
}

// HostFacts is everything CheckHost reads. A collector fills it; the checks
// stay pure.
type HostFacts struct {
	// Stack selects the preconditions CheckHost applies.
	Stack MailStack
	// EximVersion is `exim -bV`.
	EximVersion CommandResult
	// EximOptions is `exim -bP prdr_enable chunking_advertise_hosts`.
	EximOptions CommandResult
	// EximSettings is `exim -bP` for EximSettingNames.
	EximSettings CommandResult
	// RspamdOptions is `rspamadm configdump -j options`.
	RspamdOptions CommandResult
	// RspamdActions is `rspamadm configdump -j actions` and RspamdModules
	// `rspamadm configdump -m`: the loaded settings reconcile compares with
	// CSM's once CSM's files are installed.
	RspamdActions CommandResult
	RspamdModules CommandResult
	// RspamdPhishing is `rspamadm configdump -j phishing`, compared the same
	// way.
	RspamdPhishing CommandResult
	// RspamdRBL is `rspamadm configdump -j rbl`, compared with CSM's feeds.
	RspamdRBL CommandResult
	// RspamdConfig is `rspamadm configdump -j`, read for rspamd.com paths.
	RspamdConfig CommandResult
	// ResolvConf is /etc/resolv.conf: rspamd's nameservers unless
	// options.dns.nameserver is set.
	ResolvConf    string
	ResolvConfErr error
	// ResolvedDNS includes systemd-resolved's global and per-link DNS
	// servers, plus fallback servers when no default DNS route exists.
	ResolvedDNS    []netip.Addr
	ResolvedDNSErr error
	// InfraNets are the infra_ips addresses and CIDRs. The pass supplies
	// them; a nameserver inside counts as the operator's own.
	InfraNets []netip.Prefix
	// DQSKey is the Spamhaus DQS key file. Collect leaves it unset; the
	// caller reads it only when spamhaus_dqs is enabled.
	DQSKey KeyFacts
	// RspamdLog is where rspamd writes its log, which can hold DQS lookup
	// names.
	RspamdLog LogFacts
	// IPMap is the CSM IP map file rspamd reads.
	IPMap FileFacts
	// GroupFiles are the operator's local.d/*_group.conf files, keyed by
	// group; an absent file reads as empty.
	GroupFiles map[string]GroupFile
	// Record is CSM's completion record as found on disk.
	Record RecordFacts
	// MonitoredLog is the Exim main log CSM reads markers from.
	MonitoredLog string
	// SystemdRunErr is nil when systemd-run is on PATH.
	SystemdRunErr error
	// Read only on Postfix: Postconf is `postconf -x -h` for PostconfNames,
	// PostfixMaster `postconf -F` for SmtpdChrootFields, PostfixService the
	// LoadState and ActiveState of the unit running postfix's master and
	// RspamdWorkers `rspamadm configdump -j worker`. The worker dump holds
	// the controller password, so it never reaches a finding or log.
	Postconf       CommandResult
	PostfixMaster  CommandResult
	PostfixService CommandResult
	RspamdWorkers  CommandResult
	// RspamdService and EximService are `systemctl` with UnitShowArgs.
	RspamdService CommandResult
	EximService   CommandResult
	GeneratedConf string // /etc/exim.conf
	// EximIncludes holds the files GeneratedConf includes, see EximIncludePaths.
	EximIncludes EximIncludes
	GeneratedErr error
	LocalConf    string // /etc/exim.conf.local; "" when absent
	LocalErr     error
	// SystemFilter is the file `exim -bP system_filter` names; "" when none.
	SystemFilter    string
	SystemFilterErr error
	// NamedLists holds one result per NamedListProbes entry, in order.
	NamedLists    []CommandResult
	SpamdDisabled bool // /etc/spamddisable exists
	// SpamdDisabledErr is a stat failure other than absence.
	SpamdDisabledErr error
	GlobalEnable     bool // /etc/global_spamassassin_enable exists
	// GlobalEnableErr is a stat failure other than absence.
	GlobalEnableErr error
	// RspamdVersion is `rspamd --version`; RspamadmVersion `rspamadm --version`.
	// RspamdGID is the rspamd service's group, or -1 when unknown.
	RspamdGID       int
	RspamdVersion   CommandResult
	RspamadmVersion CommandResult
	Socket          SocketFacts
	// Targets describe the files CSM writes, in MutationTargets order.
	Targets []TargetFacts
	// Controller is the loaded controller worker, parsed from RspamdConfig.
	// ControllerErr is set when it could not be read, so exposure is unknown.
	Controller     ControllerConfig
	ControllerErr  error
	ControllerHost ControllerHostFacts
	// ControllerUnverifiable is set when the dump was read but the
	// controller in it could not be understood; unlike ControllerErr it is
	// reported, not waited out.
	ControllerUnverifiable error
	// LearningKeys are loaded from the learning directory when learning is
	// requested; LearningKeysErr says why they could not be.
	LearningKeys    LearningKeys
	LearningKeysErr error
	// LearnerMismatch: the running learner found its ledger out of step
	// with storage (state_mismatch) and froze admissions.
	LearnerMismatch bool
	// Learning prerequisites, collected only while learning is requested.
	LearningDumps  LearningDumps
	ControlSocket  SocketFacts
	Redis          RedisFacts
	FuzzyListening bool
	// FuzzyListenForeign is set when another user's socket shares the
	// fuzzy worker's port.
	FuzzyListenForeign bool
	FuzzyListenErr     error
	CageFS             CageFSFacts
	Roundcube          RoundcubeFacts
	// AccountNames are the local users that may run tenant code: the cPanel
	// accounts on Exim; on Postfix every passwd user but root and the
	// pinned service users, and every name of a uid Dovecot stores mail as.
	AccountNames    map[string]bool
	AccountNamesErr error
	// RspamdUIDShared is set when a user in AccountNames has rspamd's uid;
	// RspamdUIDErr when CSM cannot rule that out.
	RspamdUIDShared bool
	RspamdUIDErr    error
	// Dovecot is what learning reads from Dovecot on a Postfix host.
	Dovecot DovecotFacts
	// RedisGuardPaused is the pass's last memory-guard state, so the guard
	// keeps its hysteresis between passes.
	RedisGuardPaused bool
}

// CheckHost evaluates the host preconditions that hold
// before CSM writes anything, for the host's mail stack. Staged rspamd
// settings are checked separately with CheckRspamd.
func CheckHost(f HostFacts) []Problem {
	switch {
	case f.Stack == StackPostfix:
		return checkPostfixHost(f)
	case f.Stack != StackExim && leftovers(f):
		return []Problem{stackUnknown}
	case f.Stack != StackExim:
		// The collector gathers no Exim facts here.
		return []Problem{{Code: CodePlatform, Severity: Definite, Detail: "needs a cPanel host running Exim, or a Postfix host"}}
	}
	var out []Problem
	add := func(code string, sev Severity, format string, args ...any) {
		out = append(out, Problem{Code: code, Severity: sev, Detail: fmt.Sprintf(format, args...)})
	}

	switch v, err := ParseEximVersion(f.EximVersion.Stdout); {
	case f.EximVersion.Err != nil:
		add(CodeEximVersion, Temporary, "exim -bV failed; check Exim availability and configuration")
	case err != nil:
		add(CodeEximVersion, Temporary, "exim -bV did not report a readable version")
	case !v.AtLeast(minEximMajor, minEximMinor) || !v.ContentScanning:
		add(CodeEximVersion, Definite, "Exim %d.%d.%d (content scanning: %t) is unsupported; need 4.97 or later with content scanning",
			v.Major, v.Minor, v.Patch, v.ContentScanning)
	}

	switch {
	case f.SpamdDisabledErr != nil:
		add(CodeSpamAssassin, Temporary, "cannot check /etc/spamddisable; check file access")
	case !f.SpamdDisabled:
		add(CodeSpamAssassin, Definite, "SpamAssassin is enabled; disable spamd in WHM so /etc/spamddisable exists")
	}
	if f.GlobalEnableErr != nil {
		add(CodeGlobalEnable, Warning, "cannot check /etc/global_spamassassin_enable; account opt-out availability is unknown")
	} else if f.GlobalEnable {
		add(CodeGlobalEnable, Warning, "/etc/global_spamassassin_enable exists, so no account can opt out")
	}

	out = append(out, checkSocket(f.Socket, true)...)
	out = append(out, checkRspamdVersions(f.RspamdVersion, f.RspamadmVersion)...)

	if f.EximOptions.Err != nil {
		add(CodeEximOptions, Temporary, "exim -bP failed; check Exim availability and configuration")
	} else {
		opts := ParseEximOptions(f.EximOptions.Stdout)
		prdr, okPRDR := opts["prdr_enable"]
		chunking, okChunking := opts["chunking_advertise_hosts"]
		if !okPRDR || !okChunking {
			add(CodeEximOptions, Temporary, "exim -bP did not report prdr_enable and chunking_advertise_hosts")
		}
		if okPRDR && prdr != "false" {
			add(CodeEximOptions, Definite, "prdr_enable must be off; per-recipient DATA handling is untested with these hooks")
		}
		if okChunking && !ChunkingOff(chunking) {
			add(CodeEximOptions, Definite, "chunking_advertise_hosts must be empty; BDAT is untested with these hooks")
		}
	}

	if f.EximSettings.Err != nil {
		add(CodeEximOptions, Temporary, "exim -bP for the message size limit, log path and Exim user failed; check Exim availability and configuration")
	} else {
		settings := ParseEximOptions(f.EximSettings.Stdout)
		out = append(out, checkMessageSize(settings, f.RspamdOptions)...)
		out = append(out, checkEximLog(settings, f.MonitoredLog)...)
	}
	out = append(out, checkServices(f)...)

	if f.GeneratedErr != nil {
		add(CodeSpamScoreRules, Temporary, "cannot read the generated Exim configuration; check file access")
	} else {
		lines, errU := UngatedSpamUses(f.GeneratedConf, f.EximIncludes)
		cut, errC := HasCutthrough(f.GeneratedConf, f.EximIncludes)
		_, errL := LocateBlocks(f.GeneratedConf, f.EximIncludes)
		if err := firstUnverifiable(errU, errC, errL); err != nil {
			add(CodeUnverifiable, Temporary, "cannot verify the generated Exim configuration: %v", err)
		}
		if len(lines) > 0 {
			add(CodeSpamScoreRules, Definite, "Exim configuration lines %v act on spam scores outside cPanel's SpamAssassin gate; turn off cPanel's spam-score deny, ratelimit, forwarding and outgoing-scan options", lines)
		}
		if cut {
			add(CodeCutthrough, Definite, "cutthrough delivery is enabled; DATA-time header changes need it off")
		}
		if errL != nil && !errors.Is(errL, ErrUnverifiable) {
			add(CodeMarkers, Definite, "generated Exim configuration: %v", errL)
		}
	}

	if f.SystemFilterErr != nil {
		add(CodeSpamScoreRules, Temporary, "cannot read or verify Exim's system filter; check system_filter and file access")
	} else if lines := FilterSpamUses(f.SystemFilter); len(lines) > 0 {
		add(CodeSpamScoreRules, Definite, "Exim's system filter reads spam scores at lines %v; remove those rules so opted-out accounts are not affected", lines)
	}

	if f.LocalErr != nil {
		add(CodeForeignScanner, Temporary, "cannot read /etc/exim.conf.local; check file access")
	} else {
		found, errF := ForeignSpamdAddress(f.LocalConf)
		blocks, errL := LocateBlocks(f.LocalConf, nil)
		if err := firstUnverifiable(errF, errL); err != nil {
			add(CodeUnverifiable, Temporary, "cannot verify /etc/exim.conf.local: %v", err)
		}
		if found {
			add(CodeForeignScanner, Definite, "/etc/exim.conf.local sets its own spamd_address; remove it so CSM's scanner is the only one")
		}
		if errL != nil {
			if !errors.Is(errL, ErrUnverifiable) {
				add(CodeMarkers, Definite, "/etc/exim.conf.local: %v", errL)
			}
		} else if len(blocks) > 1 {
			add(CodeMarkers, Definite, "/etc/exim.conf.local has multiple CSM blocks; only one scanner block is allowed")
		}
	}

	out = append(out, checkTargets(f.Stack, f.Targets, false)...)

	probes := NamedListProbes()
	if len(f.NamedLists) != len(probes) {
		add(CodeNamedList, Temporary, "named-list checks incomplete: %d of %d results", len(f.NamedLists), len(probes))
	}
	for i, r := range f.NamedLists[:min(len(f.NamedLists), len(probes))] {
		if r.Err != nil {
			add(CodeNamedList, Temporary, "exim -be %s failed; check Exim availability and configuration", probes[i])
			continue
		}
		switch err := ParseBeResult(r.Stdout, r.Stderr); {
		case errors.Is(err, ErrUndefinedList):
			add(CodeNamedList, Definite, "exim -be %s: a named list it uses is undefined", probes[i])
		case err != nil:
			add(CodeNamedList, Temporary, "exim -be %s printed an unexpected result", probes[i])
		}
	}
	return out
}

// checkPostfixHost applies the Postfix preconditions:
// rspamd's side of the scan socket, rspamd itself, the milter wiring, the
// message size limits, the services and CSM's targets. CSM only reads
// postfix's configuration.
func checkPostfixHost(f HostFacts) []Problem {
	out := checkSocket(f.Socket, false)
	out = append(out, checkRspamdVersions(f.RspamdVersion, f.RspamadmVersion)...)
	add := func(sev Severity, detail string) {
		out = append(out, Problem{Code: CodeMilter, Severity: sev, Detail: detail})
	}
	pc, err := ParsePostconf(f.Postconf.Stdout)
	switch {
	case f.Postconf.Err != nil:
		add(Temporary, "postconf failed; check postfix")
	case err != nil:
		add(Temporary, "postconf did not report readable smtpd_milters, milter_default_action, message_size_limit, queue_directory, mail_version and milter_mail_macros")
	default:
		milters, complete := pc.MilterAddrs(f.PostfixMaster)
		addrs, err := ProxyMilterAddrs([]byte(f.RspamdWorkers.Stdout))
		switch {
		case f.RspamdWorkers.Err != nil:
			add(Temporary, "rspamadm configdump worker failed; check rspamd")
		case err != nil:
			add(Temporary, "rspamadm configdump did not report readable worker settings")
		case MilterWired(milters, addrs):
		case !complete:
			add(Temporary, "cannot tell whether postfix smtpd runs chrooted")
		default:
			add(Definite, "postfix does not pass mail to rspamd's proxy worker")
		}
		// Without it rspamd scores authenticated mail as remote mail, so
		// CSM would reject customers' outbound mail.
		if !pc.AuthUser {
			add(Definite, "postfix does not pass the authenticated user to rspamd; add {auth_authen} to milter_mail_macros")
		}
		out = append(out, checkPostfixMessageSize(pc.SizeLimit, f.RspamdOptions)...)
	}
	out = append(out, checkRspamdLog(f.RspamdLog)...)
	out = append(out, checkServices(f)...)
	return append(out, checkTargets(f.Stack, f.Targets, false)...)
}

// checkRspamdLog warns when CSM cannot read the scan records rspamd logs on
// a Postfix host. Unreadable logging settings leave Type empty and say
// nothing about where rspamd logs.
func checkRspamdLog(l LogFacts) []Problem {
	var detail string
	switch {
	case l.Type == "":
		return nil
	case l.Type == "console":
		detail = "rspamd logs to the journal; CSM reads scan records from a file log"
	case l.Type == "syslog":
		detail = "rspamd logs to syslog; CSM reads scan records from a file log"
	case l.Type != "file":
		detail = fmt.Sprintf("rspamd's log type %q is not a file; CSM reads scan records from a file log", l.Type)
	case !filepath.IsAbs(l.Path):
		detail = "rspamd's log file is not an absolute path; CSM reads scan records only from one"
	case l.Missing:
		detail = fmt.Sprintf("rspamd's log file %s does not exist; CSM reads scan records from it once rspamd writes it", l.Path)
	default:
		return nil
	}
	return []Problem{{Code: CodeRspamdLog, Severity: Warning, Detail: detail}}
}

// firstUnverifiable returns the first error that marks an Exim file CSM
// cannot check, so one unparseable file yields one temporary problem.
func firstUnverifiable(errs ...error) error {
	for _, err := range errs {
		if errors.Is(err, ErrUnverifiable) {
			return err
		}
	}
	return nil
}

// checkSocket checks the scan socket. eximClient is set when Exim connects
// to it; on Postfix only CSM does, as root, and mail reaches rspamd through
// the proxy worker instead.
func checkSocket(s SocketFacts, eximClient bool) []Problem {
	var out []Problem
	add := func(sev Severity, format string, args ...any) {
		out = append(out, Problem{Code: CodeSocket, Severity: sev, Detail: fmt.Sprintf(format, args...)})
	}
	trusted := func(uid int) bool { return uid == 0 || uid == s.RspamdUID }
	eximKnown := s.EximUID >= 0 && s.EximGID >= 0
	// Without the rspamd uid, one non-root owner or listener may be rspamd's;
	// two different ones cannot both be. That pair is enough evidence, and
	// keeping only it bounds the diagnostic even after a long symlink walk.
	var owners []int
	if s.RspamdUID < 0 {
		rememberOwner := func(uid int) {
			if uid > 0 && len(owners) < 2 && !slices.Contains(owners, uid) {
				owners = append(owners, uid)
			}
		}
		if s.Err == nil && !s.Missing {
			rememberOwner(s.Socket.UID)
			rememberOwner(s.PeerUID)
		}
		for _, p := range s.Parents {
			rememberOwner(p.UID)
		}
		slices.Sort(owners)
	}
	switch {
	case s.Err != nil:
		add(Temporary, "cannot stat the rspamd socket; check file access")
	case s.Missing:
		add(Temporary, "rspamd socket %s does not exist; is rspamd running with CSM's bind_socket?", s.Socket.Path)
	default:
		switch {
		case s.RspamdUID >= 0:
		case len(owners) == 0:
			add(Temporary, "the rspamd service user is unknown")
		case len(owners) == 1:
			add(Temporary, "the rspamd service user is unknown, so CSM cannot confirm that uid %d, which owns the socket path or runs its listener, is that user", owners[0])
		}
		if s.Socket.Mode.Type() != fs.ModeSocket {
			add(Definite, "%s is not a socket", s.Socket.Path)
		}
		if s.RspamdUID >= 0 && !trusted(s.Socket.UID) {
			add(Definite, "%s is owned by uid %d; want root or the rspamd user", s.Socket.Path, s.Socket.UID)
		}
		if len(s.Parents) == 0 {
			add(Temporary, "the socket's parent directories were not checked")
		}
		switch {
		case !eximClient:
		case !eximKnown:
			add(Temporary, "Exim's runtime user is unknown")
		case s.Socket.ExtACL:
			add(Temporary, "Exim's access to the socket cannot be verified from mode bits while extra ACL entries are present")
		case !permits(s.Socket, s.EximUID, s.EximGID, 0o2):
			add(Definite, "Exim's runtime user (uid %d) cannot write to %s; bind it with mode=0666", s.EximUID, s.Socket.Path)
		}
	}
	for _, p := range s.Parents {
		switch {
		case !p.Mode.IsDir():
			add(Definite, "%s is not a directory", p.Path)
		case s.RspamdUID >= 0 && !trusted(p.UID):
			add(Definite, "%s is owned by uid %d; want root or the rspamd user", p.Path, p.UID)
		case p.Mode.Perm()&0o022 != 0:
			add(Definite, "%s is writable by group or others", p.Path)
		case p.ExtACL:
			add(Definite, "%s carries extra ACL entries", p.Path)
		case eximClient && eximKnown && !permits(p, s.EximUID, s.EximGID, 0o1):
			add(Definite, "Exim's runtime user (uid %d) cannot search %s", s.EximUID, p.Path)
		}
	}
	if len(owners) > 1 {
		add(Definite, "uids %v own the socket path or run its listener; only root and the rspamd user may, and at most one of them is the rspamd user", owners)
	}
	if s.Err != nil || s.Missing {
		return out
	}
	if s.PingErr != nil {
		add(Temporary, "rspamd did not answer /ping on the socket; check the rspamd service")
	}
	if s.PeerUID < 0 {
		if s.PingErr == nil {
			add(Temporary, "the socket listener's peer credentials are unavailable")
		}
	} else if s.RspamdUID >= 0 && !trusted(s.PeerUID) {
		add(Definite, "the socket listener runs as uid %d; want root or the rspamd user", s.PeerUID)
	}
	return out
}

// permits reports whether uid and gid get the want bits (2 write, 1 search)
// on p from its mode bits. CSM's own probe runs as root, so this is how it
// knows Exim's user can connect. Extra ACL entries are not read here.
func permits(p PathFacts, uid, gid int, want fs.FileMode) bool {
	perm := p.Mode.Perm()
	switch {
	case uid == 0:
		return true
	case uid == p.UID:
		return perm>>6&want == want
	case gid == p.GID:
		return perm>>3&want == want
	default:
		return perm&want == want
	}
}

func checkRspamdVersions(daemon, adm CommandResult) []Problem {
	var out []Problem
	add := func(sev Severity, format string, args ...any) {
		out = append(out, Problem{Code: CodeRspamdVersion, Severity: sev, Detail: fmt.Sprintf(format, args...)})
	}
	if daemon.Err != nil || adm.Err != nil {
		add(Temporary, "rspamd --version or rspamadm --version failed; check both commands are available")
	}
	version := func(r CommandResult, name string) (string, int) {
		if r.Err != nil {
			return "", 0
		}
		v, major, err := ParseRspamdVersion(r.Stdout)
		if err != nil {
			add(Temporary, "%s --version did not report a readable version", name)
			return "", 0
		}
		return v, major
	}
	dv, dm := version(daemon, "rspamd")
	av, am := version(adm, "rspamadm")
	if dv != "" && dm < minRspamdMajor {
		add(Definite, "rspamd %s is unsupported; need 3 or later", dv)
	} else if av != "" && am < minRspamdMajor {
		add(Definite, "rspamadm %s is unsupported; need 3 or later", av)
	}
	if dv != "" && av != "" && dv != av {
		// A package upgrade replaces the two binaries one after the other.
		add(Temporary, "rspamd %s and rspamadm %s differ; wait for any upgrade to finish", dv, av)
	}
	return out
}

// LearningDumps are the loaded rspamd sections learning checks: the
// fuzzy_check module, the full dump's worker section, the symbol groups and
// the Redis settings. They can hold keys and passwords, so they stay in
// memory and never reach a finding or log.
type LearningDumps struct {
	FuzzyCheck, Worker, Group, Redis []byte
	Err                              error
	// Symbols is the controller's /symbols reply, read while CSM's learning
	// worker file is installed; it shows runtime weight changes.
	Symbols    []byte
	SymbolsErr error
}

// RedisFacts are the live values of the Redis instance the fuzzy worker
// stores hashes in. Save is meaningful only when SaveKnown.
type RedisFacts struct {
	Endpoint string
	Unix     bool
	Socket   SocketFacts
	Port     string
	// TLSPort is empty when CONFIG GET reports no TLS port setting (Redis 5).
	TLSPort    string
	Policy     string
	AppendOnly string
	Save       string
	SaveKnown  bool
	Version    string
	MaxMemory  uint64
	// MaxMemoryKnown distinguishes a measured zero limit from a failed probe.
	MaxMemoryKnown bool
	Used           uint64
	GroupMembers   []string
	// ServiceUID is the uid of the process serving the socket, or -1.
	ServiceUID int
	// Unprotected is set when the collector refused to send the password:
	// the socket's owner, directories or peer do not prove who serves it.
	Unprotected bool
	Err         error
	// Shared is set when another rspamd Redis consumer names the dedicated
	// learning Redis; SharedErr when CSM could not tell.
	Shared    bool
	SharedErr error
	// Inherits names a setting of rspamd's global redis section that rspamd
	// merges into a fuzzy worker on the dedicated Redis and CSM cannot
	// probe with.
	Inherits error
}

// DovecotFacts are what learning on a Postfix host reads from Dovecot: the
// uids mail is stored as, the users discovery does not watch, and why it
// could not list them.
type DovecotFacts struct {
	UIDs  []int
	Skips []dovecot.Skip
	Err   error
}

// CageFSFacts say whether CloudLinux CageFS confines every account and
// whether its skeleton exposes rspamd's log directory.
type CageFSFacts struct {
	Enabled              bool
	DisabledUsers        int
	SkeletonHasRspamdLog bool
	// ExcludedLogDir is the host log directory checked in the skeleton.
	ExcludedLogDir string
	Err            error
}

// RoundcubeFacts describe cPanel's Roundcube include mechanism and the
// include CSM owns.
type RoundcubeFacts struct {
	Include          TargetFacts
	IncludeMechanism bool
	PHP              bool
	Err              error
}
