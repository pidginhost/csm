package txn

import (
	"context"
	"errors"
	"fmt"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/antispam"
	"github.com/pidginhost/csm/internal/antispam/hostfacts"
	"github.com/pidginhost/csm/internal/platform"
)

// Transaction time limits.
const (
	// forwardBudget is when rollback must start at the latest.
	forwardBudget = 150 * time.Second
	// totalBudget ends rollback before the worker's 5-minute unit limit,
	// leaving time to report.
	totalBudget  = 290 * time.Second
	buildLimit   = 120 * time.Second
	commandLimit = 10 * time.Second
	rspamdWait   = 20 * time.Second
	eximWait     = 3 * time.Second
)

// BuildEximConf is cPanel's Exim configuration builder.
const BuildEximConf = "/scripts/buildeximconf"

// Steps a failed result names.
const (
	StepPreconditions = "preconditions"
	StepRecord        = "record"
	StepRspamdFiles   = "rspamd_files"
	StepRspamdCheck   = "rspamd_check"
	StepRspamdReload  = "rspamd_reload"
	StepEximFiles     = "exim_files"
	StepEximBuild     = "exim_build"
	StepEximReload    = "exim_reload"
	StepEximProbe     = "exim_probe"
	StepRoundcube     = "roundcube_files"
	StepComplete      = "complete"
	StepFeedsCheck    = antispam.FeedsCheckStep
	StepLearningCheck = antispam.LearningCheckStep
	StepLearningProbe = antispam.LearningProbeStep
)

// errLearningLoaded distinguishes learning verification failures.
var errLearningLoaded = errors.New("rspamd's loaded learning configuration could not be verified against CSM's files")

// errLearningProbe marks a learning check that could not read rspamd's
// loaded configuration at all.
var errLearningProbe = errors.New("rspamd's loaded learning configuration could not be read")

// maxSymbolsReply bounds the controller's /symbols reply.
const maxSymbolsReply = 4 << 20

// errFeedsLoaded distinguishes feed verification failures from core failures.
var errFeedsLoaded = errors.New("rspamd feed rules could not be verified against CSM's settings")

// Host runs transactions against the host. Every function field is a side
// effect; tests replace them and set root to a temporary directory.
type Host struct {
	// root prefixes every host path; it is "" on a live host.
	root      string
	run       func(ctx context.Context, limit time.Duration, name string, args ...string) antispam.CommandResult
	replace   func(p string, want, next fileState) error
	preflight func(ctx context.Context, s antispam.Settings) (antispam.HostFacts, []antispam.Problem)
	targets   func() []antispam.TargetFacts
	// stack is the host's mail stack, which picks targets' files.
	stack func() antispam.MailStack
	ping  func(ctx context.Context, socket string) error
	// milter connects to a postfix milter address, inet:host:port or
	// unix:path, as postfix would.
	milter func(ctx context.Context, addr string) error
	// unprivileged returns the uid and gid Roundcube's PHP runs as.
	unprivileged func() (uid, gid int, err error)
	// controllerGet reads one controller path over a private Unix socket.
	controllerGet func(ctx context.Context, socket, path string, limit int64, peer int) ([]byte, error)
	greet         func(ctx context.Context, addr string) error
	now           func() time.Time
	// rspamdWait and eximWait bound the service probes after a reload.
	rspamdWait, eximWait time.Duration
}

// New returns a Host for the live paths of the host's mail stack, which it
// detects once.
func New() *Host {
	stack := sync.OnceValue(hostfacts.DetectStack)
	return &Host{
		run: hostfacts.RunCommand,
		replace: func(p string, want, next fileState) error {
			return replacementFor(stack())(p, want, next)
		},
		stack: stack,
		preflight: func(ctx context.Context, s antispam.Settings) (antispam.HostFacts, []antispam.Problem) {
			f := hostfacts.Collect(ctx, s.Socket)
			if s.HasFeed(antispam.FeedSpamhausDQS) {
				f.DQSKey = hostfacts.ReadDQSKey(s.DQSKeyFile)
			}
			if s.Learning {
				f.LearningKeys, f.LearningKeysErr = hostfacts.LoadLearningKeys(s.LearningDir)
				if s.LearningRedisSocket != "" {
					hostfacts.CollectLearningRedis(ctx, s.LearningRedisSocket, &f)
				}
			}
			return f, antispam.CheckHost(f)
		},
		targets: func() []antispam.TargetFacts { return hostfacts.Targets(antispam.MutationTargets(stack())) },
		ping: func(ctx context.Context, socket string) error {
			_, err := hostfacts.Ping(ctx, socket)
			return err
		},
		milter:        connectMilter,
		greet:         smtpGreeting,
		controllerGet: hostfacts.ControllerGet,
		unprivileged:  nobody,
		now:           time.Now,
		rspamdWait:    rspamdWait,
		eximWait:      eximWait,
	}
}

func (h *Host) path(p string) string { return h.root + p }

// eximIncludes reads the files conf includes in a way CSM can follow. One
// that cannot be read is left out, so its include stays unverifiable.
func (h *Host) eximIncludes(conf string) antispam.EximIncludes {
	inc := antispam.EximIncludes{}
	for _, p := range antispam.EximIncludePaths(conf) {
		if st, err := readFile(h.path(p)); err == nil {
			inc[p] = st.content
		}
	}
	return inc
}

// change is one planned file edit.
type change struct {
	target antispam.TargetFacts
	next   fileState
}

// written is one file edit made, for rollback. backup is the copy of the
// operator file the edit replaced, if any.
type written struct {
	path         string
	before, next fileState
	backup       string
}

// tx is one transaction's progress, which rollback reads.
type tx struct {
	h     *Host
	start time.Time
	// fwd ends at forwardBudget; every forward step runs under it.
	fwd    context.Context
	cancel context.CancelFunc

	record        fileState
	recordCurrent fileState
	recordWritten bool
	writes        []written
	eximTouched   bool
	eximReloaded  bool
	eximActive    bool
	// eximBlocks are the prior CSM blocks per ACL, for rollback.
	eximBlocks               map[string][]string
	eximRCPTACL, eximDataACL string
	// The scanner address alone uses no named lists.
	eximHadHooks bool
	// greeting is the listener that answered before any change; "" when
	// Exim was not running.
	greeting       string
	rspamdReloaded bool
	rspamdActive   bool
	// rspamdProbe confirms rspamd after a reload.
	rspamdProbe         func(context.Context) error
	rspamdRollbackProbe func(context.Context) error
	// backups maps each copy to whether its original still needs a durable
	// restore. A failed replacement leaves its copy eligible for cleanup.
	backups map[string]bool
	// restored are the copies a Postfix transaction puts back.
	restored []*restoredCopy
}

func (h *Host) begin() *tx {
	t := &tx{h: h, start: h.now()}
	t.fwd, t.cancel = context.WithDeadline(context.Background(), t.start.Add(forwardBudget))
	cancel := t.cancel
	t.cancel = func() {
		cancel()
		for _, r := range t.restored {
			r.target.Close()
		}
	}
	return t
}

func (t *tx) cmd(ctx context.Context, limit time.Duration, name string, args ...string) antispam.CommandResult {
	if err := ctx.Err(); err != nil {
		return antispam.CommandResult{Err: err}
	}
	r := t.h.run(ctx, limit, name, args...)
	if err := ctx.Err(); err != nil {
		r.Err = err
	}
	return r
}

// cmdErr describes a failed command by name and timeout only: command
// output can carry configuration text.
func cmdErr(what string, r antispam.CommandResult) error {
	switch {
	case errors.Is(r.Err, context.DeadlineExceeded):
		return fmt.Errorf("%s failed: %w", what, context.DeadlineExceeded)
	case errors.Is(r.Err, context.Canceled):
		return fmt.Errorf("%s failed: %w", what, context.Canceled)
	default:
		return fmt.Errorf("%s failed", what)
	}
}

func failed(step string, err error) antispam.Result {
	return antispam.Result{FailedStep: step, Rollback: antispam.RollbackNone, Error: antispam.ErrorSummary(err.Error())}
}

// blocking returns the Definite and Temporary problem codes as one error.
// Warnings never block a transaction.
func blocking(problems []antispam.Problem) error {
	var codes []string
	for _, p := range problems {
		if p.Severity != antispam.Warning && !slices.Contains(codes, p.Code) {
			codes = append(codes, p.Code)
		}
	}
	if len(codes) == 0 {
		return nil
	}
	return fmt.Errorf("preconditions not met: %s", strings.Join(codes, ", "))
}

// plan lists the edits that bring targets to managed, keyed by target
// path. A nil managed map plans removal: CSM blocks are stripped, managed
// rspamd files deleted and foreign ones left in place. Optional files CSM
// wrote but no longer needs are deleted on apply too.
func plan(targets []antispam.TargetFacts, managed map[string]string) ([]change, error) {
	var out []change
	for _, t := range targets {
		before := fileState{exists: !t.Missing, content: t.Content}
		switch {
		case t.Kind.Optional() && managed != nil:
			want, wanted := managed[t.Path]
			switch {
			case wanted:
				// The daemon left out what CSM cannot own; a file that
				// changed since then is refused, never overwritten.
				if err := antispam.OptionalUsable(t); err != nil {
					return nil, err
				}
				if !sameContent(before, fileState{exists: true, content: want}) {
					out = append(out, change{t, fileState{exists: true, content: want}})
				}
			case !t.Missing && antispam.ManagedFor(t.Kind, t.Content):
				out = append(out, change{t, fileState{}})
			}
		case t.Kind.WholeFile() && managed != nil:
			if want := managed[t.Path]; !sameContent(before, fileState{exists: true, content: want}) {
				out = append(out, change{t, fileState{exists: true, content: want}})
			}
		case t.Kind.WholeFile():
			if !t.Missing && antispam.ManagedFor(t.Kind, t.Content) {
				out = append(out, change{t, fileState{}})
			}
		case t.Missing && managed == nil:
		default:
			base := t.Content
			if t.Kind == antispam.TargetEximLocal && managed != nil && strings.TrimSpace(base) == "" {
				base = platform.EximLocalSkeleton
			}
			next, err := antispam.SetBlock(t.Kind, base, managed[t.Path])
			if err != nil {
				return nil, fmt.Errorf("%s: %w", t.Path, err)
			}
			if !sameContent(before, fileState{exists: true, content: next}) {
				out = append(out, change{t, fileState{exists: true, content: next}})
			}
		}
	}
	return out, nil
}

// secureSecret gives each secret file in paths the group and mode that keep
// its secret from other users, also when only its mode or group is wrong.
// The worker runs as root, so uid -1 keeps root as owner.
func secureSecret(changes []change, targets []antispam.TargetFacts, gid int, paths []string) []change {
	meta := func(content string) fileState {
		return fileState{exists: true, content: content, uid: -1, gid: gid, perm: antispam.SecretFileMode, metadata: true}
	}
	for _, p := range paths {
		changes = secureOne(changes, targets, p, meta)
	}
	return changes
}

func secureOne(changes []change, targets []antispam.TargetFacts, p string, meta func(string) fileState) []change {
	for i, c := range changes {
		if c.target.Path == p && c.next.exists {
			changes[i].next = meta(c.next.content)
			return changes
		}
	}
	for _, t := range targets {
		if t.Path == p && !t.Missing {
			if want := meta(t.Content); t.File.GID != want.gid || t.File.Mode != antispam.SecretFileMode {
				return append(changes, change{t, want})
			}
		}
	}
	return changes
}

// split separates edits that need an rspamd reload, edits that need an Exim
// rebuild, and Roundcube edits that need neither.
func split(changes []change) (rspamd, exim, roundcube []change) {
	for _, c := range changes {
		switch {
		case c.target.Kind.ReloadsRspamd():
			rspamd = append(rspamd, c)
		case c.target.Kind == antispam.TargetRoundcube:
			roundcube = append(roundcube, c)
		default:
			exim = append(exim, c)
		}
	}
	return rspamd, exim, roundcube
}

// write applies one planned edit unless another writer changed the file
// since the snapshot.
func (t *tx) write(c change) error {
	if err := t.fwd.Err(); err != nil {
		return err
	}
	p := t.h.path(c.target.Path)
	takeover := c.target.Kind.WholeFile() && !c.target.Missing && !antispam.ManagedFor(c.target.Kind, c.target.Content)
	if takeover {
		if err := t.checkTakeover(c.target.Path); err != nil {
			return err
		}
	}
	// Read the file again for the owner and mode a rollback must restore,
	// including those of a file the transaction deletes.
	before, err := readFile(p)
	if err != nil {
		return err
	}
	if !sameContent(before, fileState{exists: !c.target.Missing, content: c.target.Content}) {
		return fmt.Errorf("%s %w", p, errConflict)
	}
	// An operator file at a path CSM owns outright is kept before it is
	// replaced.
	backup := ""
	if takeover {
		if backup, err = t.backup(c.target.Path, before.content); err != nil {
			return err
		}
		// Copying and syncing the backup can take time. Content checks alone
		// do not catch an operator loosening the file or its parents meanwhile.
		if err = t.checkTakeover(c.target.Path); err != nil {
			return err
		}
	}
	err = t.h.replace(p, before, c.next)
	if err == nil || errors.Is(err, errDurability) {
		t.writes = append(t.writes, written{path: p, before: before, next: c.next, backup: backup})
		if backup != "" {
			t.backups[backup] = true
		}
		if !c.target.Kind.WholeFile() {
			t.eximTouched = true
		}
	}
	if err == nil {
		return t.fwd.Err()
	}
	return err
}

// checkTakeover reuses the same protection requirements as preflight before
// reading an operator file and again before publishing its replacement.
func (t *tx) checkTakeover(p string) error {
	for _, target := range t.h.targets() {
		if target.Path == p {
			return antispam.OptionalUsable(target)
		}
	}
	return fmt.Errorf("%s was not checked", p)
}

// backup copies the operator file at target into ReplacedDir, root-only
// and durable. It never overwrites an earlier copy: a name already taken
// fails the write, and the next pass tries again with a new time.
func (t *tx) backup(target, content string) (string, error) {
	dir := t.h.path(antispam.ReplacedDir)
	if err := privateDir(dir); err != nil {
		return "", err
	}
	p := filepath.Join(dir, antispam.BackupName(target, t.h.now()))
	err := publishCopy(p, content)
	if err == nil || errors.Is(err, errDurability) {
		// The target is still unchanged, so a rollback may delete this copy.
		if t.backups == nil {
			t.backups = make(map[string]bool)
		}
		t.backups[p] = false
	}
	return p, err
}

// publishCopy writes a root-only copy at p, never over an existing file.
func publishCopy(p, content string) error {
	tmp, err := stageFile(p, content)
	if err != nil {
		return err
	}
	defer discardTemp(tmp)
	return publishFile(p, tmp, 0o600, -1, -1, false)
}

// dropBackups deletes only copies whose originals are durably back in
// place or were never replaced. Other failed restores must not delay them.
func (t *tx) dropBackups() error {
	var errs []error
	for p, pending := range t.backups {
		if pending {
			continue
		}
		if err := deleteFile(p); err != nil {
			errs = append(errs, fmt.Errorf("removing backup %s: %w", strings.TrimPrefix(p, t.h.root), err))
		} else {
			delete(t.backups, p)
		}
	}
	return errors.Join(errs...)
}

// readRecord reads the completion record into t.record.
func (t *tx) readRecord() (antispam.Record, bool, error) {
	st, err := readFile(t.h.path(antispam.RecordPath))
	if err != nil {
		return antispam.Record{}, false, fmt.Errorf("cannot read %s: %w", antispam.RecordPath, err)
	}
	t.record = st
	t.recordCurrent = st
	if !st.exists {
		return antispam.Record{}, false, nil
	}
	r, err := antispam.DecodeRecord([]byte(st.content))
	return r, err == nil, nil
}

// writeRecord persists a record; an empty generation marks work in progress.
func (t *tx) writeRecord(generation string) error {
	return t.replaceRecord(t.fwd, generation)
}

func (t *tx) replaceRecord(ctx context.Context, generation string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p := t.h.path(antispam.RecordPath)
	if err := privateDir(filepath.Dir(p)); err != nil {
		return err
	}
	next := fileState{exists: true, content: string(antispam.EncodeRecord(generation)), perm: 0o600, uid: -1, gid: -1, metadata: true}
	err := t.h.replace(p, t.recordCurrent, next)
	if err == nil || errors.Is(err, errDurability) {
		t.recordWritten = true
		t.recordCurrent = next
	}
	if err == nil {
		return ctx.Err()
	}
	return err
}

func (t *tx) removeRecord() error {
	if err := t.fwd.Err(); err != nil {
		return err
	}
	err := t.h.replace(t.h.path(antispam.RecordPath), t.recordCurrent, fileState{})
	if err == nil || errors.Is(err, errDurability) {
		t.recordWritten = true
		t.recordCurrent = fileState{}
	}
	if err == nil {
		return t.fwd.Err()
	}
	return err
}

// listenerProbe reads where Exim listens and checks that one listener greets
// before anything changes, so the probe after reload compares like with like.
func (t *tx) listenerProbe(opts map[string]string) error {
	var err error
	if t.eximActive, err = t.serviceActive(t.fwd, antispam.EximUnit); err != nil || !t.eximActive {
		return err
	}
	return t.listenerGreeting(opts)
}

// listenerGreeting records the first configured listener that greets.
func (t *tx) listenerGreeting(opts map[string]string) error {
	for _, addr := range listeners(opts) {
		ctx, cancel := context.WithTimeout(t.fwd, t.h.eximWait)
		err := t.h.greet(ctx, addr)
		cancel()
		if err == nil {
			t.greeting = addr
			return nil
		}
	}
	return errors.New("no configured Exim listener answered with an SMTP greeting")
}

// serviceActive reads `systemctl is-active`. Exit 3 with "inactive" or
// "failed", and exit 4 for an unknown unit, mean stopped. A unit that is
// activating or deactivating, or a failed query, leaves its loaded state
// unknown, so no transaction may build on it.
func (t *tx) serviceActive(ctx context.Context, unit string) (bool, error) {
	r := t.cmd(ctx, commandLimit, "systemctl", "is-active", unit)
	if r.Err == nil {
		return true, nil
	}
	var exit interface{ ExitCode() int }
	if errors.As(r.Err, &exit) {
		state := strings.TrimSpace(r.Stdout)
		if exit.ExitCode() == 4 || exit.ExitCode() == 3 && (state == "inactive" || state == "failed") {
			return false, nil
		}
	}
	return false, cmdErr("systemctl is-active "+unit, r)
}

// listenerSettings are the `exim -bP` options that say where the daemon
// accepts SMTP, read with the ACL names before any change.
var listenerSettings = []string{"daemon_smtp_ports", "local_interfaces", "tls_on_connect_ports"}

// eximSettings reads the ACL names and listener options from the
// configuration Exim would load now.
func (t *tx) eximSettings(ctx context.Context) (map[string]string, error) {
	r := t.cmd(ctx, commandLimit, "exim", append([]string{"-bP", "acl_smtp_rcpt", "acl_smtp_data"}, listenerSettings...)...)
	if r.Err != nil {
		return nil, cmdErr("exim -bP", r)
	}
	return antispam.ParseEximOptions(r.Stdout), nil
}

// exim writes the Exim edits, rebuilds and validates the configuration, then
// reloads Exim and probes it. hooks says
// whether the result holds CSM ACL hooks, which need the named lists.
func (t *tx) exim(changes []change, hooks bool, verify func(conf, rcptACL, dataACL string) error) (string, error) {
	for _, c := range changes {
		if err := t.write(c); err != nil {
			return StepEximFiles, err
		}
	}
	t.eximTouched = true
	if r := t.cmd(t.fwd, buildLimit, BuildEximConf); r.Err != nil {
		return StepEximBuild, cmdErr("buildeximconf", r)
	}
	if err := t.validateExim(t.fwd, hooks); err != nil {
		return StepEximBuild, err
	}
	opts, err := t.eximSettings(t.fwd)
	if err != nil {
		return StepEximBuild, err
	}
	conf, err := t.generatedConf()
	if err != nil {
		return StepEximBuild, err
	}
	if err := verify(conf.content, opts["acl_smtp_rcpt"], opts["acl_smtp_data"]); err != nil {
		return StepEximBuild, err
	}
	if !t.eximActive {
		return "", nil
	}
	t.eximReloaded = true
	if r := t.cmd(t.fwd, commandLimit, "systemctl", "reload", antispam.EximUnit); r.Err != nil {
		return StepEximReload, cmdErr("systemctl reload exim", r)
	}
	if err := t.probeExim(t.fwd); err != nil {
		return StepEximProbe, err
	}
	return "", nil
}

// generatedConf reads /etc/exim.conf after a build, which must have written it.
func (t *tx) generatedConf() (fileState, error) {
	conf, err := readFile(t.h.path(antispam.GeneratedEximConfPath))
	if err != nil {
		return fileState{}, err
	}
	if !conf.exists {
		return fileState{}, errors.New("generated Exim configuration is missing after buildeximconf")
	}
	return conf, nil
}

// rememberEximBlocks keeps the CSM blocks of the shared Exim files before any
// change, keyed by the ACL that inlines them ("" for the main configuration),
// so rollback can prove the rebuilt configuration holds them again.
func (t *tx) rememberEximBlocks(targets []antispam.TargetFacts, opts map[string]string) {
	t.eximBlocks = make(map[string][]string)
	t.eximHadHooks = false
	t.eximRCPTACL, t.eximDataACL = opts["acl_smtp_rcpt"], opts["acl_smtp_data"]
	for _, target := range targets {
		if target.Kind.WholeFile() {
			continue
		}
		block, ok := antispam.BlockText(target.Kind, target.Content)
		if !ok {
			continue
		}
		if target.Kind == antispam.TargetEximHook {
			t.eximHadHooks = true
		}
		acl := ""
		switch target.Path {
		case antispam.HookRCPTPath:
			acl = opts["acl_smtp_rcpt"]
		case antispam.HookScanPath, antispam.HookPostPath:
			acl = opts["acl_smtp_data"]
		}
		t.eximBlocks[acl] = append(t.eximBlocks[acl], block)
	}
}

// checkRollbackExim compares the rebuilt configuration's CSM blocks with the
// remembered ones. A builder can exit 0 and leave stale output, and service
// probes alone cannot show which hooks the reloaded configuration holds.
func (t *tx) checkRollbackExim(ctx context.Context) error {
	if len(t.eximBlocks) > 0 {
		opts, err := t.eximSettings(ctx)
		if err != nil {
			return err
		}
		if opts["acl_smtp_rcpt"] != t.eximRCPTACL || opts["acl_smtp_data"] != t.eximDataACL {
			return errors.New("the restored Exim configuration selects different SMTP ACLs")
		}
	}
	conf, err := t.generatedConf()
	if err != nil {
		return err
	}
	return antispam.CheckGeneratedBlocks(conf.content, t.h.eximIncludes(conf.content), t.eximBlocks)
}

// validateExim checks the generated configuration and, when it holds CSM
// ACL hooks, the named lists they use. A missing list
// makes the hooks defer mail, so taking them out must not depend on it.
func (t *tx) validateExim(ctx context.Context, hooks bool) error {
	if r := t.cmd(ctx, commandLimit, "exim", "-bV"); r.Err != nil {
		return cmdErr("exim -bV", r)
	}
	if !hooks {
		return nil
	}
	for _, probe := range antispam.NamedListProbes() {
		r := t.cmd(ctx, commandLimit, "exim", "-C", t.h.path(antispam.GeneratedEximConfPath), "-be", probe)
		if r.Err != nil || antispam.ParseBeResult(r.Stdout, r.Stderr) != nil {
			return fmt.Errorf("exim -be %s did not print y or n", probe)
		}
	}
	return nil
}

// probeExim confirms Exim is active and greets on the listener that
// answered before the change.
func (t *tx) probeExim(ctx context.Context) error {
	if r := t.cmd(ctx, commandLimit, "systemctl", "is-active", antispam.EximUnit); r.Err != nil {
		return errors.New("exim is not active after reload")
	}
	if t.greeting == "" {
		return nil
	}
	if err := retry(ctx, t.h.eximWait, func(ctx context.Context) error { return t.h.greet(ctx, t.greeting) }); err != nil {
		return errors.New("exim SMTP greeting probe failed")
	}
	return nil
}

// checkRspamd validates staged rspamd files and, for an apply, compares the
// loaded thresholds, modules and phishtank switch with CSM's settings.
func (t *tx) checkRspamd(ctx context.Context, s *antispam.Settings) error {
	if r := t.cmd(ctx, commandLimit, "rspamadm", "configtest"); r.Err != nil {
		return cmdErr("rspamadm configtest", r)
	}
	if s == nil {
		return nil
	}
	mods := t.cmd(ctx, commandLimit, "rspamadm", "configdump", "-m")
	if mods.Err != nil {
		return cmdErr("rspamadm configdump -m", mods)
	}
	enabled, err := antispam.EnabledModules(mods.Stdout)
	if err != nil {
		return errors.New("rspamadm configdump -m: rspamd configuration conflict")
	}
	if s.Learning && !enabled["fuzzy_check"] {
		return errors.Join(errLearningLoaded, errors.New("rspamd module fuzzy_check is disabled"))
	}
	var actions antispam.Actions
	// The host's own actions keep enforcing in a Postfix dry run.
	if !s.HostActions() {
		acts := t.cmd(ctx, commandLimit, "rspamadm", "configdump", "-j", "actions")
		if acts.Err != nil {
			return cmdErr("rspamadm configdump -j actions", acts)
		}
		if actions, err = antispam.ParseActions([]byte(acts.Stdout)); err != nil {
			// Object-form actions hide their thresholds: a conflict, not drift.
			return errors.New("rspamadm configdump -j actions: rspamd configuration conflict")
		}
	}
	if conflicts := antispam.CheckRspamd(enabled, actions, *s); len(conflicts) > 0 {
		return errors.New("rspamadm configdump -j actions: rspamd configuration conflict")
	}
	phishing := t.cmd(ctx, commandLimit, "rspamadm", "configdump", "-j", "phishing")
	if phishing.Err != nil {
		return cmdErr("rspamadm configdump -j phishing", phishing)
	}
	if on, err := antispam.PhishtankEnabled([]byte(phishing.Stdout)); err != nil || on {
		return errors.New("rspamadm configdump -j phishing: rspamd configuration conflict")
	}
	if len(s.DNSFeeds()) > 0 {
		dump := t.cmd(ctx, commandLimit, "rspamadm", "configdump", "-j", "rbl")
		if dump.Err != nil {
			return errors.Join(errFeedsLoaded, cmdErr("rspamadm configdump -j rbl", dump))
		}
		rules, err := antispam.LoadedRBLRules([]byte(dump.Stdout))
		if err != nil || len(antispam.CheckFeedsLoaded(enabled, rules, *s)) > 0 {
			return errFeedsLoaded
		}
	}
	if s.HasFeed(antispam.FeedCSMIPMap) {
		dump := t.cmd(ctx, commandLimit, "rspamadm", "configdump", "-j", "multimap")
		if dump.Err != nil {
			return errors.Join(errFeedsLoaded, cmdErr("rspamadm configdump -j multimap", dump))
		}
		if len(antispam.CheckIPMapLoaded(enabled, []byte(dump.Stdout))) > 0 {
			return errFeedsLoaded
		}
	}
	return nil
}

// checkLearning compares what rspamd loaded after the reload with CSM's
// learning files, including the effective weight only the controller shows.
// Errors carry no command output: the dumps hold keys.
func (t *tx) checkLearning(ctx context.Context, f antispam.HostFacts, keys antispam.LearningKeys, redisSocket string) error {
	socket, ok := antispam.PrivateControllerSocket(f)
	if !ok {
		return errors.Join(errLearningLoaded, errors.New("learning needs one private controller socket"))
	}
	dump := func(args ...string) (string, error) {
		r := t.cmd(ctx, commandLimit, "rspamadm", append([]string{"configdump", "-j"}, args...)...)
		if r.Err != nil {
			return "", errors.Join(errLearningProbe, cmdErr("rspamadm configdump -j "+strings.Join(args, " "), r))
		}
		return r.Stdout, nil
	}
	fuzzyCheck, err := dump("fuzzy_check")
	if err != nil {
		return err
	}
	full, err := dump()
	if err != nil {
		return err
	}
	group, err := dump("group")
	if err != nil {
		return err
	}
	acts, err := dump("actions")
	if err != nil {
		return err
	}
	root, err := antispam.ParseRspamdDumpObject([]byte(full))
	if err != nil {
		return errors.Join(errLearningLoaded, errors.New("rspamadm configdump -j is not readable"))
	}
	actions, err := antispam.ParseActions([]byte(acts))
	if err != nil {
		return errors.Join(errLearningLoaded, errors.New("rspamd's actions are not readable"))
	}
	// A successful scan ping can still come from the old workers while the
	// controller is reloading. Use the same bounded service-probe window.
	err = retry(ctx, t.h.rspamdWait, func(ctx context.Context) error {
		symbols, getErr := t.h.controllerGet(ctx, socket, "/symbols", maxSymbolsReply, f.ControllerHost.RspamdUID)
		if getErr != nil {
			return errors.Join(errLearningProbe, getErr)
		}
		return antispam.CheckLearningLoaded([]byte(fuzzyCheck), root["worker"], []byte(group), symbols, actions, keys, redisSocket)
	})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errLearningProbe):
		return err
	}
	return errors.Join(errLearningLoaded, err)
}

// reloadRspamd reloads rspamd and waits for its probe.
func (t *tx) reloadRspamd(ctx context.Context, probe func(context.Context) error) error {
	t.rspamdReloaded = true
	if r := t.cmd(ctx, commandLimit, "systemctl", "reload", antispam.RspamdUnit); r.Err != nil {
		return cmdErr("systemctl reload rspamd", r)
	}
	if err := probe(ctx); err != nil {
		return errors.New("rspamd did not pass its probe after reload")
	}
	return ctx.Err()
}

// fail rolls back and reports step as the failed step.
func (t *tx) fail(step string, err error) antispam.Result {
	state, rbErr := t.rollback()
	msg := err.Error()
	if rbErr != nil {
		msg += "; rollback: " + rbErr.Error()
	}
	return antispam.Result{FailedStep: step, Rollback: state, Error: antispam.ErrorSummary(msg)}
}

// rollback restores every change in reverse and reloads each service whose
// reload was attempted. "verified" needs every restore, rebuild, reload and
// probe to succeed; otherwise the incomplete record stays for reconcile.
func (t *tx) rollback() (state string, rollbackErr error) {
	if !t.recordWritten && len(t.writes) == 0 && len(t.backups) == 0 && !t.eximTouched && !t.rspamdReloaded {
		return antispam.RollbackNone, nil
	}
	ctx, cancel := context.WithDeadline(context.Background(), t.start.Add(totalBudget))
	defer cancel()
	defer func() {
		if state == antispam.RollbackFailed && t.recordWritten &&
			t.recordCurrent.content != string(antispam.EncodeRecord("")) {
			rollbackErr = errors.Join(rollbackErr, t.replaceRecord(ctx, ""))
		}
	}()
	// Cleanup must also run when the rollback deadline interrupts later
	// restores. A failed cleanup prevents a verified completion record.
	defer func() {
		if err := t.dropBackups(); err != nil {
			state = antispam.RollbackFailed
			rollbackErr = errors.Join(rollbackErr, err)
		}
	}()
	var errs []error
	// Completion can reach disk before its fsync fails. Invalidate it
	// before recovery, which may consume the rest of the rollback budget.
	if t.recordWritten && t.recordCurrent.content != string(antispam.EncodeRecord("")) {
		if err := t.replaceRecord(ctx, ""); err != nil {
			errs = append(errs, err)
		}
	}
	// Recreate consumed operator copies before overwriting their restored
	// files. This preservation must run even after the rollback deadline.
	if err := t.restoreConsumedCopies(); err != nil {
		return antispam.RollbackFailed, errors.Join(append(errs, err)...)
	}
	for i := len(t.writes) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return antispam.RollbackFailed, err
		}
		w := t.writes[i]
		before := w.before
		switch {
		case w.backup != "":
			// An operator's private file must not inherit the replacement's
			// service group or more permissive mode.
		case slices.Contains(antispam.SecretPaths(), strings.TrimPrefix(w.path, t.h.root)):
			// Rollback can put secrets back into this file, so it never
			// keeps a mode someone loosened meanwhile: it gets the private
			// metadata this apply wrote, or the snapshot's.
			if w.next.metadata {
				before.uid, before.gid, before.perm = w.next.uid, w.next.gid, w.next.perm
			}
		case w.next.exists:
			// Other surviving files keep later owner and mode changes. Only
			// a deleted file needs its snapshot metadata reinstated.
			before.metadata = false
		}
		if err := t.h.replace(w.path, w.next, before); err != nil {
			errs = append(errs, fmt.Errorf("restoring %s: %w", strings.TrimPrefix(w.path, t.h.root), err))
		} else if w.backup != "" {
			t.backups[w.backup] = false
		}
	}
	if err := t.dropBackups(); err != nil {
		errs = append(errs, err)
	}
	loadable := false
	if t.eximTouched {
		if r := t.cmd(ctx, buildLimit, BuildEximConf); r.Err != nil {
			errs = append(errs, cmdErr("buildeximconf", r))
		} else if err := t.validateExim(ctx, t.eximHadHooks); err != nil {
			errs = append(errs, err)
		} else {
			loadable = true
			if err := t.checkRollbackExim(ctx); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if t.eximReloaded {
		// A HUP re-executes Exim with the file on disk. A configuration that
		// failed its build or validation could stop a running daemon, so
		// Exim keeps the configuration it loaded and the rollback fails.
		var reload antispam.CommandResult
		if loadable {
			reload = t.cmd(ctx, commandLimit, "systemctl", "reload", antispam.EximUnit)
		}
		switch active, err := t.serviceActive(ctx, antispam.EximUnit); {
		case err != nil:
			errs = append(errs, err)
		case !active:
			// An Exim that stopped is started on the restored
			// configuration; this is not a restart of a running daemon.
			if r := t.cmd(ctx, commandLimit, "systemctl", "start", antispam.EximUnit); r.Err != nil {
				errs = append(errs, cmdErr("systemctl start exim", r))
			}
		case reload.Err != nil:
			errs = append(errs, cmdErr("systemctl reload exim", reload))
		}
		if err := t.probeExim(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if t.rspamdReloaded {
		if err := t.checkRspamd(ctx, nil); err != nil {
			errs = append(errs, err)
		}
		if err := t.reloadRspamd(ctx, t.rspamdRollbackProbe); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return antispam.RollbackFailed, errors.Join(errs...)
	}
	if t.recordWritten {
		if err := t.restoreRecord(ctx); err != nil {
			return antispam.RollbackFailed, err
		}
	}
	return antispam.RollbackVerified, nil
}

func (t *tx) restoreRecord(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p := t.h.path(antispam.RecordPath)
	before := t.record
	if before.exists {
		before.perm = 0o600
	}
	err := t.h.replace(p, t.recordCurrent, before)
	if err == nil || errors.Is(err, errDurability) {
		t.recordCurrent = before
	}
	if err == nil {
		return ctx.Err()
	}
	return err
}

// nobody returns the nobody account's uid and gid.
func nobody() (int, int, error) {
	u, err := user.Lookup("nobody")
	if err != nil {
		return -1, -1, err
	}
	uid, uidErr := strconv.Atoi(u.Uid)
	gid, gidErr := strconv.Atoi(u.Gid)
	if uidErr != nil || gidErr != nil {
		return -1, -1, errors.New("the nobody account has a non-numeric id")
	}
	return uid, gid, nil
}
