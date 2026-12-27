package daemon

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/emailspool"
	"github.com/pidginhost/csm/internal/systemdrun"
)

// msgIDPattern guards exim -Mf invocations against header-injected garbage
// that slipped past parseHeaders. Exim msgIDs are <= 23 chars in practice
// but we accept up to 32 to allow for future format changes; the lower
// bound of 16 rules out any short string an attacker could try to slip in.
var msgIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]{16,32}$`)

// eximBinary is resolved at module init via exec.LookPath. Empty means
// auto-action is permanently disabled (a Warning finding is emitted at
// startup -- see Phase O).
//
//nolint:unused // populated in K5 by AutoFreezePHPRelayQueue init via exec.LookPath
var eximBinary string

// actionRateLimiter is a sliding-window counter of exim -M* invocations.
// At most maxPerMinute actions in any rolling 60s window.
type actionRateLimiter struct {
	mu         sync.Mutex
	maxPerMin  int
	bucket     int
	refilledAt time.Time
	now        func() time.Time
}

func newActionRateLimiter(maxPerMin int) *actionRateLimiter {
	return &actionRateLimiter{
		maxPerMin: maxPerMin,
		bucket:    maxPerMin,
		now:       time.Now,
	}
}

// consumeUpTo grants up to n tokens and returns how many were available and
// consumed (0..n). Partial grants let a real outbreak freeze as many messages
// as the per-minute budget allows instead of freezing none the moment the batch
// size exceeds the cap.
func (rl *actionRateLimiter) consumeUpTo(n int) int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return rl.consumeUpToLocked(n, rl.maxPerMin)
}

func (rl *actionRateLimiter) consumeUpToLimit(n, maxPerMin int) int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return rl.consumeUpToLocked(n, maxPerMin)
}

// available returns how many tokens are left, without taking any.
func (rl *actionRateLimiter) available(maxPerMin int) int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.consumeUpToLocked(0, maxPerMin)
	return rl.bucket
}

// consumeSpare takes one token for a retry, and only one that new mail arriving
// at the full rate for the rest of the minute would not need.
func (rl *actionRateLimiter) consumeSpare(maxPerMin int) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.consumeUpToLocked(0, maxPerMin)
	left := time.Minute - rl.now().Sub(rl.refilledAt)
	reserved := int((left*time.Duration(rl.maxPerMin) + time.Minute/2) / time.Minute)
	return rl.bucket > reserved && rl.consumeUpToLocked(1, maxPerMin) == 1
}

func (rl *actionRateLimiter) consumeUpToLocked(n, maxPerMin int) int {
	if maxPerMin <= 0 {
		maxPerMin = 60
	}
	now := rl.now()
	if maxPerMin != rl.maxPerMin {
		used := rl.maxPerMin - rl.bucket
		rl.maxPerMin = maxPerMin
		rl.bucket = maxPerMin - used
		if rl.bucket < 0 {
			rl.bucket = 0
		}
	}
	if rl.refilledAt.IsZero() || now.Sub(rl.refilledAt) >= time.Minute {
		rl.bucket = rl.maxPerMin
		rl.refilledAt = now
	}
	if n <= 0 {
		return 0
	}
	grant := n
	if grant > rl.bucket {
		grant = rl.bucket
	}
	rl.bucket -= grant
	return grant
}

// freezeErrIsAlreadyGone matches the Exim stderr fragments emitted when
// the message has already left the queue between snapshot and freeze.
// Those are not action failures -- they are normal queue churn.
func freezeErrIsAlreadyGone(stderr string) bool {
	s := strings.ToLower(stderr)
	return strings.Contains(s, "message not found") ||
		strings.Contains(s, "spool file not found") ||
		strings.Contains(s, "no such message")
}

// scanFreezable calls fn for every PHP message under spoolRoot that can still
// be frozen. Frozen ones are done, one an administrator thawed stays so, and
// no account is known to have sent mail from the network.
func scanFreezable(spoolRoot string, fn func(owner scriptOwner, m activeMsg)) {
	walkSpoolHeaders(spoolRoot, func(path string) {
		h, err := emailspool.ParseHeaders(path)
		if err != nil || h.Frozen || h.ManualThaw || h.FromNetwork {
			return
		}
		script, sourceIP := messageScript(h)
		id := strings.TrimSuffix(filepath.Base(path), "-H")
		if script != "" && msgIDPattern.MatchString(id) {
			fn(scriptOwner{script, h.EnvelopeUser}, activeMsg{id: id, at: h.ReceivedAt, sourceIP: sourceIP})
		}
	})
}

// spoolScanMatchingScript returns the IDs of the messages user's script k has
// in the queue. Used when activeMsgs was capped or when a late reputation
// finding has no in-memory activeMsgs left.
func spoolScanMatchingScript(spoolRoot string, k scriptKey, user string) []string {
	var out []string
	scanFreezable(spoolRoot, func(owner scriptOwner, m activeMsg) {
		if owner == (scriptOwner{k, user}) {
			out = append(out, m.id)
		}
	})
	return out
}

// walkSpoolHeaders calls fn with the path of every -H file under spoolRoot.
// Exim keeps them one directory down with split_spool_directory (the cPanel
// default) and in spoolRoot itself without it. Both occur in the field, so the
// filesystem layout decides; the Exim config is not probed.
func walkSpoolHeaders(spoolRoot string, fn func(path string)) {
	// #nosec G304 -- spoolRoot is operator-configured / hardcoded to cPanel default.
	entries, err := os.ReadDir(spoolRoot)
	if err != nil {
		return
	}
	for _, e := range entries {
		full := filepath.Join(spoolRoot, e.Name())
		if !e.IsDir() {
			if strings.HasSuffix(e.Name(), "-H") {
				fn(full)
			}
			continue
		}
		// #nosec G304 -- spoolRoot is operator-configured / hardcoded to cPanel default.
		files, err := os.ReadDir(full)
		if err != nil {
			continue
		}
		for _, f := range files {
			if strings.HasSuffix(f.Name(), "-H") {
				fn(filepath.Join(full, f.Name()))
			}
		}
	}
}

// runner abstracts exec.CommandContext so tests can inject a stub.
type runner interface {
	Run(ctx context.Context, bin string, args []string) (stderr string, err error)
}

type defaultRunner struct{}

var (
	defaultRunnerLookPath = exec.LookPath
	defaultRunnerCommand  = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		// #nosec G204 -- name is either the resolved systemd-run path or the
		// resolved Exim binary; args are fixed flags plus validated message IDs.
		cmd := exec.CommandContext(ctx, name, args...)
		// Only stderr is returned: the freeze audit log records this under
		// "stderr" and operators read it as the failure reason. --pipe connects
		// the transient unit's stderr to ours, so wrapping does not change what
		// is captured.
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err := systemdrun.RunCmd(cmd)
		return stderr.Bytes(), err
	}
)

func (defaultRunner) Run(ctx context.Context, bin string, args []string) (string, error) {
	opt := systemdrun.Options{Pipe: true}
	if deadline, ok := ctx.Deadline(); ok {
		opt.RuntimeMax = time.Until(deadline)
	}
	out, err := systemdrun.Run(ctx, defaultRunnerLookPath, defaultRunnerCommand, opt, bin, args...)
	return string(out), err
}

// auditEntry is the per-action record written by the auditor. K6 will add a
// JSONL serialiser; K5 only constructs the in-memory shape.
type auditEntry struct {
	Ts        time.Time
	MsgID     string
	ScriptKey string
	Path      string
	DryRun    bool
	Exit      int
	Stderr    string
	Action    string // "freeze" | "thaw" | "freeze_dry_run"
}

type auditor interface {
	Write(e auditEntry)
}

// relayFreezeInterval is how often scripts under freeze are looked at again.
const relayFreezeInterval = time.Second

// freezeHold names a script under freeze and the limit it went over.
type freezeHold struct {
	owner scriptOwner
	path  string
}

// autoFreezer holds the wiring needed to translate findings into exim -Mf
// invocations. Constructed once at daemon start; Apply is invoked per
// post-emit AutoResponse pass. Findings pause for a cooldown, so each script
// one named stays in holds and sweep freezes the rest of its mail.
//
// dryRunFn returns the EFFECTIVE dry-run state from the same config snapshot
// Apply uses for enablement and rate limits. The CLI's runtime override,
// bbolt override and csm.yaml fallback are resolved by the controller so
// `csm phprelay dry-run on|off|reset` changes freeze behaviour immediately.
//
//nolint:unused // wired in O2 by daemon controller
type autoFreezer struct {
	scripts   *perScriptWindow
	cfgFn     func() *config.Config // live config; see liveConfigFn
	spoolRoot string
	eximBin   string
	runner    runner
	auditor   auditor
	rateLim   *actionRateLimiter
	metrics   *phpRelayMetrics
	dryRunFn  func(*config.Config) bool

	mu    sync.Mutex // guards holds and keeps two freezes off one message
	holds map[freezeHold]alert.Finding

	lastScan time.Time // sweep only
}

// config returns the live config so a reload that disables auto-response or
// the freeze action stops the next Apply; cfg was a startup snapshot before.
func (a *autoFreezer) config() *config.Config { return a.cfgFn() }

//nolint:unused // wired in O2 by daemon controller
func newAutoFreezer(scripts *perScriptWindow, cfg *config.Config, spoolRoot, eximBin string, r runner, a auditor, m *phpRelayMetrics, dryRunFn func(*config.Config) bool) *autoFreezer {
	if r == nil {
		r = defaultRunner{}
	}
	rl := newActionRateLimiter(cfg.AutoResponse.PHPRelay.MaxActionsPerMinute)
	if cfg.AutoResponse.PHPRelay.MaxActionsPerMinute <= 0 {
		rl = newActionRateLimiter(60)
	}
	if dryRunFn == nil {
		// Defensive default: if no resolver wired, fall back to the safe
		// YAML-level dry-run state (PHPRelayDryRunEnabled defaults to TRUE).
		dryRunFn = func(liveCfg *config.Config) bool { return liveCfg.PHPRelayDryRunEnabled() }
	}
	return &autoFreezer{
		scripts: scripts, cfgFn: liveConfigFn(cfg), spoolRoot: spoolRoot, eximBin: eximBin,
		runner: r, auditor: a, rateLim: rl, metrics: m, dryRunFn: dryRunFn,
		holds: make(map[freezeHold]alert.Finding),
	}
}

// Apply iterates findings, snapshots each script's activeMsgs, optionally
// extends with a spool-scan fallback, and freezes via exim -Mf. Returns
// any new findings produced (Warning/Critical for action outcomes). Pure
// from the perspective of finding emission -- caller forwards them to the
// alert pipeline.
//
//nolint:unused // wired in O2 by daemon controller
func (a *autoFreezer) Apply(findings []alert.Finding) []alert.Finding {
	var emitted []alert.Finding
	cfg := a.config()
	if !cfg.AutoResponse.Enabled || !cfg.PHPRelayFreezeEnabled() {
		return nil
	}
	if a.eximBin == "" {
		return nil
	}
	dryRun := a.dryRunFn(cfg)
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, f := range findings {
		if f.Check != "email_php_relay_abuse" {
			continue
		}
		if !canActOnPath(f.Path) {
			emitted = append(emitted, alert.Finding{
				Severity:  alert.Warning,
				Check:     "email_php_relay_action_skipped",
				Path:      f.Path,
				Message:   fmt.Sprintf("AutoFreeze skipped: path %q has no scriptKey", f.Path),
				Timestamp: time.Now(),
			})
			continue
		}
		a.holds[freezeHold{scriptOwner{f.ScriptKey, f.CPUser}, f.Path}] = f
		s := a.scripts.getOrCreate(f.ScriptKey, f.CPUser)
		msgs, capped := s.activeMessages()
		var ids, refused []string
		for _, m := range msgs {
			if m.tried.IsZero() {
				ids = append(ids, m.id)
			} else {
				refused = append(refused, m.id)
			}
		}
		if capped || (len(msgs) == 0 && f.Path == "reputation") {
			if a.metrics != nil {
				if capped {
					a.metrics.SpoolScanFallbacks.With("capped").Inc()
				} else {
					a.metrics.SpoolScanFallbacks.With("reputation").Inc()
				}
			}
			extra := spoolScanMatchingScript(a.spoolRoot, f.ScriptKey, f.CPUser)
			ids = append(ids, slices.DeleteFunc(extra, s.isActive)...)
		}
		requested := len(ids) + len(refused)
		if requested == 0 {
			continue
		}
		if dryRun {
			for _, id := range append(ids, refused...) {
				a.auditor.Write(auditEntry{
					Ts: time.Now(), MsgID: id, ScriptKey: f.ScriptKey,
					Path: f.Path, DryRun: true, Action: "freeze_dry_run",
				})
			}
			emitted = append(emitted, alert.Finding{
				Severity:  alert.Warning,
				Check:     "email_php_relay_action_dry_run",
				Path:      f.Path,
				Message:   fmt.Sprintf("AutoFreeze dry-run: would freeze %d msgs from %s", requested, f.ScriptKey),
				ScriptKey: f.ScriptKey,
				Timestamp: time.Now(),
			})
			continue
		}
		// An alert repeats every cooldown. Mail Exim already refused to freeze
		// must not use up the rate each time.
		limit := cfg.AutoResponse.PHPRelay.MaxActionsPerMinute
		ids = ids[:a.rateLim.consumeUpToLimit(len(ids), limit)]
		for _, id := range refused {
			if !a.rateLim.consumeSpare(limit) {
				break
			}
			ids = append(ids, id)
		}
		if len(ids) < requested {
			emitted = append(emitted, alert.Finding{
				Severity:  alert.Warning,
				Check:     "email_php_relay_rate_limit_hit",
				Path:      f.Path,
				Message:   fmt.Sprintf("AutoFreeze rate limit deferred %d of %d freezes for %s", requested-len(ids), requested, f.ScriptKey),
				ScriptKey: f.ScriptKey,
				Timestamp: time.Now(),
			})
		}
		var failed []string
		for _, id := range ids {
			if !msgIDPattern.MatchString(id) {
				continue
			}
			if !a.freeze(context.Background(), s, id, f, time.Now()) {
				failed = append(failed, id)
			}
		}
		if len(failed) > 0 {
			emitted = append(emitted, alert.Finding{
				Severity:  alert.Critical,
				Check:     "email_php_relay_action_failed",
				Path:      f.Path,
				Message:   fmt.Sprintf("exim -Mf failed for %d msgs from %s", len(failed), f.ScriptKey),
				ScriptKey: f.ScriptKey,
				MsgIDs:    failed,
				Timestamp: time.Now(),
			})
		}
	}
	return emitted
}

// freeze runs exim -Mf on one message and records the outcome. A message that
// is frozen or gone leaves the active set; false means it is still there.
// Callers hold a.mu.
func (a *autoFreezer) freeze(ctx context.Context, s *scriptState, id string, f alert.Finding, now time.Time) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stderr, err := a.runner.Run(ctx, a.eximBin, []string{"-Mf", id})
	entry := auditEntry{
		Ts: time.Now(), MsgID: id, ScriptKey: f.ScriptKey,
		Path: f.Path, DryRun: false, Stderr: stderr, Action: "freeze",
	}
	gone := err != nil && freezeErrIsAlreadyGone(stderr)
	failed := err != nil && !gone
	if failed {
		entry.Exit = 1
	}
	a.auditor.Write(entry)
	if failed {
		s.markTried(id, now)
	} else {
		s.removeActive(id)
	}
	if a.metrics != nil {
		switch {
		case gone:
			a.metrics.ActionGone.Inc()
		case failed:
			a.metrics.Actions.With("freeze", "fail").Inc()
		default:
			a.metrics.Actions.With("freeze", "ok").Inc()
		}
	}
	return !failed
}

// run sweeps until ctx is cancelled. exempt reports a script the operator
// ignores or whose finding a suppression rule covers.
func (a *autoFreezer) run(ctx context.Context, eng *evaluator, exempt func(alert.Finding) bool) {
	ticker := time.NewTicker(relayFreezeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.sweep(ctx, eng, exempt, time.Now())
		}
	}
}

// sweep freezes the queued mail of every held script that is over its limit
// now, within the configured rate and without a new finding. A hold ends once
// the script is below the limit and its cooldown is over: until then a new
// crossing raises no finding, so only the hold can answer it. For fanout only
// the account's own scripts count, or another account could keep its mail
// frozen by naming one of its visitors.
func (a *autoFreezer) sweep(ctx context.Context, eng *evaluator, exempt func(alert.Finding) bool, now time.Time) {
	a.mu.Lock()
	holds := maps.Clone(a.holds)
	a.mu.Unlock()
	if len(holds) == 0 {
		return
	}
	cfg := a.config()
	limit := cfg.AutoResponse.PHPRelay.MaxActionsPerMinute
	act := cfg.AutoResponse.Enabled && cfg.PHPRelayFreezeEnabled() && a.eximBin != "" &&
		!a.dryRunFn(cfg) && a.rateLim.available(limit) > 0

	pending := make(map[string]heldMsg) // by ID: a script can be held for several limits
	evicted := make(map[scriptOwner]*scriptState)
	for h, f := range holds {
		if exempt(f) {
			a.release(h, f)
			continue
		}
		s := a.scripts.getOrCreate(h.owner.script, h.owner.user)
		known := make(map[string]bool)
		over := func(ip string) bool {
			if h.path != "fanout" {
				ip = "" // the limit is the script's, whoever the client is
			}
			v, ok := known[ip]
			if !ok {
				_, _, v = eng.relayLimit(cfg, s, h.path, ip, h.owner.user, now)
				known[ip] = v
			}
			return v
		}
		msgs, capped := s.activeMessages()
		// A client over the fanout limit must not freeze the mail other
		// visitors send through the same script.
		msgs = slices.DeleteFunc(msgs, func(m activeMsg) bool { return !over(m.sourceIP) })
		if len(msgs) == 0 && !over(f.SourceIP) {
			if now.Sub(f.Timestamp) >= phpRelayPathCooldown {
				a.release(h, f)
			}
			continue
		}
		if !act {
			continue
		}
		if capped && !slices.ContainsFunc(msgs, func(m activeMsg) bool { return m.tried.IsZero() }) {
			evicted[h.owner] = s
		}
		for _, m := range msgs {
			// Mail Exim is delivering right now cannot be frozen. Trying it
			// again at once would use up the rate.
			if m.tried.IsZero() || now.Sub(m.tried) >= time.Minute {
				pending[m.id] = heldMsg{m, h.owner, s, f}
			}
		}
	}

	if len(evicted) > 0 && now.Sub(a.lastScan) >= time.Minute {
		a.lastScan = now
		a.reloadEvicted(evicted)
	}

	// Stop after an interval: limits and settings may change.
	started := time.Now()
	for _, m := range freezeOrder(slices.Collect(maps.Values(pending))) {
		if ctx.Err() != nil || time.Since(started) >= relayFreezeInterval || !a.freezeHeld(ctx, m, limit, now) {
			return
		}
	}
}

// heldMsg is queued mail of a script under freeze.
type heldMsg struct {
	activeMsg
	owner scriptOwner
	s     *scriptState
	f     alert.Finding
}

// freezeOrder puts mail not tried yet before every retry, newest first, so
// mail that cannot be frozen or delivered does not use up the rate. In both
// parts accounts take turns, and so do the scripts of one account: any local
// user can put as many script names in the header as they like.
func freezeOrder(msgs []heldMsg) []heldMsg {
	slices.SortFunc(msgs, func(x, y heldMsg) int {
		return cmp.Or(x.tried.Compare(y.tried), y.at.Compare(x.at))
	})
	retries := slices.IndexFunc(msgs, func(m heldMsg) bool { return !m.tried.IsZero() })
	if retries < 0 {
		retries = len(msgs)
	}
	turns := func(msgs []heldMsg) []heldMsg {
		msgs = takeTurns(msgs, func(m heldMsg) scriptOwner { return m.owner })
		return takeTurns(msgs, func(m heldMsg) scriptOwner { return scriptOwner{user: m.owner.user} })
	}
	return append(turns(msgs[:retries]), turns(msgs[retries:])...)
}

// takeTurns returns the first message of every group, then every second one,
// and so on, keeping the order inside a group.
func takeTurns(msgs []heldMsg, group func(heldMsg) scriptOwner) []heldMsg {
	taken := make(map[scriptOwner]int)
	var turns [][]heldMsg
	for _, m := range msgs {
		n := taken[group(m)]
		taken[group(m)]++
		if n == len(turns) {
			turns = append(turns, nil)
		}
		turns[n] = append(turns[n], m)
	}
	return slices.Concat(turns...)
}

// release ends a hold unless a newer finding renewed it.
func (a *autoFreezer) release(h freezeHold, f alert.Finding) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.holds[h].Timestamp.Equal(f.Timestamp) {
		delete(a.holds, h)
	}
}

// freezeHeld freezes one message of a held script. It returns false once the
// rate is used up. Failures reach the audit log and the metrics only: the
// finding that started the freeze already reported the script.
func (a *autoFreezer) freezeHeld(ctx context.Context, m heldMsg, limit int, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !m.s.isActive(m.id) {
		return true
	}
	if !a.freezable(m.id) {
		m.s.removeActive(m.id)
		return true
	}
	if m.tried.IsZero() && a.rateLim.consumeUpToLimit(1, limit) == 0 ||
		!m.tried.IsZero() && !a.rateLim.consumeSpare(limit) {
		return false
	}
	a.freeze(ctx, m.s, m.id, m.f, now)
	return true
}

// freezable reports a message that is still in the queue, not frozen, and not
// thawed by an administrator. One that cannot be read counts as freezable.
func (a *autoFreezer) freezable(id string) bool {
	if !msgIDPattern.MatchString(id) {
		return false
	}
	// Exim names a split spool directory after the sixth character.
	for _, dir := range []string{"", id[5:6]} {
		h, err := emailspool.ParseHeaders(filepath.Join(a.spoolRoot, dir, id+"-H"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		return err != nil || !h.Frozen && !h.ManualThaw
	}
	return false
}

// reloadEvicted reads back queued messages the active sets had no room for.
func (a *autoFreezer) reloadEvicted(scripts map[scriptOwner]*scriptState) {
	for _, s := range scripts {
		s.clearCapped()
	}
	if a.metrics != nil {
		a.metrics.SpoolScanFallbacks.With("capped").Inc()
	}
	scanFreezable(a.spoolRoot, func(owner scriptOwner, m activeMsg) {
		if s := scripts[owner]; s != nil {
			s.recordActive(m.id, m.at, m.sourceIP)
		}
	})
}

// canActOnPath reports whether AutoFreeze can act on a finding's Path.
// volume_account fires per-cpuser without scriptKey; baseline / reputation /
// header / volume / fanout all carry scriptKey.
//
//nolint:unused // wired in O2 by daemon controller
func canActOnPath(p string) bool {
	switch p {
	case "header", "volume", "fanout", "baseline", "reputation":
		return true
	}
	return false
}

type structuredAuditor struct {
	mu sync.Mutex
	w  io.Writer
}

func newStructuredAuditor(w io.Writer) *structuredAuditor { return &structuredAuditor{w: w} }

func (a *structuredAuditor) Write(e auditEntry) {
	payload := struct {
		Ts        time.Time `json:"ts"`
		MsgID     string    `json:"msg_id"`
		ScriptKey string    `json:"script_key"`
		Path      string    `json:"path"`
		Action    string    `json:"action"`
		DryRun    bool      `json:"dry_run"`
		Exit      int       `json:"exit"`
		Stderr    string    `json:"stderr,omitempty"`
	}{
		Ts: e.Ts.UTC(), MsgID: e.MsgID, ScriptKey: e.ScriptKey,
		Path: e.Path, Action: e.Action, DryRun: e.DryRun,
		Exit: e.Exit, Stderr: e.Stderr,
	}
	line, err := json.Marshal(payload)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, _ = a.w.Write(append(line, '\n'))
}
