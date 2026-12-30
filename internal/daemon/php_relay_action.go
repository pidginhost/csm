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
			fn(scriptOwner{script: script, user: h.EnvelopeUser}, activeMsg{id: id, at: h.ReceivedAt, sourceIP: sourceIP})
		}
	})
}

// spoolScanMatchingScript returns the messages user's script k has
// in the queue. Used when activeMsgs was capped or when a late reputation
// finding has no in-memory activeMsgs left.
func spoolScanMatchingScript(spoolRoot string, k scriptKey, user string) []activeMsg {
	var out []activeMsg
	scanFreezable(spoolRoot, func(owner scriptOwner, m activeMsg) {
		if owner == (scriptOwner{script: k, user: user}) {
			out = append(out, m)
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

type relayExemptions func() (func(alert.Finding) bool, error)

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
	ignores   *ignoreList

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
func (a *autoFreezer) Apply(exemptions relayExemptions, findings []alert.Finding) []alert.Finding {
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
	type batch struct {
		f                   alert.Finding
		requested, deferred int
		failed              []string
	}
	batches := make(map[scriptOwner]*batch)
	var pending []heldMsg
	for _, f := range findings {
		if f.Check != "email_php_relay_abuse" || f.RelayFromNetwork {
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
		owner := a.hold(f)
		// Different limits can name the same queue in one dispatch.
		if b := batches[owner]; b != nil {
			// A repeated finding renewed this hold while the pending
			// messages still point at the first one.
			if b.f.Path == f.Path && f.Timestamp.After(b.f.Timestamp) {
				b.f = f
			}
			continue
		}
		batches[owner] = &batch{f: f}
		s := a.scripts.window(owner)
		msgs, capped := s.activeMessages()
		if capped || (len(msgs) == 0 && f.Path == "reputation") {
			if a.metrics != nil {
				if capped {
					a.metrics.SpoolScanFallbacks.With("capped").Inc()
				} else {
					a.metrics.SpoolScanFallbacks.With("reputation").Inc()
				}
			}
			extra := spoolScanMatchingScript(a.spoolRoot, f.ScriptKey, f.CPUser)
			for _, m := range extra {
				if !s.isActive(m.id) {
					msgs = append(msgs, m)
				}
			}
		}
		for _, m := range msgs {
			pending = append(pending, heldMsg{m, owner, s, &batches[owner].f})
		}
	}
	limit := cfg.AutoResponse.PHPRelay.MaxActionsPerMinute
	// Slow commands can cross a refill while dispatch holds the lock.
	// Leave that next batch to the sweep.
	budget := 0
	if !dryRun && len(pending) > 0 {
		budget = a.rateLim.available(limit)
	}
	for _, m := range freezeOrder(pending) {
		b := batches[m.owner]
		if dryRun {
			b.requested++
			a.auditor.Write(auditEntry{
				Ts: time.Now(), MsgID: m.id, ScriptKey: m.f.ScriptKey,
				Path: m.f.Path, DryRun: true, Action: "freeze_dry_run",
			})
			continue
		}
		if !msgIDPattern.MatchString(m.id) {
			continue
		}
		now := a.rateLim.now()
		if !m.tried.IsZero() && now.Sub(m.tried) < time.Minute {
			continue
		}
		if budget == 0 {
			b.requested++
			b.deferred++
			continue
		}
		// A thaw between acceptance and dispatch supersedes the original
		// snapshot. Exim itself refuses a missing or already frozen message.
		h, err := a.queuedHeaders(m.id)
		if err == nil && (h.ManualThaw || h.FromNetwork) {
			m.s.removeActive(m.id)
			continue
		}
		allowed, err := a.checkHold(m, exemptions)
		if err != nil {
			break
		}
		if !allowed {
			continue
		}
		b.requested++
		if !a.takeAction(m.activeMsg, limit) {
			b.deferred++
			continue
		}
		budget--
		if !a.freeze(context.Background(), m, now) {
			b.failed = append(b.failed, m.id)
		}
	}
	for _, b := range batches {
		f, requested, failed := b.f, b.requested, b.failed
		if requested == 0 {
			continue
		}
		if dryRun {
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
		if b.deferred > 0 {
			emitted = append(emitted, alert.Finding{
				Severity:  alert.Warning,
				Check:     "email_php_relay_rate_limit_hit",
				Path:      f.Path,
				Message:   fmt.Sprintf("AutoFreeze rate limit deferred %d of %d freezes for %s", b.deferred, requested, f.ScriptKey),
				ScriptKey: f.ScriptKey,
				Timestamp: time.Now(),
			})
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

// hold keeps a script under the sweep until it is below its limit.
func (a *autoFreezer) hold(f alert.Finding) scriptOwner {
	owner := scriptOwner{script: f.ScriptKey, user: f.CPUser}
	h := freezeHold{owner, f.Path}
	// Dispatch can renew the hold before shutdown replay reaches it.
	if !a.holds[h].Timestamp.After(f.Timestamp) {
		a.holds[h] = f
	}
	return owner
}

// holdForLater leaves the decision to the sweep, which reads the suppression
// rules again. No other finding follows while the script stays over its limit.
func (a *autoFreezer) holdForLater(findings []alert.Finding) {
	if cfg := a.config(); !cfg.AutoResponse.Enabled || !cfg.PHPRelayFreezeEnabled() || a.eximBin == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, f := range findings {
		if f.Check == "email_php_relay_abuse" && !f.RelayFromNetwork && canActOnPath(f.Path) {
			a.hold(f)
		}
	}
}

// freeze runs exim -Mf on one message and records the outcome. A message that
// is frozen or gone leaves the active set; false means it is still there.
// Exim refuses a settled message and explains why on stdout only, so the queue
// file decides. Callers hold a.mu.
func (a *autoFreezer) freeze(ctx context.Context, m heldMsg, now time.Time) bool {
	s, id, f := m.s, m.id, m.f
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stderr, err := a.runner.Run(ctx, a.eximBin, []string{"-Mf", id})
	entry := auditEntry{
		Ts: time.Now(), MsgID: id, ScriptKey: f.ScriptKey,
		Path: f.Path, DryRun: false, Stderr: stderr, Action: "freeze",
	}
	failed := err != nil && a.freezable(id)
	gone := err != nil && !failed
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

// run sweeps until ctx is cancelled. exemptions reports the scripts the
// operator ignores or whose finding a suppression rule covers.
func (a *autoFreezer) run(ctx context.Context, eng *evaluator, exemptions relayExemptions, onReadError func(error)) {
	ticker := time.NewTicker(relayFreezeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// A full alert queue may need the dispatcher to finish its
			// own freeze. Report only after releasing the freezer lock.
			if err := a.sweep(ctx, eng, exemptions, time.Now()); err != nil {
				onReadError(err)
			}
		}
	}
}

// sweep freezes the queued mail of every held script that is over its limit
// now, within the configured rate and without a new finding. A hold ends once
// the script is below the limit and its cooldown is over: until then a new
// crossing raises no finding, so only the hold can answer it. For fanout only
// the account's own scripts count, or another account could keep its mail
// frozen by naming one of its visitors.
func (a *autoFreezer) sweep(ctx context.Context, eng *evaluator, exemptions relayExemptions, now time.Time) error {
	a.mu.Lock()
	holds := maps.Clone(a.holds)
	a.mu.Unlock()
	if len(holds) == 0 {
		return nil
	}
	// Read after taking the snapshot. A hold added while we read needs
	// the next pass's rules. An unreadable set must never release a hold.
	exempt, err := exemptions()
	if err != nil {
		return err
	}
	cfg := a.config()
	limit := cfg.AutoResponse.PHPRelay.MaxActionsPerMinute
	act := cfg.AutoResponse.Enabled && cfg.PHPRelayFreezeEnabled() && a.eximBin != "" &&
		!a.dryRunFn(cfg) && a.rateLim.available(limit) > 0

	pending := make(map[string]heldMsg) // by ID: a script can be held for several limits
	evicted := make(map[scriptOwner]*queueRefill)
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
				// A refill can visit more clients than the active set holds.
				if len(known) < s.maxActiveMsgs {
					known[ip] = v
				}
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
		if capped && now.Sub(a.lastScan) >= time.Minute {
			if evicted[h.owner] == nil {
				evicted[h.owner] = &queueRefill{s: s}
			}
			evicted[h.owner].limits = append(evicted[h.owner].limits, over)
		}
		for _, m := range msgs {
			// Mail Exim is delivering right now cannot be frozen. Trying it
			// again at once would use up the rate.
			if m.tried.IsZero() || now.Sub(m.tried) >= time.Minute {
				pending[m.id] = heldMsg{m, h.owner, s, &f}
			}
		}
	}

	// Any hold with fresh work takes priority over a refill.
	if len(evicted) > 0 {
		for _, m := range pending {
			if m.tried.IsZero() {
				delete(evicted, m.owner)
			}
		}
	}
	if len(evicted) > 0 {
		a.lastScan = now
		a.reloadEvicted(evicted)
	}

	// Stop after an interval: limits and settings may change.
	started := time.Now()
	for _, m := range freezeOrder(slices.Collect(maps.Values(pending))) {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		if time.Since(started) >= relayFreezeInterval {
			break
		}
		more, readErr := a.freezeHeld(ctx, m, limit, now, exemptions)
		if readErr != nil || !more {
			return readErr
		}
	}
	return nil
}

// heldMsg is queued mail of a script under freeze.
type heldMsg struct {
	activeMsg
	owner scriptOwner
	s     *scriptState
	f     *alert.Finding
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

// A spool read or another command can take seconds. Check again before
// spending a freeze on this message. Callers hold a.mu.
func (a *autoFreezer) checkHold(m heldMsg, exemptions relayExemptions) (bool, error) {
	h := freezeHold{m.owner, m.f.Path}
	if current, ok := a.holds[h]; !ok || !current.Timestamp.Equal(m.f.Timestamp) {
		return false, nil
	}
	exempt, err := exemptions()
	if err != nil {
		return false, err
	}
	// Each queued message is tried once even when several limits fired.
	// No matching hold should revive when the exemption ends.
	ignored := a.ignores != nil && a.ignores.Covers(m.f.ScriptKey)
	for _, path := range relayFreezePaths {
		limit := freezeHold{m.owner, path}
		if f, ok := a.holds[limit]; ok && (ignored || exempt(f)) {
			delete(a.holds, limit)
		}
	}
	_, held := a.holds[h]
	return held, nil
}

// freezeHeld freezes one message of a held script. It returns false on a
// rule read error or an exhausted budget. Failures reach the audit log and
// the metrics only. The original finding already reported the script.
func (a *autoFreezer) freezeHeld(ctx context.Context, m heldMsg, limit int, now time.Time, exemptions relayExemptions) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !m.s.sameAttempt(m.activeMsg) {
		return true, nil
	}
	if !a.freezable(m.id) {
		m.s.removeActive(m.id)
		return true, nil
	}
	if allowed, err := a.checkHold(m, exemptions); !allowed {
		return err == nil, err
	}
	if !a.takeAction(m.activeMsg, limit) {
		return false, nil
	}
	a.freeze(ctx, m, now)
	return true, nil
}

func (a *autoFreezer) takeAction(m activeMsg, limit int) bool {
	if !m.tried.IsZero() {
		return a.rateLim.consumeSpare(limit)
	}
	return a.rateLim.consumeUpToLimit(1, limit) == 1
}

// freezable reports a message that is still in the queue, not frozen, and not
// thawed by an administrator. One that cannot be read counts as freezable.
func (a *autoFreezer) freezable(id string) bool {
	if !msgIDPattern.MatchString(id) {
		return false
	}
	h, err := a.queuedHeaders(id)
	if err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	}
	return !h.Frozen && !h.ManualThaw && !h.FromNetwork
}

func (a *autoFreezer) queuedHeaders(id string) (emailspool.Headers, error) {
	// Exim names a split spool directory after the sixth character.
	for _, dir := range []string{"", id[5:6]} {
		h, err := emailspool.ParseHeaders(filepath.Join(a.spoolRoot, dir, id+"-H"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		return h, err
	}
	return emailspool.Headers{}, fs.ErrNotExist
}

// A full set of refusals or mail from other visitors can be newer than
// every message we need. Select the newest eligible mail outside that set.
type queueRefill struct {
	s      *scriptState
	limits []func(string) bool
	prior  map[string]activeMsg
	next   *scriptState
}

func (a *autoFreezer) reloadEvicted(scripts map[scriptOwner]*queueRefill) {
	for _, r := range scripts {
		r.s.mu.Lock()
		r.prior = maps.Clone(r.s.activeMsgs)
		r.s.activeMsgsCapped = false
		r.s.mu.Unlock()
		r.next = newScriptState()
		r.next.maxActiveMsgs = r.s.maxActiveMsgs
	}
	if a.metrics != nil {
		a.metrics.SpoolScanFallbacks.With("capped").Inc()
	}
	scanFreezable(a.spoolRoot, func(owner scriptOwner, m activeMsg) {
		r := scripts[owner]
		if r == nil {
			return
		}
		if _, known := r.prior[m.id]; known {
			return
		}
		if slices.ContainsFunc(r.limits, func(over func(string) bool) bool { return over(m.sourceIP) }) {
			r.next.recordActive(m.id, m.at, m.sourceIP)
		} else {
			r.next.activeMsgsCapped = true
		}
	})
	for _, r := range scripts {
		r.install()
	}
}

func (r *queueRefill) install() {
	s := r.s
	s.mu.Lock()
	defer s.mu.Unlock()
	// Preserve arrivals and attempts made during the scan.
	for id := range s.activeMsgs {
		delete(r.next.activeMsgs, id)
	}
	if len(s.activeMsgs)+len(r.next.activeMsgs) > s.maxActiveMsgs || r.next.activeMsgsCapped {
		s.activeMsgsCapped = true
	}
	for id, before := range r.prior {
		if len(s.activeMsgs)+len(r.next.activeMsgs) <= s.maxActiveMsgs {
			break
		}
		if s.activeMsgs[id] == before {
			delete(s.activeMsgs, id)
		}
	}
	for id, m := range r.next.activeMsgs {
		if len(s.activeMsgs) == s.maxActiveMsgs {
			break
		}
		s.activeMsgs[id] = m
	}
}

// volume_account fires per account without a script key.
var relayFreezePaths = [...]string{"header", "volume", "fanout", "baseline", "reputation"}

func canActOnPath(p string) bool {
	return slices.Contains(relayFreezePaths[:], p)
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
