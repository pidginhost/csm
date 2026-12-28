package yaraworker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/queuehealth"
	"github.com/pidginhost/csm/internal/workerproc"
	"github.com/pidginhost/csm/internal/yara"
	"github.com/pidginhost/csm/internal/yaraipc"
)

// BackendConfig describes the daemon side of out-of-process YARA.
type BackendConfig struct {
	// ScanLaunch starts the scan worker and CompileLaunch a compile worker.
	// The daemon passes locked-down unit launchers.
	ScanLaunch, CompileLaunch workerproc.Launcher
	RulesDir                  string
	DisabledRules             []string
	// ScanTimeout bounds one scan, LoadTimeout a fresh worker loading the
	// compiled rules, CompileTimeout one compile.
	ScanTimeout, LoadTimeout, CompileTimeout time.Duration
	// OnFailure is told of every counted scan worker failure, and OnJob of
	// every scan worker request outcome. Both run under the worker
	// supervisor's lock and must not block.
	OnFailure func(reason string, err error)
	OnJob     func(outcome string, memory uint64)
	Log       func(string, ...any)
	// WarmAfterReload starts a scan worker in the background after every
	// successful reload, so the rules load off the scan path.
	WarmAfterReload bool
}

// Backend is the YARA backend the daemon installs with yara.SetActive. It
// reads rule text, has a short-lived compile worker compile it, keeps the
// compiled rules in a sealed memfd, and loads them into each scan worker it
// starts: a worker restart reloads, it never recompiles. Every scan reaches
// the worker as a descriptor, and a scan that did not run is an error.
type Backend struct {
	cfg  BackendConfig
	proc *workerproc.Supervisor
	ctx  context.Context
	stop context.CancelFunc

	// compileGate runs one compile at a time: each can need a gigabyte.
	// Waiting reloads must be able to cancel without stopping its owner.
	compileGate *semaphore.Weighted

	mu         sync.Mutex
	rules      *compiledRules
	compileErr string
	stopped    bool
	// gen numbers rule sets. A worker loaded with an older one retires.
	gen atomic.Uint64
	// strikes remembers, by SHA-256, content that made the scan worker fail
	// under the current rules.
	strikes atomic.Pointer[workerproc.Strikes]
	// loadedStrikes follows the rules actually loaded by launch, even when
	// a reload lands during admission. Only the supervisor's lock protects it.
	loadedStrikes *workerproc.Strikes
	// loadedShipped names the shipped rules of the set launch loaded, under
	// the same lock. The worker is never asked: it sees one merged rule set,
	// and an older or newer worker must not change which match may act.
	loadedShipped map[string]bool

	scanErrs scanErrLog
}

// compiledRules is one compiled rule set, held by the daemon.
type compiledRules struct {
	file  *os.File
	count int
	gen   uint64
	// shipped names the rules that came from this build's own rule file.
	shipped map[string]bool
}

// NewBackend validates cfg. It compiles nothing and starts no worker.
func NewBackend(cfg BackendConfig) (*Backend, error) {
	if cfg.ScanLaunch == nil || cfg.CompileLaunch == nil {
		return nil, errors.New("yaraworker: scan and compile launchers are required")
	}
	if cfg.ScanTimeout <= 0 || cfg.LoadTimeout <= 0 || cfg.CompileTimeout <= 0 {
		return nil, errors.New("yaraworker: timeouts must be positive")
	}
	// Scans fail closed until a reload compiles the rules or finds none to
	// compile; a reload that ends any other way leaves this in place.
	b := &Backend{cfg: cfg, compileGate: semaphore.NewWeighted(1), compileErr: "no YARA rules compiled yet"}
	proc, err := workerproc.New(workerproc.Config{
		Name:    "yara worker",
		Launch:  b.launch,
		Timeout: cfg.ScanTimeout,
		// MaxFDs 0: a scan reply carrying a descriptor is a protocol failure.
		Limits:    workerproc.Limits{MaxFrameBytes: yaraipc.MaxFrameBytes},
		Log:       cfg.Log,
		OnFailure: cfg.OnFailure,
		OnJob:     cfg.OnJob,
		// A file that kills the worker must not switch YARA off for every
		// other file on the host: only a failed start counts toward the
		// breaker, so hostile content costs one restart per scan.
		BreakOnSpawnOnly: true,
	})
	if err != nil {
		return nil, err
	}
	b.proc = proc
	b.ctx, b.stop = context.WithCancel(context.Background())
	b.strikes.Store(workerproc.NewStrikes())
	return b, nil
}

// Reload compiles the rules directory in a compile worker and, on success,
// makes the result the rules every later scan uses. On failure the current
// rules stay; with none loaded the failure becomes CompileError and scans
// fail closed. An error that workerproc.FailureReason classifies came from
// the compile worker, not the rules.
func (b *Backend) Reload() error {
	return b.ReloadContext(context.Background())
}

// ReloadContext lets startup retries cancel a compile as soon as shutdown
// begins, before the daemon finishes draining its other workers.
func (b *Backend) ReloadContext(ctx context.Context) error {
	if err := b.compileGate.Acquire(ctx, 1); err != nil {
		return err
	}
	defer b.compileGate.Release(1)
	if b.isStopped() {
		return workerproc.ErrStopped
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	sources, disabled, err := yara.ReadSources(b.cfg.RulesDir, b.cfg.DisabledRules)
	if err != nil {
		return b.failReload(err)
	}
	if len(sources) > yaraipc.MaxSources {
		return b.failReload(fmt.Errorf("%d YARA rule files in %s, more than the %d one compile accepts; merge rule files or set signatures.yara_worker_enabled: false", len(sources), b.cfg.RulesDir, yaraipc.MaxSources))
	}
	if len(sources) == 0 {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.stopped {
			return workerproc.ErrStopped
		}
		if b.rules != nil {
			return fmt.Errorf("no YARA rule files found in %s", b.cfg.RulesDir)
		}
		b.compileErr = ""
		return nil
	}
	f, count, err := b.compile(ctx, sources, true)
	if err == nil && count == 0 && disabled == 0 {
		_ = f.Close()
		err = fmt.Errorf("no YARA rules compiled from %s", b.cfg.RulesDir)
	}
	if err != nil {
		return b.failReload(err)
	}

	shipped := yara.ShippedRuleNames(sources)
	b.mu.Lock()
	if b.stopped || ctx.Err() != nil {
		b.mu.Unlock()
		_ = f.Close()
		if err := ctx.Err(); err != nil {
			return err
		}
		return workerproc.ErrStopped
	}
	old := b.rules
	b.rules = &compiledRules{file: f, count: count, gen: b.gen.Add(1), shipped: shipped}
	b.compileErr = ""
	// The new rules get a new chance at content that failed the old ones.
	b.strikes.Store(workerproc.NewStrikes())
	// RuleCount and scan admission must never observe the new rules
	// while a verdict from the old worker still looks current.
	yara.InvalidateCaches()
	b.mu.Unlock()
	if old != nil {
		_ = old.file.Close()
	}
	if note := yara.ShippedRulesNote(shipped); note != "" {
		b.logf("yara: %s", note)
	}
	if b.cfg.WarmAfterReload && count > 0 {
		// A failed warm-up is reported through OnFailure like any request.
		obs.Go("yara-worker-warm", func() { _ = b.Warm() })
	}
	return nil
}

func (b *Backend) failReload(err error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopped {
		return workerproc.ErrStopped
	}
	if b.rules == nil {
		b.compileErr = err.Error()
	}
	return err
}

// TestCompile compiles source alone, without touching the scanning rules,
// so a downloaded rule file can be checked before it is installed.
func (b *Backend) TestCompile(source string) error {
	if err := b.compileGate.Acquire(b.ctx, 1); err != nil {
		return workerproc.ErrStopped
	}
	defer b.compileGate.Release(1)
	if b.isStopped() {
		return workerproc.ErrStopped
	}
	_, count, err := b.compile(context.Background(), []yara.Source{{Name: "source", Text: []byte(source)}}, false)
	if err != nil {
		return err
	}
	if count == 0 {
		return errors.New("no rules compiled from source")
	}
	return nil
}

// copySealedMemfd is a seam for tests that count rule copies.
var copySealedMemfd = yaraipc.CopySealedMemfd

// compile runs one compile worker over sources and returns the rule count.
// With keep it also returns the compiled rules copied into a memfd this
// process owns and sealed.
func (b *Backend) compile(ctx context.Context, sources []yara.Source, keep bool) (*os.File, int, error) {
	if b.isStopped() {
		return nil, 0, workerproc.ErrStopped
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(b.ctx, cancel)
	defer func() { stop(); cancel() }()
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	var args yaraipc.CompileArgs
	var text bytes.Buffer
	for _, src := range sources {
		args.Sources = append(args.Sources, yaraipc.SourceSpan{Name: src.Name, Size: int64(len(src.Text))})
		text.Write(src.Text)
	}
	input, err := yaraipc.SealedMemfd("csm-yara-sources", text.Bytes())
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = input.Close() }()
	payload, err := json.Marshal(args)
	if err != nil {
		return nil, 0, err
	}
	sup, err := workerproc.New(workerproc.Config{
		Name:    "yara compile worker",
		Launch:  b.cfg.CompileLaunch,
		Timeout: b.cfg.CompileTimeout,
		Limits:  workerproc.Limits{MaxFrameBytes: yaraipc.MaxFrameBytes, MaxFDs: 1},
		Log:     b.cfg.Log,
	})
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = sup.Stop() }()

	var res struct {
		RuleCount    *int   `json:"rule_count"`
		CompileError string `json:"compile_error,omitempty"`
	}
	var size int64
	_, fds, err := sup.Call(ctx, workerproc.Frame{Op: yaraipc.OpCompile, Payload: payload}, []*os.File{input},
		func(reply workerproc.Frame, fds []*os.File) (bool, error) {
			if decodeErr := decodeArgs(reply.Payload, &res); decodeErr != nil {
				return false, fmt.Errorf("compile reply: %w", decodeErr)
			}
			if res.RuleCount == nil || *res.RuleCount < 0 {
				return false, errors.New("compile reply: missing or invalid rule count")
			}
			if res.CompileError != "" {
				if len(fds) != 0 || *res.RuleCount != 0 {
					return false, errors.New("compile reply: a failed compile returned rules")
				}
				return false, nil
			}
			if len(fds) != 1 {
				return false, fmt.Errorf("compile reply: %d descriptors, want 1", len(fds))
			}
			st, statErr := fds[0].Stat()
			if statErr != nil {
				return false, fmt.Errorf("compile reply: %w", statErr)
			}
			if !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > yaraipc.MaxSerializedRules {
				return false, fmt.Errorf("compile reply: compiled rules of %d bytes, want 1 to %d", st.Size(), yaraipc.MaxSerializedRules)
			}
			size = st.Size()
			return false, nil
		})
	if err != nil {
		return nil, 0, compileFailure(err)
	}
	if res.CompileError != "" {
		return nil, 0, errors.New(res.CompileError)
	}
	defer func() { _ = fds[0].Close() }()
	if !keep {
		return nil, *res.RuleCount, nil
	}
	kept, err := copySealedMemfd("csm-yara-rules", fds[0], size)
	if err != nil {
		return nil, 0, err
	}
	return kept, *res.RuleCount, nil
}

// compileFailure says why a compile worker failed. Running out of memory
// under the compile worker's fixed cap comes from the rule set, so it is
// returned as a plain error that callers treat like broken rules, not as a
// worker outage to retry. Other failures keep their classification and name
// their reason.
func compileFailure(err error) error {
	switch reason := workerproc.FailureReason(err); reason {
	case "":
		return err
	case workerproc.ReasonOOM:
		return fmt.Errorf("the YARA rule set needs more memory than the compile worker may use (%v); trim the rules or set signatures.yara_worker_enabled: false", err)
	default:
		return fmt.Errorf("%w (%s)", err, reason)
	}
}

// launch starts a scan worker and loads the current rules into it before the
// supervisor may send it a scan.
func (b *Backend) launch(ctx context.Context) (workerproc.Process, error) {
	b.mu.Lock()
	rules := b.rules
	strikes := b.strikes.Load()
	var ro *os.File
	var err error
	if rules != nil {
		// Under the lock: a reload closes the file it replaces.
		ro, err = yaraipc.ReopenReadOnly(rules.file)
	}
	b.mu.Unlock()
	if rules == nil {
		return nil, errors.New("no compiled YARA rules")
	}
	if err != nil {
		return nil, fmt.Errorf("compiled YARA rules: %w", err)
	}
	defer func() { _ = ro.Close() }()

	p, err := b.cfg.ScanLaunch(ctx)
	if err != nil {
		return nil, err
	}
	if err := b.loadRules(ctx, p, ro, rules.count); err != nil {
		// Asked before the kill: the unit's cgroup holds the evidence.
		if r, ok := p.(interface{ OOMKilled() bool }); ok && r.OOMKilled() {
			err = fmt.Errorf("%w (out of memory)", err)
		}
		_ = p.Kill()
		_ = p.Conn().Close()
		return nil, err
	}
	b.loadedStrikes = strikes
	b.loadedShipped = rules.shipped
	return &rulesProcess{Process: p, gen: rules.gen, current: &b.gen}, nil
}

func (b *Backend) loadRules(ctx context.Context, p workerproc.Process, rules *os.File, count int) (retErr error) {
	conn := p.Conn()
	deadline := time.Now().Add(b.cfg.LoadTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("load rules: %w", err)
	}
	var canceled sync.WaitGroup
	canceled.Add(1)
	stop := context.AfterFunc(ctx, func() {
		defer canceled.Done()
		_ = conn.SetDeadline(time.Now())
	})
	defer func() {
		// A cancellation callback already running must finish before the
		// deadline is cleared, or it could poison the first scan.
		if !stop() {
			canceled.Wait()
		}
		_ = conn.SetDeadline(time.Time{})
		if ctxErr := ctx.Err(); ctxErr != nil {
			retErr = ctxErr
		}
	}()
	if err := workerproc.SendFrame(conn, workerproc.Frame{Op: yaraipc.OpLoad}, []*os.File{rules}, yaraipc.MaxFrameBytes); err != nil {
		return fmt.Errorf("load rules: %w", err)
	}
	// MaxFDs 0: ReceiveFrame closes and refuses any descriptor.
	reply, _, err := workerproc.ReceiveFrame(conn, workerproc.Limits{MaxFrameBytes: yaraipc.MaxFrameBytes})
	if err != nil {
		return fmt.Errorf("load rules: %w", err)
	}
	if reply.Error != "" || reply.Op != "" {
		return fmt.Errorf("load rules: worker refused: %q", reply.Error)
	}
	loaded, err := decodeRuleCount(reply.Payload)
	if err != nil {
		return fmt.Errorf("load rules: %w", err)
	}
	if loaded != count {
		return fmt.Errorf("load rules: worker loaded %d rules, want %d", loaded, count)
	}
	return nil
}

func decodeRuleCount(payload json.RawMessage) (int, error) {
	var res struct {
		RuleCount *int `json:"rule_count"`
	}
	if err := decodeArgs(payload, &res); err != nil {
		return 0, err
	}
	if res.RuleCount == nil || *res.RuleCount < 0 {
		return 0, errors.New("missing or invalid rule count")
	}
	return *res.RuleCount, nil
}

// rulesProcess is a scan worker that retires once newer rules exist. It
// passes on the optional memory interfaces workerproc looks for, which
// embedding the Process interface alone would hide.
type rulesProcess struct {
	workerproc.Process
	gen     uint64
	current *atomic.Uint64
}

func (p *rulesProcess) Retire() bool {
	return p.gen != p.current.Load() || p.Process.Retire()
}

func (p *rulesProcess) MemoryUsed() uint64 {
	if r, ok := p.Process.(interface{ MemoryUsed() uint64 }); ok {
		return r.MemoryUsed()
	}
	return 0
}

func (p *rulesProcess) OOMKilled() bool {
	if r, ok := p.Process.(interface{ OOMKilled() bool }); ok {
		return r.OOMKilled()
	}
	return false
}

// ScanBytes flattens a failed scan to no matches; callers that must fail
// closed use ScanBytesChecked.
func (b *Backend) ScanBytes(data []byte) []yara.Match {
	m, _ := b.ScanBytesChecked(data)
	return m
}

// ScanBytesChecked scans bytes the daemon holds; they reach the worker as a
// sealed memfd. With no rules, or a set whose every rule is disabled, it
// answers clean without a worker, as the in-process scanner does, unless the
// rules failed to compile.
func (b *Backend) ScanBytesChecked(data []byte) ([]yara.Match, error) {
	return b.scanBytes(data, yaraipc.ScanFDArgs{})
}

// ScanPharChecked is ScanBytesChecked for a PHP archive.
func (b *Backend) ScanPharChecked(data []byte, whole bool) ([]yara.Match, error) {
	return b.scanBytes(data, yaraipc.ScanFDArgs{Phar: true, Whole: whole})
}

func (b *Backend) scanBytes(data []byte, how yaraipc.ScanFDArgs) ([]yara.Match, error) {
	rules, compileErr, stopped := b.state()
	if stopped {
		return nil, workerproc.ErrStopped
	}
	if len(data) == 0 {
		return nil, nil
	}
	if rules == nil || rules.count == 0 {
		if compileErr == "" {
			return nil, nil
		}
		return nil, fmt.Errorf("yara scanner unavailable: %s", compileErr)
	}
	f, err := yaraipc.SealedMemfd("csm-yara-scan", data)
	if err != nil {
		b.logScanErr(err)
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return b.scan(f, len(data), how)
}

// ScanFDChecked scans the first size bytes of f, such as a mail part. The
// worker gets its own read-only open. It requires at least one compiled rule.
func (b *Backend) ScanFDChecked(f *os.File, size int64) ([]yara.Match, error) {
	return b.scanFD(f, size, yaraipc.ScanFDArgs{})
}

// ScanPharFDChecked is ScanFDChecked for a PHP archive.
func (b *Backend) ScanPharFDChecked(f *os.File, size int64) ([]yara.Match, error) {
	return b.scanFD(f, size, yaraipc.ScanFDArgs{Phar: true})
}

func (b *Backend) scanFD(f *os.File, size int64, how yaraipc.ScanFDArgs) ([]yara.Match, error) {
	if size <= 0 || size > int64(int(^uint(0)>>1)) {
		return nil, fmt.Errorf("yaraworker: invalid descriptor scan size: %d", size)
	}
	rules, compileErr, stopped := b.state()
	if stopped {
		return nil, workerproc.ErrStopped
	}
	if rules == nil || rules.count == 0 {
		if compileErr == "" {
			compileErr = "no compiled rules"
		}
		return nil, fmt.Errorf("yara scanner unavailable: %s", compileErr)
	}
	ro, err := yaraipc.ReopenReadOnly(f)
	if err != nil {
		err = fmt.Errorf("yaraworker: reopen read-only: %w", err)
		b.logScanErr(err)
		return nil, err
	}
	defer func() { _ = ro.Close() }()
	return b.scan(ro, int(size), how)
}

// errStruckOut refuses content that kept making the scan worker fail: each
// attempt would cost a worker restart, a rules load and up to a timeout.
var errStruckOut = errors.New("yaraworker: not scanned: this content made the YARA worker fail repeatedly")

func (b *Backend) scan(f *os.File, size int, how yaraipc.ScanFDArgs) ([]yara.Match, error) {
	key := ""
	// Both callbacks run in the supervisor's request order. Checking before
	// joining its queue would let queued copies bypass newly recorded strikes.
	before := func() error {
		strikes := b.strikes.Load()
		if strikes.Len() > 0 {
			var err error
			if key, err = contentKey(f, size); err != nil {
				return fmt.Errorf("yaraworker: hash content: %w", err)
			}
			if strikes.Blocked(key) {
				return errStruckOut
			}
		}
		return nil
	}
	after := func(err error) {
		if errors.Is(err, workerproc.ErrWorkerFailed) {
			if key == "" {
				key, _ = contentKey(f, size)
			}
			if key != "" {
				b.loadedStrikes.Record(key)
			}
		}
	}
	how.MaxBytes = size
	payload, err := json.Marshal(how)
	if err != nil {
		return nil, err
	}
	var matches []yara.Match
	_, _, err = b.proc.CallGuarded(b.ctx, workerproc.Frame{Op: yaraipc.OpScanFD, Payload: payload}, []*os.File{f},
		func(reply workerproc.Frame, _ []*os.File) (bool, error) {
			m, decodeErr := yaraipc.DecodeScanReply(reply.Payload)
			matches = toYaraMatches(m, b.loadedShipped)
			return false, decodeErr
		}, before, after)
	if err != nil {
		b.logScanErr(err)
		return nil, err
	}
	return matches, nil
}

func contentKey(f *os.File, size int) (string, error) {
	h := sha256.New()
	if _, err := io.CopyN(h, io.NewSectionReader(f, 0, int64(size)), int64(size)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Warm starts the scan worker and loads the rules now, so the first scan
// after a compile does not wait for the load. Without rules it does nothing.
func (b *Backend) Warm() error {
	if rules, _, _ := b.state(); rules == nil || rules.count == 0 {
		return nil
	}
	_, _, err := b.proc.Call(b.ctx, workerproc.Frame{Op: yaraipc.OpPing}, nil,
		func(reply workerproc.Frame, _ []*os.File) (bool, error) {
			_, decodeErr := decodeRuleCount(reply.Payload)
			return false, decodeErr
		})
	return err
}

// RuleCount is the number of compiled rules scans use.
func (b *Backend) RuleCount() int {
	if rules, _, _ := b.state(); rules != nil {
		return rules.count
	}
	return 0
}

// CompileError is why no rules are loaded, or "" when rules are loaded or
// the rule set is empty.
func (b *Backend) CompileError() string {
	_, compileErr, _ := b.state()
	return compileErr
}

// Stop cancels compilation and in-flight scans, kills the scan worker, and
// refuses later work.
func (b *Backend) Stop() error {
	b.mu.Lock()
	b.stopped = true
	b.stop()
	b.mu.Unlock()
	err := b.proc.Stop()
	// A compile owns its short-lived supervisor until it returns. Wait for
	// its canceled call to kill and reap that worker before finishing stop.
	_ = b.compileGate.Acquire(context.Background(), 1)
	defer b.compileGate.Release(1)
	b.mu.Lock()
	rules := b.rules
	b.rules = nil
	b.mu.Unlock()
	if rules != nil {
		_ = rules.file.Close()
	}
	return err
}

// Stats is the scan worker supervisor's state.
func (b *Backend) Stats() workerproc.Stats { return b.proc.Stats() }

// QueueStatuses reports the scan worker's request queue.
func (b *Backend) QueueStatuses(now time.Time) map[string]queuehealth.Status {
	return b.proc.QueueStatuses(now)
}

// Snapshot shutdown and rules together: Stop clears the rules, which must
// not be mistaken for the empty-directory exception in a byte scan.
func (b *Backend) state() (*compiledRules, string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.rules, b.compileErr, b.stopped
}

func (b *Backend) current() *compiledRules {
	rules, _, _ := b.state()
	return rules
}

func (b *Backend) isStopped() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.stopped
}

func (b *Backend) logScanErr(err error) { b.scanErrs.log(b.logf, err) }

func (b *Backend) logf(format string, args ...any) {
	if b.cfg.Log != nil {
		b.cfg.Log(format, args...)
	}
}

func toYaraMatches(in []yaraipc.Match, shipped map[string]bool) []yara.Match {
	if len(in) == 0 {
		return nil
	}
	out := make([]yara.Match, len(in))
	for i := range in {
		out[i] = yara.Match{RuleName: in[i].RuleName, Meta: in[i].Meta, Part: in[i].Part, Shipped: shipped[in[i].RuleName]}
	}
	return out
}
