package daemon

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

// scanJobQueueDepth is the maximum number of jobs that may wait in the queue
// while the single worker is busy. Enqueue returns an error when full.
const scanJobQueueDepth = 8

// maxScanJobFindingsPerJob caps how many findings a single job persists. A
// server-wide scan can emit tens of thousands of findings; storing them all
// bloats the state db and no operator triages that many per job. Findings past
// the cap are counted (FindingCount) but not stored, and the record's
// FindingsTruncated flag lets the UI show "showing first N of M". Declared as a
// var so tests can pin a small cap. Production never mutates it.
var maxScanJobFindingsPerJob = 10000

// scanJobFindingFlushBatch bounds how many findings are written per bbolt
// transaction. Batching amortizes the per-commit fsync while keeping any single
// transaction (and its memory) bounded on a huge scan.
const scanJobFindingFlushBatch = 1000

// maxRetainedScanJobFindings bounds the cumulative finding rows kept across all
// retained jobs, independent of the job-count retention. Without it, retaining
// the newest N jobs still lets finding rows grow without bound when scans are
// finding-heavy.
const maxRetainedScanJobFindings = 50000

// scanJobIDCounter is a process-wide monotonic counter used to make job IDs
// unique when two Enqueue calls occur within the same millisecond.
var scanJobIDCounter atomic.Int64

// newScanJobID returns a lexically time-sortable, collision-free job ID.
// Format: "sj-<unix-ms-hex>-<counter-hex>".
// Lexical sort on the hex timestamp gives newest-first ordering consistent
// with the store's ListScanJobs sort key.
func newScanJobID() string {
	ms := time.Now().UnixMilli()
	seq := scanJobIDCounter.Add(1)
	return fmt.Sprintf("sj-%016x-%08x", ms, seq)
}

// scanJobRunner is the function the worker calls to perform the actual scan.
// It is a field on ScanJobManager so tests can substitute a blocking fixture
// without any sleep races.
type scanJobRunner func(ctx context.Context, cfg *config.Config, st *state.Store, target string, opts checks.AccountScanOptions) []alert.Finding

// accountEnumerator lists cPanel accounts for scope="all" jobs.
// It is a field on ScanJobManager so tests can substitute a fake without
// touching the filesystem.
type accountEnumerator func(ctx context.Context, cfg *config.Config) ([]string, error)

// scanJobRequest is what Enqueue pushes into the work channel.
type scanJobRequest struct {
	work       *scanJobWork
	id         string
	opts       checks.AccountScanOptions
	automatic  bool               // use automatic file-response authority instead of manual remediation
	quarantine bool               // when true, annotateQuarantine runs on each finding
	cancelCtx  context.Context    // per-job cancellable context
	cancelFn   context.CancelFunc // allows Cancel() to stop the runner
	// remediated records the successful disposition per file path within this
	// job, so a second check flagging the same file reports the action already
	// taken instead of attempting it again. The map is shared by every copy of
	// the request; only the worker goroutine touches it. It can contain at most
	// maxScanJobFindingsPerJob entries because
	// annotateQuarantine runs only for findings admitted under that cap.
	remediated map[string]scanJobRemediation
	// sites is the authority over found sites for the batch being stored, nil
	// unless an operator started the job with quarantine. Shared and used like
	// remediated.
	sites *scanJobSites
}

type scanJobSites struct{ actions *checks.SiteActions }

type scanJobRemediation struct {
	status string
	detail string
}

// ScanJobManager runs full-scan jobs as background work in the daemon.
// A single worker goroutine drains a bounded channel of job requests so
// jobs are strictly serialised; Phase 1 does not fan out across accounts.
//
// Lifecycle: the caller owns a sync.WaitGroup slot (d.wg). Stop() cancels
// all in-flight work and blocks until the worker goroutine exits.
type ScanJobManager struct {
	st     *state.Store
	cfg    *config.Config
	db     scanJobStore // bbolt handle; resolved from store.Global() at construction
	health *scanJobHealth

	// runAccountScan is the runner called for each job. Tests replace this
	// with a fixture to control blocking / return values without sleep races.
	runAccountScan scanJobRunner

	// enumerateAccounts lists accounts for scope="all" jobs. Tests replace it.
	enumerateAccounts accountEnumerator

	// runUnownedSites scans the sites without an owner, once per
	// scope="all" job. Tests replace it.
	runUnownedSites func(ctx context.Context, cfg *config.Config, st *state.Store, opts checks.AccountScanOptions) []alert.Finding

	// quarantineFile performs the pure file quarantine for a single finding.
	// Tests replace it to operate on a temp dir without touching real /home or
	// /opt/csm.
	quarantineFile func(target checks.SiteTarget, f alert.Finding) (checks.RemediationResult, bool)
	siteActions    func(ctx context.Context, cfg *config.Config) *checks.SiteActions
	// Only the shared response pause goes to the dispatcher. Scan
	// findings and individual remediation outcomes stay in the report.
	reportSuppressionPause func(alert.Finding)

	workCh chan scanJobRequest // bounded; Enqueue returns an error when full
	stopCh chan struct{}       // closed by Stop()

	// cancelMu guards stopped and cancelFns across enqueue, cancel, run,
	// drain, and stop. Enqueue holds it until the work item is buffered so
	// Stop cannot close the worker before seeing the new job context.
	cancelMu  sync.Mutex
	stopped   bool
	cancelFns map[string]context.CancelFunc

	// workerDone is closed when the worker goroutine exits.
	workerDone chan struct{}

	// stopOnce ensures Stop() is idempotent: a second call is a no-op rather
	// than a panic on double-close of stopCh.
	stopOnce sync.Once
}

// NewScanJobManager creates a ScanJobManager and reconciles any job left in
// state "queued" or "running" from a previous daemon crash to "error" with reason
// "daemon_restarted". Returns an error if the global bbolt handle is nil.
func NewScanJobManager(st *state.Store, cfg *config.Config) (*ScanJobManager, error) {
	db := store.Global()
	if db == nil {
		return nil, errors.New("scan-job manager: global bbolt store is nil")
	}

	m := &ScanJobManager{
		st:                st,
		cfg:               cfg,
		db:                db,
		health:            newScanJobHealth(),
		runAccountScan:    defaultScanRunner,
		enumerateAccounts: checks.EnumerateScanAccounts,
		runUnownedSites:   checks.RunUnownedSiteScan,
		quarantineFile:    checks.SiteTarget.QuarantineFindingFile,
		siteActions:       checks.NewSiteActions,
		workCh:            make(chan scanJobRequest, scanJobQueueDepth),
		stopCh:            make(chan struct{}),
		cancelFns:         make(map[string]context.CancelFunc),
		workerDone:        make(chan struct{}),
	}

	if err := m.reconcileInterruptedJobs(); err != nil {
		return nil, fmt.Errorf("scan-job manager: reconcile: %w", err)
	}

	// The worker goroutine is tracked in its own WaitGroup so Stop() can
	// drain it independently of the daemon's wg. The daemon wires this
	// manager via d.wg + obs.Go when it calls startScanJobManager().
	obs.Go("scan-job-worker", m.worker)

	return m, nil
}

// defaultScanRunner delegates to checks.RunAccountScanWithOptions.
func defaultScanRunner(ctx context.Context, cfg *config.Config, st *state.Store, target string, opts checks.AccountScanOptions) []alert.Finding {
	return checks.RunAccountScanWithOptions(ctx, cfg, st, target, opts)
}

// reconcileInterruptedJobs marks unfinished persisted jobs as "error" with
// reason "daemon_restarted" because their in-memory requests cannot be resumed.
// Called once on construction before the worker
// starts, so no concurrent writes race with this read-modify-write pass.
func (m *ScanJobManager) reconcileInterruptedJobs() error {
	jobs, err := m.db.ListScanJobs()
	if err != nil {
		return err
	}
	for _, rec := range jobs {
		if rec.State != "running" && rec.State != "queued" {
			continue
		}
		rec.State = "error"
		rec.Error = "daemon_restarted"
		rec.Finished = time.Now().UTC()
		if putErr := m.db.PutScanJob(rec); putErr != nil {
			return putErr
		}
		m.health.losses.Lose(time.Now(), 1)
		csmlog.Warn("scan job reconciled after restart", "job_id", rec.ID)
	}
	return nil
}

// Enqueue creates a new queued job record and pushes it into the work channel.
// Returns the job ID. Returns an error when the queue is full.
// Manual callers grant remediation with quarantine; automatic submissions
// use enqueue so their authority can be checked against live policy.
func (m *ScanJobManager) Enqueue(scope, target string, opts checks.AccountScanOptions, quarantine bool) (string, error) {
	return m.enqueue(scope, target, opts, quarantine, false)
}

func (m *ScanJobManager) enqueue(scope, target string, opts checks.AccountScanOptions, quarantine, automatic bool) (string, error) {
	admission := m.health.admission.Begin(time.Now())
	completed := false
	defer func() {
		if completed {
			admission.Finish(time.Now())
		} else {
			admission.Reject(time.Now())
		}
	}()
	m.cancelMu.Lock()
	defer m.cancelMu.Unlock()
	admission.Start(time.Now())
	if m.stopped {
		completed = true
		return "", errors.New("scan-job manager stopped")
	}

	id := newScanJobID()

	// Options map for storage (human-readable; not used by the worker).
	optsMap := map[string]any{
		"max_files":        opts.MaxFiles,
		"force_content":    opts.ForceContent,
		"force_file_index": opts.ForceFileIndex,
		"respect_ignores":  opts.RespectIgnores,
		"max_file_bytes":   opts.MaxFileBytes,
		"quarantine":       quarantine,
		"automatic":        automatic,
	}

	rec := store.ScanJobRecord{
		ID:      id,
		Scope:   scope,
		Target:  target,
		State:   "queued",
		Created: time.Now().UTC(),
		Options: optsMap,
	}
	if err := m.db.PutScanJob(rec); err != nil {
		return "", fmt.Errorf("scan-job enqueue: persist: %w", err)
	}

	// Build a per-job cancellable context. Cancel is called either by Cancel()
	// or by Stop(), which cancels all live job contexts before waiting for the
	// worker goroutine to exit.
	jobCtx, jobCancel := context.WithCancel(context.Background())
	jobCtx, progress := checks.WithCheckDispatchProgress(jobCtx)
	m.cancelFns[id] = jobCancel

	req := scanJobRequest{
		work:       m.health.begin(progress.Snapshot),
		id:         id,
		opts:       opts,
		quarantine: quarantine,
		automatic:  automatic,
		remediated: make(map[string]scanJobRemediation),
		cancelCtx:  jobCtx,
		cancelFn:   jobCancel,
	}

	if quarantine && !automatic {
		req.sites = &scanJobSites{}
	}

	select {
	case m.workCh <- req:
		completed = true
		return id, nil
	default:
		req.work.finish(false)
		completed = true
		// Queue full -- remove the persisted record and cancel the context.
		jobCancel()
		delete(m.cancelFns, id)
		// Mark the just-persisted record as error so it does not look queued.
		rec.State = "error"
		rec.Error = "queue_full"
		rec.Finished = time.Now().UTC()
		_ = m.db.PutScanJob(rec)
		return "", errors.New("scan-job queue is full")
	}
}

// Cancel cancels the job with the given ID. If the job is still queued the
// worker will transition it to "canceled" without running the scanner. If the
// job is running, its context is canceled and the worker persists any findings
// the runner returns after ctx.Done() before setting state "canceled".
// Returns an error when the ID is unknown or already in a terminal state.
func (m *ScanJobManager) Cancel(id string) error {
	m.cancelMu.Lock()
	fn, ok := m.cancelFns[id]
	m.cancelMu.Unlock()
	if !ok {
		return fmt.Errorf("scan-job cancel: unknown or already terminal job %q", id)
	}
	fn()
	return nil
}

// ListJobs returns all scan job records ordered newest-first.
// It is the encapsulated accessor for handleScanStatus and the WebUI Phase 2b
// handler so neither needs to reach the manager's private db field.
func (m *ScanJobManager) ListJobs() ([]store.ScanJobRecord, error) {
	return m.db.ListScanJobs()
}

// ListFindings returns a paginated slice of findings for the given job ID plus
// the total number of findings stored for that job. offset and limit follow the
// usual page semantics (limit=0 returns all findings).
// It is the encapsulated accessor for handleScanReport and the WebUI Phase 2b
// handler so neither needs to reach the manager's private db field.
func (m *ScanJobManager) ListFindings(id string, offset, limit int) ([]alert.Finding, int, error) {
	return m.db.ListScanJobFindings(id, offset, limit)
}

// Progress returns the current record for the given job ID.
// ok is false when the ID is not found in the store.
func (m *ScanJobManager) Progress(id string) (store.ScanJobRecord, bool) {
	rec, ok, err := m.db.GetScanJob(id)
	if err != nil || !ok {
		return store.ScanJobRecord{}, false
	}
	return rec, true
}

// Stop cancels all in-flight or queued work and waits for the worker goroutine
// to exit. After Stop returns the manager must not be used. Stop is idempotent:
// a sync.Once guards the close of stopCh so repeated calls are safe.
// Canceling all live job contexts before blocking on workerDone ensures that
// any scan currently executing inside runAccountScan returns promptly; the
// runner honors ctx and the job lands in terminal state "canceled" with its
// partial findings retained.
func (m *ScanJobManager) Stop() {
	m.stopOnce.Do(func() {
		m.cancelMu.Lock()
		m.stopped = true
		close(m.stopCh)
		for _, fn := range m.cancelFns {
			fn()
		}
		m.cancelMu.Unlock()
	})
	<-m.workerDone
}

// worker is the single serialised goroutine that processes scan jobs.
// It holds no references to closed resources after Stop() returns because:
//  1. Stop() closes stopCh and cancels all live job contexts before blocking
//     on workerDone; any in-flight scan honors ctx.Done() and returns promptly
//     with partial findings, landing in terminal state "canceled".
//  2. The select below exits as soon as stopCh fires, and all remaining
//     queued jobs are drained as "canceled" -- none write to the store after
//     Close() because the daemon closes the store only after Stop() returns.
func (m *ScanJobManager) worker() {
	defer m.workerExited()
	for {
		select {
		case <-m.stopCh:
			// Drain the queue: mark any pending jobs canceled without running.
			m.drainQueueOnStop()
			return
		case req := <-m.workCh:
			req.work.run(func() { m.runJob(req) })
		}
	}
}

func (m *ScanJobManager) workerExited() {
	// A panic or Goexit can bypass the normal drain. Refuse new admissions
	// under the same lock used to publish them before releasing queued work.
	m.cancelMu.Lock()
	defer m.cancelMu.Unlock()
	defer close(m.workerDone)
	m.stopped = true
	for id, cancel := range m.cancelFns {
		cancel()
		delete(m.cancelFns, id)
	}
	for {
		select {
		case req := <-m.workCh:
			req.work.finish(false)
		default:
			return
		}
	}
}

// drainQueueOnStop consumes all remaining items in workCh after stopCh closes
// and marks each as "canceled". Nothing writes to the store after this returns.
func (m *ScanJobManager) drainQueueOnStop() {
	for {
		select {
		case req := <-m.workCh:
			req.work.run(func() {
				req.cancelFn()
				m.cancelMu.Lock()
				delete(m.cancelFns, req.id)
				m.cancelMu.Unlock()
				m.setTerminal(req, "canceled", "")
			})
		default:
			return
		}
	}
}

// runJob executes a single scan job to completion and persists the result.
// The job context (req.cancelCtx) may be canceled externally by Cancel() or
// by Stop() -> drainQueueOnStop. This function handles both cases:
//   - If the context is already canceled when we check, skip the scan entirely.
//   - After the runner returns, inspect ctx.Err() to choose the terminal state.
func (m *ScanJobManager) runJob(req scanJobRequest) {
	db := req.trackedStore(m.db)
	defer func() {
		// Always remove the cancel function entry when the job is done.
		m.cancelMu.Lock()
		delete(m.cancelFns, req.id)
		m.cancelMu.Unlock()
		req.cancelFn()
	}()

	// If the job was canceled before the worker got to it (e.g. Cancel()
	// called while it was queued), skip the scan and go straight to terminal.
	if req.cancelCtx.Err() != nil {
		m.setTerminal(req, "canceled", "")
		return
	}

	// Transition to "running".
	rec, ok, err := db.GetScanJob(req.id)
	if err != nil || !ok {
		csmlog.Warn("scan job missing at run time", "job_id", req.id)
		return
	}
	rec.State = "running"
	rec.Started = time.Now().UTC()
	if putErr := db.PutScanJob(rec); putErr != nil {
		csmlog.Warn("scan job state update failed", "job_id", req.id, "err", putErr)
		return
	}

	cfg := liveConfigFn(m.cfg)()
	if cfg == nil {
		cfg = &config.Config{}
	}

	// Branch on scope: "all" runs every account; anything else (default
	// "account") runs the single target as before.
	var findingCount, findingsStored int
	var truncated bool
	var jobState string
	if rec.Scope == "all" {
		findingCount, findingsStored, truncated, jobState = m.runAllAccounts(req, rec, cfg)
	} else {
		// Run the scan. The runner blocks until complete or ctx is canceled.
		req.work.progressed()
		findings := m.runAccountScanIsolated(req, cfg, rec.Target)
		req.work.progressed()

		// Persist findings (batched, capped), even if canceled mid-scan, so the
		// "cancel keeps partial" guarantee holds. Quarantine is applied only to
		// findings that will be stored; truncated findings must not trigger
		// unaudited file moves.
		findingsStored, truncated = m.persistFindings(req, 0, findings, func(f alert.Finding) alert.Finding {
			return m.annotateQuarantine(req, f)
		})

		findingCount = len(findings)
		jobState = "done"
		if req.cancelCtx.Err() != nil {
			jobState = "canceled"
		}
	}

	// Refresh the record before writing the terminal state so FilesScanned
	// and FindingCount reflect any in-progress updates (future phases may
	// update these mid-scan via callbacks; for now we set them from findings).
	rec2, ok2, err2 := db.GetScanJob(req.id)
	if err2 != nil || !ok2 {
		// Fall back to the snapshot we already have.
		rec2 = rec
	}
	rec2.State = jobState
	rec2.Finished = time.Now().UTC()
	rec2.FindingCount = findingCount
	rec2.FindingsStored = findingsStored
	rec2.FindingsTruncated = truncated
	rec2.CurrentAccount = "" // clear transient progress field on completion
	if putErr := db.PutScanJob(rec2); putErr != nil {
		csmlog.Warn("scan job terminal state failed", "job_id", req.id, "err", putErr)
	}

	// Prune oldest jobs to keep the store within the configured retention,
	// bounding both the job count and the cumulative finding rows.
	retention := cfg.Thresholds.ScanJobRetention
	if retention <= 0 {
		retention = 20
	}
	if _, pruneErr := db.PruneScanJobs(retention, maxRetainedScanJobFindings); pruneErr != nil {
		csmlog.Warn("scan job prune failed", "err", pruneErr)
	}
}

// persistFindings writes findings for a job in batched transactions, honoring
// the per-job findings cap. stored is how many findings the job has already
// persisted (so the cap spans every account of a scope="all" job). prepare is
// applied only to the findings that fit under the cap. It returns how many
// findings from this slice were persisted and whether the cap or a write error
// dropped any of them.
func (m *ScanJobManager) persistFindings(req scanJobRequest, stored int, findings []alert.Finding, prepare func(alert.Finding) alert.Finding) (written int, truncated bool) {
	db := req.trackedStore(m.db)
	jobID := req.id
	room := len(findings)
	if maxScanJobFindingsPerJob > 0 {
		remaining := maxScanJobFindingsPerJob - stored
		if remaining <= 0 {
			return 0, len(findings) > 0
		}
		if room > remaining {
			room = remaining
			truncated = true
		}
	}
	for off := 0; off < room; off += scanJobFindingFlushBatch {
		end := off + scanJobFindingFlushBatch
		if end > room {
			end = room
		}
		batch := findings[off:end]
		if req.sites != nil {
			cfg := config.Active()
			if cfg == nil {
				cfg = m.cfg
			}
			req.sites.actions = m.siteActions(req.cancelCtx, cfg)
		}
		if prepare != nil {
			batch = append([]alert.Finding(nil), batch...)
			for i := range batch {
				req.work.progressed()
				batch[i] = prepare(batch[i])
				req.work.progressed()
			}
		}
		if err := db.AppendScanJobFindings(jobID, stored+off, batch); err != nil {
			csmlog.Warn("scan job finding batch persist failed", "job_id", jobID, "seq", stored+off, "err", err)
			return written, true
		}
		written += len(batch)
	}
	return written, truncated
}

// runAllAccounts executes the scan body for a scope="all" job: enumerates
// accounts, scans each with panic isolation, then the sites without an
// owner, persists findings incrementally, and returns (findingCount,
// terminalState). Terminal state is "error" if enumeration returns no list,
// "canceled" if the context is done after the loop, "done" otherwise.
//
// For cancel mid-iteration: the check at the top of the per-account loop
// detects a canceled context before starting the next account, so partial
// findings already persisted from completed accounts are retained.
func (m *ScanJobManager) runAllAccounts(req scanJobRequest, rec store.ScanJobRecord, cfg *config.Config) (findingCount, findingsStored int, truncated bool, jobState string) {
	db := req.trackedStore(m.db)
	// The list of accounts and every scan below use the same found sites.
	req.cancelCtx = checks.WithSiteRoots(req.cancelCtx, cfg)
	req.work.progressed()
	accounts, err := m.enumerateAccounts(req.cancelCtx, cfg)
	req.work.progressed()
	if err != nil && accounts == nil {
		req.work.fail()
		// Persist error state immediately so the outer runJob terminal write
		// picks up the correct state (it will overwrite State/Finished again,
		// but we set Error here via a direct PutScanJob call first).
		recErr, ok2, getErr := db.GetScanJob(req.id)
		if getErr == nil && ok2 {
			recErr.State = "error"
			recErr.Error = err.Error()
			recErr.Finished = time.Now().UTC()
			_ = db.PutScanJob(recErr)
		}
		return 0, 0, false, "error"
	}

	// Set AccountsTotal and persist immediately so progress is visible.
	rec.AccountsTotal = len(accounts)
	if putErr := db.PutScanJob(rec); putErr != nil {
		csmlog.Warn("scan job accounts_total persist failed", "job_id", req.id, "err", putErr)
	}

	// Attribute each finding to the account when the check did not already set
	// TenantID, then persist them as one batch. The per-job cap spans accounts
	// via the running findingsStored counter.
	record := func(account string, findings []alert.Finding) {
		now := time.Now().UTC()
		for i := range findings {
			if findings[i].TenantID == "" && !checks.DBObjectOwnerUnknown(findings[i]) {
				findings[i].TenantID = account
			}
			if findings[i].Timestamp.IsZero() {
				findings[i].Timestamp = now
			}
		}
		written, trunc := m.persistFindings(req, findingsStored, findings, func(f alert.Finding) alert.Finding {
			return m.annotateQuarantine(req, f)
		})
		findingsStored += written
		truncated = truncated || trunc
		findingCount += len(findings)
	}

	if err != nil {
		req.work.fail()
		record("", []alert.Finding{{
			Severity: alert.High,
			Check:    "account_scan_error",
			Message:  "CSM could not read every account home, so this scan does not cover all accounts",
			Details:  err.Error(),
		}})
	}

	for _, account := range accounts {
		// Cancel check: stop before starting next account.
		if req.cancelCtx.Err() != nil {
			break
		}

		// Update progress: current account being scanned.
		rec.CurrentAccount = account
		if putErr := db.PutScanJob(rec); putErr != nil {
			csmlog.Warn("scan job progress persist failed", "job_id", req.id, "err", putErr)
		}

		// Run the account scan with panic isolation so one bad account cannot
		// abort the entire server-wide job.
		req.work.progressed()
		findings := m.runAccountScanIsolated(req, cfg, account)
		req.work.progressed()
		record(account, findings)

		rec.AccountsDone++
		rec.FindingCount = findingCount
		rec.FindingsStored = findingsStored
		rec.FindingsTruncated = truncated
		if putErr := db.PutScanJob(rec); putErr != nil {
			csmlog.Warn("scan job accounts_done persist failed", "job_id", req.id, "err", putErr)
		}
	}

	if req.cancelCtx.Err() == nil {
		rec.CurrentAccount = ""
		if putErr := db.PutScanJob(rec); putErr != nil {
			csmlog.Warn("scan job progress persist failed", "job_id", req.id, "err", putErr)
		}
		req.work.progressed()
		findings := isolateScan(req, "sites without an account", "", func() []alert.Finding {
			return m.runUnownedSites(req.cancelCtx, cfg, m.st, req.opts)
		})
		req.work.progressed()
		record("", findings)
	}

	// Clear the transient CurrentAccount field before terminal state is written.
	rec.CurrentAccount = ""

	jobState = "done"
	if req.cancelCtx.Err() != nil {
		jobState = "canceled"
	}
	return findingCount, findingsStored, truncated, jobState
}

// runAccountScanIsolated runs the scan of one account of a job.
func (m *ScanJobManager) runAccountScanIsolated(req scanJobRequest, cfg *config.Config, account string) []alert.Finding {
	return isolateScan(req, "account "+account, account, func() []alert.Finding {
		return m.runAccountScan(req.cancelCtx, cfg, m.st, account, req.opts)
	})
}

// isolateScan calls scan inside a recover() so a panic in a scanner is
// converted to a synthetic account_scan_error finding rather than crashing the
// worker goroutine and aborting the job.
func isolateScan(req scanJobRequest, what, account string, scan func() []alert.Finding) (findings []alert.Finding) {
	defer func() {
		if r := recover(); r != nil {
			req.work.fail()
			findings = []alert.Finding{{
				Severity:  alert.High,
				Check:     "account_scan_error",
				Message:   "scan failed for " + what,
				Details:   fmt.Sprintf("%v", r),
				TenantID:  account,
				Timestamp: time.Now().UTC(),
			}}
		}
	}()
	return scan()
}

// setTerminal writes a terminal state for a job without running any scan.
// Used to transition queued-but-canceled jobs during drainQueueOnStop.
func (m *ScanJobManager) setTerminal(req scanJobRequest, jobState, errMsg string) {
	db := req.trackedStore(m.db)
	id := req.id
	rec, ok, err := db.GetScanJob(id)
	if err != nil || !ok {
		return
	}
	rec.State = jobState
	rec.Error = errMsg
	rec.Finished = time.Now().UTC()
	_ = db.PutScanJob(rec)
}

// annotateQuarantine stamps the finding with the file-response outcome.
// Manual report-only jobs leave f unchanged. Automatic jobs use live policy
// instead of the quarantine setting captured when they entered the queue.
//
// Eligible standalone malware files are quarantined, while eligible WordPress
// core, plugin and theme files are cleaned in place. Ineligible findings such
// as process kills, DB cleanup and htaccess edits are marked "left_for_review".
// This method never calls alert.Dispatch, state.AppendHistory, or
// StoreLatestScanFindings; remediation is not an alert.
func (m *ScanJobManager) annotateQuarantine(req scanJobRequest, f alert.Finding) alert.Finding {
	if !req.quarantine && !req.automatic {
		return f
	}
	// A cancelled job keeps its partial findings but stops acting on them:
	// the operator withdrew consent, and findings produced during teardown
	// are the least verified of the batch.
	if req.cancelCtx != nil && req.cancelCtx.Err() != nil {
		return f
	}
	if prior, done := req.remediated[f.FilePath]; done && f.FilePath != "" {
		f.RemediationStatus = prior.status
		f.RemediationDetail = prior.detail
		return f
	}
	if req.automatic {
		return m.annotateAutomaticQuarantine(req, f)
	}
	target := checks.SiteTarget{Binding: f.Site}
	if req.sites != nil {
		target.Actions = req.sites.actions
	}
	result, eligible := m.quarantineFile(target, f)
	if !eligible {
		f.RemediationStatus = "left_for_review"
		return f
	}
	if result.Success {
		f.RemediationStatus = result.RemediationStatus
		if f.RemediationStatus == "" {
			f.RemediationStatus = "quarantined"
		}
		f.RemediationDetail = result.Action
		if req.remediated != nil {
			req.remediated[f.FilePath] = scanJobRemediation{
				status: f.RemediationStatus,
				detail: result.Action,
			}
		}
	} else {
		req.work.fail()
		f.RemediationStatus = "failed"
		f.RemediationDetail = result.Error
	}
	return f
}

// A respawn scan has no operator grant for manual remediation. Use the same
// responder as scheduled detection, including live policy and safety state.
func (m *ScanJobManager) annotateAutomaticQuarantine(req scanJobRequest, f alert.Finding) alert.Finding {
	cfg := config.Active()
	if cfg == nil {
		cfg = m.cfg
	}
	f.RemediationStatus = "left_for_review"
	if f.Severity != alert.Critical {
		return f
	}
	// A scan job acts before the dispatcher's suppression filter. Use the
	// daemon's open store even if the configured state path has changed.
	cfg = checks.ResponseConfig(cfg, m.st)
	rules, err := m.st.SuppressionsForResponse()
	if err != nil {
		f.RemediationDetail = "Automatic quarantine skipped because CSM cannot read suppression rules"
		if m.reportSuppressionPause != nil && cfg != nil && cfg.AutoResponse.QuarantineFiles {
			if paused := checks.SuppressionsPause(cfg, err, []alert.Finding{f}); paused != nil {
				m.reportSuppressionPause(*paused)
			}
		}
		return f
	}
	if m.st.IsSuppressed(f, rules) {
		f.RemediationDetail = "Automatic quarantine suppressed for this finding"
		return f
	}
	findings := []alert.Finding{f}
	actions := checks.AutoQuarantineFiles(cfg, findings)
	f = findings[0]
	if len(actions) == 0 && cfg != nil && cfg.AutoResponse.Enabled && cfg.AutoResponse.QuarantineFiles && checks.ResponseDryRun(cfg) {
		f.RemediationDetail = "Automatic response is in dry run, so nothing was changed"
		return f
	}
	var details []string
	for _, action := range actions {
		// The rules can also fail while quarantine waits for admission.
		if m.reportSuppressionPause != nil && action.Check == "auto_response_paused" && action.DedupKey == "suppressions" {
			m.reportSuppressionPause(action)
		}
		details = append(details, action.Message+"\n"+action.Details)
		switch action.RemediationStatus {
		case "quarantined", "cleaned", "failed":
			f.RemediationStatus = action.RemediationStatus
		}
	}
	f.RemediationDetail = strings.Join(details, "\n")
	switch f.RemediationStatus {
	case "quarantined", "cleaned":
		req.remediated[f.FilePath] = scanJobRemediation{status: f.RemediationStatus, detail: f.RemediationDetail}
	case "failed":
		req.work.fail()
	}
	return f
}

// startScanJobManager initialises the ScanJobManager and wires it into the
// daemon's lifecycle. Call this from Daemon.Run() after store.Global() is set
// and before startControlListener() so the control socket can immediately
// accept job submissions.
func (d *Daemon) startScanJobManager() (*ScanJobManager, error) {
	m, err := NewScanJobManager(d.store, d.cfg)
	if err != nil {
		return nil, err
	}

	m.reportSuppressionPause = func(f alert.Finding) {
		d.enqueueScanAlerts([]alert.Finding{f}, "account scan")
	}
	d.registerQueueSource("scans", m)

	// Track the manager's lifetime in the daemon wait-group using the same
	// obs.Go + defer d.wg.Done() pattern every other background worker uses.
	// NewScanJobManager already started the worker goroutine via its own
	// obs.Go call; this entry just blocks d.wg.Wait() until that goroutine
	// finishes draining. Stop() must be called before d.wg.Wait() so that
	// workerDone is already closed by the time we reach here.
	d.wg.Add(1)
	obs.Go("scan-job-manager", func() {
		defer d.wg.Done()
		<-m.workerDone
	})

	return m, nil
}

// requestAccountScan queues a malware scan of account for a shell a web
// request left running that keeps coming back. It quarantines exactly when
// automatic quarantine would.
func (d *Daemon) requestAccountScan(account string) (string, error) {
	cfg := d.currentCfg()
	quarantine := cfg.AutoResponse.Enabled && cfg.AutoResponse.QuarantineFiles && !cfg.ObserveMode()
	opts := checks.DefaultAccountScanOptions(cfg)
	opts.HomesOnly = true
	return d.scanJobs.enqueue("account", account, opts, quarantine, true)
}
