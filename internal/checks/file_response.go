package checks

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/config"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/safepath"
)

const fileResponseStateName = "file-response.json"

// fileResponseBucket names one hourly budget's state and lock files.
type fileResponseBucket struct{ state, lock string }

var (
	quarantineResponseBucket = fileResponseBucket{fileResponseStateName, "file-response.lock"}
	// Switching off a PHP Shield prepend setting has its own budget, so an
	// account rewriting its setting, or a host's first scan, never pauses
	// malware quarantine.
	shieldResponseBucket = fileResponseBucket{"shield-response.json", "shield-response.lock"}
)

// An attempt is reserved durably as failed before touching a customer file.
// Interrupted operations therefore keep both their budget and failure charge.
type fileResponseAttempt struct {
	At      time.Time `json:"at"`
	Account string    `json:"account"`
	Failed  bool      `json:"failed"`
	ID      string    `json:"id,omitempty"`
	Pending bool      `json:"pending,omitempty"`
}

type fileResponseState struct {
	Version  int                   `json:"version"`
	Attempts []fileResponseAttempt `json:"attempts"`
}

var fileResponseNow = time.Now
var writeFileResponseState = atomicio.AtomicWriteJSON
var activeFileResponses sync.Map

// A refusal leaves the customer file untouched and consumes attempt capacity,
// but does not indicate a failed response mechanism.
var errFileResponseRefused = errors.New("file response refused")

// A suppression saved during admission cancels the reservation before any
// change to the file. Other safety refusals still count against the limit.
var errFileResponseSuppressed = errors.New("file response suppressed")

// fileResponseRefusal classifies an error as a refusal for errors.Is while
// keeping the refusing check's message. Manual remediation shares these
// checks, so the breaker's accounting must not show up in operator text.
type fileResponseRefusal struct {
	err    error
	reason error
}

func (r fileResponseRefusal) Error() string { return r.err.Error() }

func (r fileResponseRefusal) Unwrap() error { return r.err }

func (r fileResponseRefusal) Is(target error) bool {
	return target == errFileResponseRefused || target == r.reason
}

// outsideChange marks an action that ended early because somebody else changed
// the file meanwhile, after CSM had touched it. It is no refusal, but an
// account can cause it at will, so it must not count as a failure of the host.
type outsideChange struct{ error }

func (c outsideChange) Unwrap() error { return c.error }

func causedOutside(err error) bool {
	var change outsideChange
	return errors.Is(err, errFileResponseRefused) || errors.As(err, &change)
}

func refuseFileResponse(err error) error { return fileResponseRefusal{err: err} }

// Keep the reason for a second judgement even if the name changes again
// before the attempt is recorded.
func refuseChangedFile(err error) error {
	return fileResponseRefusal{err: err, reason: errChangedSinceScan}
}

func fileResponseSourceError(err error) error {
	// A socket replacement cannot be opened as a file and returns ENXIO
	// before the descriptor-based regular-file check can refuse it. A file
	// that is busy returns EAGAIN, because no open here waits.
	if errors.Is(err, unix.EAGAIN) {
		return refuseFileResponse(err)
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ENXIO) {
		return refuseChangedFile(err)
	}
	return err
}

// An intermediate symlink can also select a jail file. Classify that
// refusal before taking a slot; the action still pins its own target.
func fileResponseInJail(path string) bool {
	if len(jailMountRoots()) == 0 {
		return false
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	if InJailMount(absolute) {
		return true
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	return err == nil && InJailMount(resolved)
}

// A read-only directory says nothing about the response mechanism, so it must
// not take a slot or count as a failure that pauses other accounts.
func fileResponseReadOnly(path string) bool {
	dir, err := safepath.OpenDirNoFollow(filepath.Dir(path))
	if err != nil {
		return false
	}
	defer func() { _ = dir.Close() }()
	return errors.Is(siteWriteAccess(dir), unix.EROFS)
}

func runAutoFileResponse(cfg *config.Config, path string, info os.FileInfo, apply func() error) *alert.Finding {
	_, account, _ := accountRootOf(path)
	return runReservedFileResponse(cfg, path, info, account, false, apply)
}

// Loader cleanup can establish that a refusal left the file untouched.
// Release only its own reservation, under the same lock as admission.
func runReservedFileResponse(cfg *config.Config, path string, info os.FileInfo, account string, refundRefusal bool, apply func() error) *alert.Finding {
	return runBucketedFileResponse(cfg, quarantineResponseBucket, path, info, account, refundRefusal, apply)
}

func runBucketedFileResponse(cfg *config.Config, bucket fileResponseBucket, path string, info os.FileInfo, account string, refundRefusal bool, apply func() error) *alert.Finding {
	paused, _ := runFileResponseAttempt(cfg, bucket, path, info, account, refundRefusal, apply)
	return paused
}

// A bounded process-shared lock protects reservation and outcome updates. The
// file action runs outside the lock, so a slow copy does not stall other slots.
// Quarantine needs the outcome to decide whether to claim a realtime event.
func runFileResponseAttempt(cfg *config.Config, bucket fileResponseBucket, path string, info os.FileInfo, account string, refundRefusal bool, apply func() error) (*alert.Finding, error) {
	if ResponseDryRun(cfg) {
		return nil, errFileResponseSuppressed
	}
	now := fileResponseNow()
	notice := func(reason, account, detail string) *alert.Finding {
		return fileResponseNotice(cfg.StatePath, now, reason, account, detail)
	}
	if !info.Mode().IsRegular() {
		return notice("file_type", "", "Automatic file response refused a directory or special file. Review the detection and use manual remediation for this target."), nil
	}
	if fileResponseInJail(path) {
		return notice("jail_mount", "", "Automatic file response refused a file inside a jailed-shell mount. Such a path is a system file seen through the jail; review the finding at the file's real location."), nil
	}
	if fileResponseReadOnly(path) {
		// The notice is throttled and names no file.
		csmlog.Warn("automatic file response refused", "path", EscapeSiteText(path), "err", "read-only directory")
		return notice("read_only", "", "Automatic file response refused a file because the CSM service has no write access to its directory. Nothing was changed or copied. Detection continues; give the service write access there or review the finding by hand."), nil
	}
	hostLimit, accountLimit, failureLimit := fileResponseLimits(cfg)
	if hostLimit < 1 || accountLimit < 1 || failureLimit < 1 || hostLimit > config.MaxFileResponseLimit || accountLimit > config.MaxFileResponseLimit || failureLimit > config.MaxFileResponseLimit {
		return notice("state", "", "Automatic file response is paused because its safety limits are invalid. Correct the configuration; detection continues."), nil
	}
	if cfg.StatePath == "" || !filepath.IsAbs(cfg.StatePath) {
		return notice("state", "", "Automatic file response is paused because its safety state directory is unavailable. Detection continues."), nil
	}
	// The operator-owned state directory is provisioned at daemon startup.
	// Never create a new directory here and silently reset a missing state root.
	lockPath := filepath.Join(cfg.StatePath, bucket.lock)
	statePath := filepath.Join(cfg.StatePath, bucket.state)
	attemptID := rand.Text()
	admitted := false
	reserved := func() *alert.Finding {
		lock, err := acquireFileResponseLock(lockPath)
		if err != nil {
			return notice("busy", "", "Automatic file response refused an attempt while its safety state was busy. Detection continues; review the original finding before retrying manually.")
		}
		defer lock.Close()
		state, err := readFileResponseState(statePath, now)
		if err != nil {
			csmlog.Warn("automatic file response state unreadable", "err", err)
			return notice("state", "", "Automatic file response is paused because its safety state cannot be read. Repair the state storage; detection continues.")
		}
		// Unknown paths share one budget. Finding text/TenantID must not select a
		// fresh account bucket, and UID alone conflates root-owned tenant files.
		used, failures, pending := fileResponseUsage(state, account)
		if failures >= failureLimit {
			return notice("failures", "", "Automatic file response is paused after repeated action failures in the rolling hour. Detection continues; inspect the action log and recovery copies before manual remediation.")
		}
		if failures+pending >= failureLimit {
			return notice("pending", "", "Automatic file response is paused while earlier file actions use the available failure capacity. Detection continues; review the original finding before manual remediation.")
		}
		if len(state.Attempts) >= hostLimit {
			return notice("host_limit", "", "Automatic file response reached its host limit for the rolling hour. Detection continues; review outstanding findings for manual remediation.")
		}
		if used >= accountLimit {
			return notice("account_limit", account, "Automatic file response reached its account limit for the rolling hour. Other accounts remain eligible; detection continues.")
		}
		state.Attempts = append(state.Attempts, fileResponseAttempt{At: now, Account: account, Failed: true, ID: attemptID, Pending: true})
		activeFileResponses.Store(attemptID, struct{}{})
		if err = writeFileResponseState(statePath, 0600, state); err != nil {
			activeFileResponses.Delete(attemptID)
			csmlog.Warn("automatic file response reservation failed", "err", err)
			return notice("state", "", "Automatic file response is paused because its safety reservation could not be saved. Detection continues.")
		}
		admitted = true
		return nil
	}()
	if !admitted {
		return reserved, nil
	}
	defer activeFileResponses.Delete(attemptID)
	// The caller's snapshot predates budget persistence. Recheck the file after
	// that I/O; the quarantine or cleaner compares its version or content.
	current, err := os.Lstat(path)
	err = fileResponseSourceError(err)
	if err == nil && !sameFileAndSize(info, current) {
		err = refuseFileResponse(errChangedSinceScan)
	}
	if ResponseDryRun(cfg) {
		err = errFileResponseSuppressed
	} else if err == nil {
		err = apply()
	}
	suppressed := errors.Is(err, errFileResponseSuppressed)
	failed := err != nil && !suppressed && !causedOutside(err)
	refused := errors.Is(err, errFileResponseRefused)
	if failed {
		csmlog.Warn("automatic file response failed", "path", path, "err", err)
	} else if refused {
		csmlog.Warn("automatic file response refused", "path", path, "err", err)
	}
	failures, saveErr := finishFileResponseAttempt(lockPath, statePath, attemptID, now, failed, suppressed || refundRefusal && refused)
	if saveErr != nil {
		// The durable reservation remains charged even when outcome persistence
		// fails. Never retry the action or refund its slot based on this error.
		csmlog.Warn("automatic file response outcome save failed", "err", saveErr)
		if suppressed {
			return notice("state", "", "Automatic file response was skipped, but CSM could not release its reservation. It remains charged. Check the safety state storage."), err
		}
		return notice("state", "", "An automatic file response completed but its safety outcome could not be saved. Its reservation remains charged; inspect storage and recovery evidence."), nil
	}
	if failed && failures >= failureLimit {
		return notice("failures", "", "Automatic file response is paused after repeated action failures in the rolling hour. Detection continues; inspect the action log and recovery copies before manual remediation."), err
	}
	return nil, err
}

func acquireFileResponseLock(path string) (*os.File, error) {
	// #nosec G304 -- fixed filename inside the operator-configured state directory.
	lock, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	info, err := lock.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = lock.Close()
		return nil, errors.New("safety lock is not a regular file")
	}
	// #nosec G115 -- an open POSIX file descriptor fits in int.
	if err := waitForFileResponseLock(int(lock.Fd()), 5*time.Second); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return lock, nil
}

func fileResponseUsage(state *fileResponseState, account string) (used, failures, pending int) {
	for _, attempt := range state.Attempts {
		if attempt.Account == account {
			used++
		}
		if !attempt.Failed {
			continue
		}
		if attempt.Pending {
			if _, active := activeFileResponses.Load(attempt.ID); active {
				pending++
				continue
			}
		}
		failures++
	}
	return used, failures, pending
}

func finishFileResponseAttempt(lockPath, statePath, attemptID string, now time.Time, failed, refund bool) (int, error) {
	lock, err := acquireFileResponseLock(lockPath)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	state, err := readFileResponseState(statePath, now)
	if err != nil {
		return 0, err
	}
	index := -1
	for i := range state.Attempts {
		if state.Attempts[i].ID != attemptID {
			continue
		}
		if index >= 0 {
			return 0, errors.New("duplicate safety reservation")
		}
		index = i
	}
	if index < 0 {
		return 0, errors.New("safety reservation disappeared")
	}
	if refund {
		state.Attempts = slices.Delete(state.Attempts, index, index+1)
	} else {
		state.Attempts[index].Pending = false
		state.Attempts[index].Failed = failed
	}
	if err := writeFileResponseState(statePath, 0600, state); err != nil {
		return 0, err
	}
	_, failures, _ := fileResponseUsage(state, "")
	return failures, nil
}

func waitForFileResponseLock(fd int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EINTR) && !errors.Is(err, unix.EWOULDBLOCK) {
			return err
		}
		if !time.Now().Before(deadline) {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func fileResponseLimits(cfg *config.Config) (host, account, failures int) {
	host, account, failures = cfg.AutoResponse.MaxFileActionsPerHour, cfg.AutoResponse.MaxFileActionsPerAccountPerHour, cfg.AutoResponse.MaxFileActionFailuresPerHour
	if host == 0 {
		host = config.DefaultMaxFileActionsPerHour
	}
	if account == 0 {
		account = config.DefaultMaxFileActionsPerAccountPerHour
	}
	if failures == 0 {
		failures = config.DefaultMaxFileActionFailuresPerHour
	}
	return
}

func readFileResponseState(path string, now time.Time) (*fileResponseState, error) {
	// #nosec G304 -- fixed filename inside the operator-owned state directory.
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return &fileResponseState{Version: 1}, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("safety state is not a regular file")
	}
	// Bound corrupted or externally replaced state before decoding.
	const maxSize = 4 << 20
	data, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSize {
		return nil, errors.New("safety state is too large")
	}
	var stored struct {
		Version  int             `json:"version"`
		Attempts json.RawMessage `json:"attempts"`
	}
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, err
	}
	if stored.Version != 1 {
		return nil, errors.New("unknown safety state format")
	}
	if len(stored.Attempts) == 0 {
		return nil, errors.New("safety state is missing reservations")
	}
	// Account and Failed have meaningful zero values. Missing or null fields
	// must not silently turn a charged reservation into an unknown account
	// or a successful action and reopen capacity after state corruption.
	var attempts []struct {
		At      time.Time `json:"at"`
		Account *string   `json:"account"`
		Failed  *bool     `json:"failed"`
		ID      string    `json:"id"`
		Pending bool      `json:"pending"`
	}
	if err := json.Unmarshal(stored.Attempts, &attempts); err != nil {
		return nil, err
	}
	if attempts == nil {
		return nil, errors.New("safety state has null reservations")
	}
	state := &fileResponseState{Version: stored.Version}
	for _, attempt := range attempts {
		if attempt.At.IsZero() {
			return nil, errors.New("safety state has an undated reservation")
		}
		if attempt.Account == nil || attempt.Failed == nil || attempt.Pending && attempt.ID == "" {
			return nil, errors.New("safety state has an incomplete reservation")
		}
		// Future entries remain charged when the clock moves backwards.
		_, active := activeFileResponses.Load(attempt.ID)
		if attempt.At.After(now.Add(-time.Hour)) || attempt.Pending && active {
			state.Attempts = append(state.Attempts, fileResponseAttempt{At: attempt.At, Account: *attempt.Account, Failed: *attempt.Failed, ID: attempt.ID, Pending: attempt.Pending})
		}
	}
	return state, nil
}

var fileResponseNotices = struct {
	sync.Mutex
	last map[string]time.Time
}{last: make(map[string]time.Time)}

// ReleaseSuppressionPause lets dispatch report a read failure when the
// queue dropped its notice. Other causes and later notices keep their slots.
func ReleaseSuppressionPause(cfg *config.Config, notice alert.Finding) {
	if notice.Check != "auto_response_paused" || notice.DedupKey != "suppressions" {
		return
	}
	key := suppressionDir(cfg) + "\x00" + notice.DedupKey
	fileResponseNotices.Lock()
	defer fileResponseNotices.Unlock()
	if fileResponseNotices.last[key].Equal(notice.Timestamp) {
		delete(fileResponseNotices.last, key)
	}
}

// Pause notices must not become a second alert flood during a detector or
// storage failure. Dedup is local (restart reports the pause again), bounded,
// and independent of the safety state so storage failures are reportable.
func fileResponseNotice(statePath string, now time.Time, reason, account, detail string) *alert.Finding {
	// An account-wide detector fault can exhaust many tenant budgets. Emit
	// one host notice per cause, so those warnings cannot spend the alert
	// budget that other non-critical detections need.
	key := statePath + "\x00" + reason
	fileResponseNotices.Lock()
	defer fileResponseNotices.Unlock()
	if last, ok := fileResponseNotices.last[key]; ok && now.Sub(last) < time.Hour {
		return nil
	}
	for k, last := range fileResponseNotices.last {
		if now.Sub(last) >= time.Hour {
			delete(fileResponseNotices.last, k)
		}
	}
	if len(fileResponseNotices.last) >= 1024 {
		// Do not let arbitrary state paths grow daemon memory without a bound.
		// Keep the existing notices suppressed until their window expires.
		return nil
	}
	fileResponseNotices.last[key] = now
	message := "Automatic file response paused"
	switch {
	case reason == "suppressions":
		message = "Automatic response paused"
	case reason == "read_only":
		message = "Automatic file response skipped a file in a read-only directory"
	case account != "":
		message = "Automatic file response paused for accounts at their limit"
	}
	return &alert.Finding{Check: "auto_response_paused", Severity: alert.Warning, Message: message, Details: detail, DedupKey: reason, Timestamp: now}
}
