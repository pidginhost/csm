package checks

import (
	"errors"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/state"
)

// A preview only says what CSM would do. It must leave no evaluated mark,
// budget use, dismissal or finding, so that the live response can still act on
// the same report. Live code never reads the memory below.

const (
	responsePreviewRepeat = 24 * time.Hour
	responsePreviewLimit  = 4096
)

// errResponsePreview stops an action at its last step in dry run.
var errResponsePreview = errors.New("automatic response is in dry run")

// ResponseDryRun reports whether automatic response may only preview. A reload
// can turn dry run on while a scan or a queued response still holds the old
// config, so both have to allow a change.
func ResponseDryRun(cfg *config.Config) bool {
	for _, policy := range []*config.Config{cfg, config.Active()} {
		if policy != nil && policy.AutoResponseDryRunEnabled() {
			return true
		}
	}
	return false
}

// Scans report an open finding again every few minutes. Record each preview
// once a day, and judge a file the cleaner refuses again only when it changed.
type responsePreviewMemory struct {
	mu         sync.Mutex
	now        func() time.Time
	seen       map[string]responsePreview
	warned     time.Time
	nextExpiry time.Time
	judged     fileResponseState
	judging    sync.Map
}

type responsePreview struct {
	at time.Time
	// refused is the file version that needed no action, or empty when a
	// preview was recorded.
	refused string
}

func newResponsePreviewMemory(now func() time.Time) *responsePreviewMemory {
	return &responsePreviewMemory{now: now, seen: make(map[string]responsePreview)}
}

var responsePreviews = newResponsePreviewMemory(time.Now)

func (m *responsePreviewMemory) knownLocked(key, version string, now time.Time) bool {
	last, ok := m.seen[key]
	return ok && now.Sub(last.at) < responsePreviewRepeat && (last.refused == "" || last.refused == version)
}

// A full memory drops only expired entries. Don't rescan the entire map
// under the shared lock for every subsequent finding.
func (m *responsePreviewMemory) roomLocked(key string, now time.Time) bool {
	if _, ok := m.seen[key]; ok || len(m.seen) < responsePreviewLimit {
		return true
	}
	if !now.Before(m.nextExpiry) {
		m.nextExpiry = now.Add(responsePreviewRepeat)
		for k, last := range m.seen {
			if expiry := last.at.Add(responsePreviewRepeat); !expiry.After(now) {
				delete(m.seen, k)
			} else if expiry.Before(m.nextExpiry) {
				m.nextExpiry = expiry
			}
		}
		if len(m.seen) < responsePreviewLimit {
			return true
		}
	}
	if m.warned.IsZero() || now.Sub(m.warned) >= responsePreviewRepeat {
		m.warned = now
		csmlog.Warn("too many dry run previews, not recording new ones", "limit", responsePreviewLimit)
	}
	return false
}

func (m *responsePreviewMemory) add(key, refused string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if m.knownLocked(key, refused, now) || !m.roomLocked(key, now) {
		return false
	}
	m.seen[key] = responsePreview{at: now, refused: refused}
	return true
}

// mayJudge limits reading and judging content to the rate at which live
// responses may act. Without it one account could hold up scans and alert
// delivery with hard links to a file that is slow to judge.
func (m *responsePreviewMemory) mayJudge(cfg *config.Config, op, path, account string, info os.FileInfo) bool {
	hostLimit, accountLimit, _ := fileResponseLimits(cfg)
	if account == "" {
		_, account, _ = accountRootOf(path)
	}
	key := op + "\x00" + path
	var version string
	if info != nil {
		version = fileResponseIdentity(info)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if m.knownLocked(key, version, now) || !m.roomLocked(key, now) {
		return false
	}
	m.judged.Attempts = slices.DeleteFunc(m.judged.Attempts, func(a fileResponseAttempt) bool { return now.Sub(a.At) >= time.Hour })
	used, _, _ := fileResponseUsage(&m.judged, account)
	if len(m.judged.Attempts) >= hostLimit || used >= accountLimit {
		return false
	}
	m.judged.Attempts = append(m.judged.Attempts, fileResponseAttempt{At: now, Account: account})
	return true
}

// RecordPreview records what automatic response would have done to
// rec.Target, at most once a day.
func RecordPreview(rec actionlog.Record) {
	key := rec.Op + "\x00" + rec.Target
	if rec.ActorDetail != "" {
		key += "\x00" + rec.ActorDetail
	}
	writePreview(key, rec)
}

func writePreview(key string, rec actionlog.Record) {
	if !responsePreviews.add(key, "") {
		return
	}
	rec.Result = actionlog.DryRun
	actionlog.Write(rec)
}

// Account configuration and loader rewrites require ordinary files
// whose ownership and permissions can be preserved.
func previewFileResponse(f *alert.Finding, path string, info os.FileInfo, reason string) {
	if !info.Mode().IsRegular() || fileResponseInJail(path) || fileResponseReadOnly(path) {
		return
	}
	if _, _, err := ownerFromInfo(info); err != nil || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return
	}
	RecordPreview(actionlog.Record{Op: "respond.clean_file", Target: path, Reason: reason, FindingID: alert.FindingID(*f)})
}

// A batch reads the file itself. An inline detector supplies the check
// against the bytes it saw. Neither should wait for another preview.
func previewQuarantine(cfg *config.Config, f *alert.Finding, path string, info os.FileInfo, inline func() (judgedContent, error)) {
	const move = "respond.quarantine_file"
	if !info.Mode().IsRegular() || f.RealtimeFileResponse != nil && f.RealtimeFileResponse.Load() {
		return
	}
	if f.Check == "signature_match_realtime" && (info.Size() < minRealtimeMatchBytes || !RealtimeQuarantineCategory(extractCategory(f.Details))) {
		return
	}
	if _, busy := responsePreviews.judging.LoadOrStore(path, struct{}{}); busy {
		return
	}
	defer responsePreviews.judging.Delete(path)
	if !responsePreviews.mayJudge(cfg, move, path, "", info) || fileResponseInJail(path) || fileResponseReadOnly(path) {
		return
	}

	var scanned judgedContent
	var err error
	clean := false
	if inline != nil {
		if yaraMatchChecks[f.Check] && ShouldCleanInsteadOfQuarantine(path) {
			return
		}
		scanned, err = inline()
	} else {
		var removed RemovedFile
		if f.Check == RemovedFileRestoredCheck {
			removed, info = restoredFileResponseInfo(path, f.DedupKey, info)
			if info == nil {
				return
			}
			clean = removed.Action == "clean"
		} else {
			clean = f.Check != "signature_match_realtime" && ShouldCleanInsteadOfQuarantine(path)
		}
		scanned, err = responseContent(*f, path, info, removed)
	}
	if err != nil {
		return
	}
	pin, err := pinYARAResponse(cfg, *f, clean)
	if err != nil {
		return
	}
	defer pin.close()
	// A plugin can turn out to need either a repair or a move. Both
	// outcomes belong to the same preview.
	key := move + "\x00" + path
	// Messages and removal descriptions can quote the file itself.
	rec := actionlog.Record{Op: move, Target: path, Reason: f.Check, FindingID: alert.FindingID(*f)}
	if !clean {
		// With no event descriptor or full digest, the move itself would
		// check that the path still names the inspected bytes.
		if len(scanned.head) != 0 && (scanned.identity == "" || isConfirmedPHPResponseCheck(f.Check)) {
			target, openErr := openCleanTarget(path)
			if openErr != nil {
				return
			}
			defer target.Close()
			if !sameFileAndSize(info, target.Info) || requireScannedHead(target.File, scanned.head) != nil {
				return
			}
		}
		writePreview(key, rec)
		return
	}
	var target *cleanTarget
	if pin == nil {
		target, err = openCleanTarget(path)
	} else {
		target, err = pin.open(path, info)
	}
	if err != nil {
		return
	}
	defer target.Close()
	if !sameFileAndSize(info, target.Info) || scanned.identity == "" && !sameContentShape(info, target.Info) {
		return
	}
	data, err := target.readForClean()
	if err != nil || scanned.identity != "" && contentIdentity(target.Info, hashBytes(data)) != scanned.identity {
		return
	}
	_, _, refusal := cleanedContent(target.Path, data)
	if refusal == nil {
		rec.Op = "respond.clean_file"
	} else if !removesWholeFile(refusal) {
		responsePreviews.add(key, fileResponseIdentity(info))
		return
	}
	writePreview(key, rec)
}

// State keeps the first report per key. A responder may see a later
// unmuted report instead, so both need the same preview status.
func TrackResponsePreviews(cfg *config.Config, findings []alert.Finding) {
	receipts := make(map[string]*atomic.Bool)
	for i, f := range findings {
		findings[i].AutoResponsePreviewed = nil
		if !cfg.AutoResponse.Enabled {
			continue
		}
		file := cfg.AutoResponse.QuarantineFiles && (autoQuarantineChecks[f.Check] || realtimePHPChecks[f.Check]) && !cfg.ObserveMode()
		process := cfg.AutoResponse.KillProcesses && autoKillCheck(f.Check)
		if f.Severity == alert.Critical && (file || process) || cfg.AutoResponse.CleanDatabase && databaseResponseCheck(f.Check) {
			key := f.Key()
			if receipts[key] == nil {
				receipts[key] = new(atomic.Bool)
			}
			findings[i].AutoResponsePreviewed = receipts[key]
		}
	}
}

func rememberResponsePreview(f alert.Finding) {
	if f.AutoResponsePreviewed != nil {
		f.AutoResponsePreviewed.Store(true)
	}
}

// TakePreviewedResponses hands the report in this batch to the live
// responders once. The normal alert filter still controls notifications.
func TakePreviewedResponses(cfg *config.Config, st *state.Store, findings, fresh []alert.Finding) []alert.Finding {
	if ResponseDryRun(cfg) || !cfg.AutoResponse.Enabled {
		return nil
	}
	var pending []alert.Finding
	var newKeys map[string]bool
	for _, f := range findings {
		if f.AutoResponsePreviewed == nil || !st.TakeResponsePreview(f) {
			continue
		}
		if newKeys == nil {
			newKeys = make(map[string]bool, len(fresh))
			for _, other := range fresh {
				newKeys[other.Key()] = true
			}
		}
		if !newKeys[f.Key()] {
			pending = append(pending, f)
		}
	}
	return pending
}
