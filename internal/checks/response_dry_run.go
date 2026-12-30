package checks

import (
	"cmp"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	csmlog "github.com/pidginhost/csm/internal/log"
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
	mu     sync.Mutex
	now    func() time.Time
	seen   map[string]responsePreview
	warned time.Time
	judged fileResponseState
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

func (m *responsePreviewMemory) known(key, version string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.knownLocked(key, version, m.now())
}

// add reports whether key is due. A full memory drops only expired entries:
// clearing it would let a host with many open findings rewrite every preview
// per batch and push real actions out of the log.
func (m *responsePreviewMemory) add(key, refused string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if m.knownLocked(key, refused, now) {
		return false
	}
	if _, ok := m.seen[key]; !ok && len(m.seen) >= responsePreviewLimit {
		for k, last := range m.seen {
			if now.Sub(last.at) >= responsePreviewRepeat {
				delete(m.seen, k)
			}
		}
		if len(m.seen) >= responsePreviewLimit {
			if m.warned.IsZero() || now.Sub(m.warned) >= responsePreviewRepeat {
				m.warned = now
				csmlog.Warn("too many dry run previews, not recording new ones", "limit", responsePreviewLimit)
			}
			return false
		}
	}
	m.seen[key] = responsePreview{at: now, refused: refused}
	return true
}

// mayJudge limits reading and judging content to the rate at which live
// responses may act. Without it one account could hold up scans and alert
// delivery with hard links to a file that is slow to judge.
func (m *responsePreviewMemory) mayJudge(cfg *config.Config, path string) bool {
	hostLimit, accountLimit, _ := fileResponseLimits(cfg)
	_, account, _ := accountRootOf(path)
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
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
	writePreview(rec.Op+"\x00"+rec.Target+"\x00"+rec.ActorDetail, rec)
}

func writePreview(key string, rec actionlog.Record) {
	if !responsePreviews.add(key, "") {
		return
	}
	rec.Result = actionlog.DryRun
	actionlog.Write(rec)
}

// previewFileResponse records the change planned for path unless the live
// response would refuse the file before spending any budget. judge reads the
// content and returns the operation a live run would end with, or "" when it
// would leave this version of the file alone; nil means planned.
func previewFileResponse(f *alert.Finding, path string, info os.FileInfo, planned, reason string, judge func() (op, reason string, err error)) {
	// Reading and judging can cost seconds for a hostile file.
	key := planned + "\x00" + path
	version := fileResponseIdentity(info)
	if responsePreviews.known(key, version) || !info.Mode().IsRegular() || fileResponseInJail(path) || fileResponseReadOnly(path) {
		return
	}
	rec := actionlog.Record{Op: planned, Target: path, Reason: reason, FindingID: alert.FindingID(*f)}
	if judge != nil {
		op, why, err := judge()
		if err != nil {
			return
		}
		if op == "" {
			responsePreviews.add(key, version)
			return
		}
		rec.Op, rec.Reason = op, cmp.Or(why, reason)
	}
	writePreview(key, rec)
}

// previewQuarantine runs the checks of an admitted quarantine attempt that
// change nothing.
func previewQuarantine(cfg *config.Config, f *alert.Finding, path string, info os.FileInfo, clean bool, readContent func() (judgedContent, error)) {
	const move, repair = "respond.quarantine_file", "respond.clean_file"
	planned := move
	if clean {
		planned = repair
	}
	previewFileResponse(f, path, info, planned, cmp.Or(f.Message, f.Check), func() (string, string, error) {
		if !responsePreviews.mayJudge(cfg, path) {
			return "", "", errFileResponseSuppressed
		}
		if _, err := readContent(); err != nil {
			return "", "", err
		}
		pin, err := pinYARAResponse(cfg, *f, clean)
		if err != nil {
			return "", "", err
		}
		pin.close()
		if !clean {
			return move, "", nil
		}
		target, data, err := readCleanTarget(path)
		if err != nil {
			return "", "", err
		}
		_, removals, refusal := cleanedContent(target, data)
		switch {
		case refusal == nil:
			return repair, strings.Join(removals, "; "), nil
		case removesWholeFile(refusal):
			return move, "", nil
		}
		return "", "", nil
	})
}

// Dispatch hands a database finding to the responder only when it is new. The
// ones a dry run previewed get one more turn when the host goes live.
var previewedDatabase = struct {
	sync.Mutex
	keys map[string]bool
}{keys: make(map[string]bool)}

func rememberDatabasePreview(f alert.Finding) {
	previewedDatabase.Lock()
	defer previewedDatabase.Unlock()
	if len(previewedDatabase.keys) < responsePreviewLimit {
		previewedDatabase.keys[f.Key()] = true
	}
}

// TakePreviewedDatabaseFindings returns the findings whose database response
// was only previewed and that fresh does not already hold. It returns each
// once, and none in dry run.
func TakePreviewedDatabaseFindings(cfg *config.Config, findings, fresh []alert.Finding) []alert.Finding {
	if ResponseDryRun(cfg) {
		return nil
	}
	previewedDatabase.Lock()
	defer previewedDatabase.Unlock()
	if len(previewedDatabase.keys) == 0 {
		return nil
	}
	for _, f := range fresh {
		delete(previewedDatabase.keys, f.Key())
	}
	var pending []alert.Finding
	for _, f := range findings {
		if key := f.Key(); previewedDatabase.keys[key] {
			delete(previewedDatabase.keys, key)
			pending = append(pending, f)
		}
	}
	return pending
}
