package checks

import (
	"context"
	"os"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/wpcheck"
)

const (
	// Only a single-account scan can wait for its own downloads. Host-wide
	// scans and file responses use available checksums immediately.
	stockChecksumWait = 15 * time.Second
	stockPollInterval = 500 * time.Millisecond
	// stockJudgeBudget bounds a host with very many flagged files. Findings
	// not judged in time stay.
	stockJudgeBudget = time.Second
)

// stockFileVerdictFunc judges scanned content, named by its SHA-256, against
// the official WordPress release that path belongs to.
type stockFileVerdictFunc func(path, contentSHA256 string) wpcheck.Verdict

// stockFileVerdict is unset until the daemon provides its checksum cache.
var stockFileVerdict atomic.Pointer[stockFileVerdictFunc]

// SetStockFileVerdict supplies the checksum comparison of the realtime path.
func SetStockFileVerdict(fn func(path, contentSHA256 string) wpcheck.Verdict) {
	if fn == nil {
		stockFileVerdict.Store(nil)
		return
	}
	verdict := stockFileVerdictFunc(fn)
	stockFileVerdict.Store(&verdict)
}

// stockVerdictOf is the verdict for content already hashed. Without the hash
// or the cache nothing is known.
func stockVerdictOf(path, contentSHA256 string) wpcheck.Verdict {
	judge := stockFileVerdict.Load()
	if judge == nil || path == "" || contentSHA256 == "" {
		return wpcheck.VerdictUnknown
	}
	return (*judge)(path, contentSHA256)
}

// dropStockFindings removes content findings on files that are byte for byte
// the official release, as realtime does before it analyzes a file. Findings
// about anything else than the scanned bytes stay: a stock file can still be
// writable, misplaced or named like a webshell. wait is how long checksums
// that are being fetched may hold up the caller.
func dropStockFindings(ctx context.Context, findings []alert.Finding, wait time.Duration) []alert.Finding {
	if stockFileVerdict.Load() == nil {
		return findings
	}
	type scanned struct{ path, digest string }
	stock := make(map[scanned]bool)
	// Give each account its first lookup before any gets a second. Keep
	// report order independent of the order in which files are checked.
	var rounds [][]scanned
	counts := make(map[string]int)
	var roots []string
	for _, f := range findings {
		s := scanned{f.FilePath, f.ContentSHA256}
		if _, known := stock[s]; known || !IsContentReverifiable(f.Check) || s.path == "" || s.digest == "" {
			continue
		}
		stock[s] = false
		account := f.TenantID
		if account == "" && len(findings) > 1 {
			if roots == nil {
				roots = AccountHomeRoots()
			}
			_, account, _ = accountRootOfAt(s.path, roots)
		}
		i := counts[account]
		if i == len(rounds) {
			rounds = append(rounds, nil)
		}
		rounds[i] = append(rounds[i], s)
		counts[account]++
	}
	if len(rounds) == 0 {
		return findings
	}

	ctx, cancel := context.WithTimeout(ctx, max(stockJudgeBudget, wait))
	defer cancel()
	giveUp := time.Now().Add(wait)
	for {
		var waiting []scanned
		for _, round := range rounds {
			if ctx.Err() != nil {
				break
			}
			for _, s := range round {
				if ctx.Err() != nil {
					break
				}
				verdict := stockVerdictOf(s.path, s.digest)
				if ctx.Err() != nil {
					break
				}
				switch verdict {
				case wpcheck.VerdictVerified:
					stock[s] = true
				case wpcheck.VerdictPending:
					if wait > 0 {
						waiting = append(waiting, s)
					}
				}
			}
		}
		if len(waiting) == 0 || ctx.Err() != nil || time.Until(giveUp) <= stockPollInterval {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(stockPollInterval):
		}
		if !time.Now().Before(giveUp) {
			break
		}
		rounds = [][]scanned{waiting}
	}

	var kept []alert.Finding
	dropped, example := 0, ""
	for _, f := range findings {
		if IsContentReverifiable(f.Check) && stock[scanned{f.FilePath, f.ContentSHA256}] {
			dropped++
			example = f.FilePath
			continue
		}
		kept = append(kept, f)
	}
	if dropped > 0 {
		csmlog.Info("content findings on official WordPress files dropped", "count", dropped, "example", example)
	}
	return kept
}

// stockRecheck settles a re-check on the content the file has now. ok is false
// when the checksums cannot settle it; note says why when that will change.
func stockRecheck(path, contentSHA256 string, info os.FileInfo, pin *sitePin) (res VerifyResult, note string, ok bool) {
	switch stockVerdictOf(path, contentSHA256) {
	case wpcheck.VerdictVerified:
		now, err := osFS.Lstat(path)
		if err != nil || !SameFileVersion(info, now) || pin.stillAt(path, info) != nil {
			return VerifyResult{Detail: "file changed during verification"}, "", true
		}
		return VerifyResult{Checked: true, Resolved: true,
			Detail: "file matches the official wordpress.org release byte for byte: " + path}, "", true
	case wpcheck.VerdictPending:
		return VerifyResult{}, "; official wordpress.org checksums are not available yet", false
	}
	return VerifyResult{}, "", false
}

// verifyRealtimePHPContent re-checks the PHP content findings only realtime
// can produce. Their classifier does not run here, so an official file or an
// absent one is all that settles them.
func verifyRealtimePHPContent(in VerifyInput) VerifyResult {
	roots := effectiveFixRoots(fixQuarantineAllowedRoots, quarantineExtraRoots...)
	res := in.Site.verifyPathAbsent(in.Path, roots)
	if !res.Checked || res.Resolved || stockFileVerdict.Load() == nil {
		return res
	}
	clean, info, exists, pin, err := in.Site.lookup(in.Path, roots)
	if err != nil {
		return res
	}
	defer pin.close()
	if !exists || !info.Mode().IsRegular() {
		return res
	}
	stock, note, ok := stockRecheck(clean, FileContentSHA256(clean), info, pin)
	if ok {
		return stock
	}
	res.Detail += note
	return res
}
