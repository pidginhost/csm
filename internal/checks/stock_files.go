package checks

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/wpcheck"
)

const (
	// stockChecksumWait is how long a scan waits for checksums it is the first
	// to need. A plugin release downloads within seconds; a finding that is
	// still open afterwards clears on the re-check before the next deep scan.
	stockChecksumWait = 15 * time.Second
	stockPollInterval = 500 * time.Millisecond
	// stockJudgeBudget bounds a host with very many flagged files. Findings
	// not judged in time stay.
	stockJudgeBudget = time.Minute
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
	var pending []scanned
	for _, f := range findings {
		s := scanned{f.FilePath, f.ContentSHA256}
		if _, known := stock[s]; known || !IsContentReverifiable(f.Check) || s.path == "" || s.digest == "" {
			continue
		}
		stock[s] = false
		pending = append(pending, s)
	}
	if len(pending) == 0 {
		return findings
	}

	ctx, cancel := context.WithTimeout(ctx, stockJudgeBudget)
	defer cancel()
	giveUp := time.Now().Add(wait)
	for {
		var waiting []scanned
		for _, s := range pending {
			if ctx.Err() != nil {
				break
			}
			switch stockVerdictOf(s.path, s.digest) {
			case wpcheck.VerdictVerified:
				stock[s] = true
			case wpcheck.VerdictPending:
				waiting = append(waiting, s)
			}
		}
		pending = waiting
		if len(pending) == 0 || ctx.Err() != nil || !time.Now().Before(giveUp) {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(stockPollInterval):
		}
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
func stockRecheck(path, contentSHA256 string) (res VerifyResult, note string, ok bool) {
	switch stockVerdictOf(path, contentSHA256) {
	case wpcheck.VerdictVerified:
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
	if !res.Checked || res.Resolved {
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
	stock, note, ok := stockRecheck(clean, FileContentSHA256(clean))
	if ok {
		return stock
	}
	res.Detail += note
	return res
}
