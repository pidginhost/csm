package daemon

import (
	"crypto/sha256"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/checks"
	csmlog "github.com/pidginhost/csm/internal/log"
)

// siteProblemsShown bounds the problems one log line spells out; csm doctor
// lists them.
const siteProblemsShown = 3

// siteProblemLog records why site discovery may miss sites. Every scan
// repeats discovery, so it writes only when the set of problems changes.
type siteProblemLog struct {
	warn, info func(msg string, args ...any)

	mu      sync.Mutex
	writing bool
	latest  siteProblemReport
}

type siteProblemReport struct {
	digest   [sha256.Size]byte
	count    int
	complete bool
	first    string
}

func newSiteProblemLog() *siteProblemLog {
	return &siteProblemLog{warn: csmlog.Warn, info: csmlog.Info}
}

// A single path or directive can be longer than a log line.
func siteLogText(text string) string {
	const limit = 512
	if len(text) <= limit {
		return text
	}
	end := limit - 3
	for !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end] + "..."
}

// Compare the full set, including changes outside the displayed sample.
// Retain only a digest and the bounded sample between discoveries.
func (l *siteProblemLog) observe(snap checks.SiteRoots) {
	var set [sha256.Size]byte
	var first []string
	if len(snap.Issues) > 0 {
		entries := make([]string, 0, len(snap.Issues))
		for _, issue := range snap.Problems() {
			message := issue.Message()
			if len(first) < siteProblemsShown {
				first = append(first, siteLogText(message))
			}
			entries = append(entries, string(rune(issue.Severity))+message)
		}
		slices.Sort(entries)
		hash := sha256.New()
		if snap.Complete {
			hash.Write([]byte{1})
		}
		for _, entry := range entries {
			hash.Write([]byte(entry))
			hash.Write([]byte{'\n'})
		}
		hash.Sum(set[:0])
	}
	report := siteProblemReport{digest: set, count: len(snap.Issues), complete: snap.Complete, first: strings.Join(first, "; ")}

	// A slower logger must not print a warning after its recovery. The
	// active writer picks up the latest change without queuing snapshots.
	l.mu.Lock()
	if l.latest.digest == report.digest {
		l.mu.Unlock()
		return
	}
	l.latest = report
	if l.writing {
		l.mu.Unlock()
		return
	}
	l.writing = true
	for {
		l.mu.Unlock()
		if report.count == 0 {
			l.info("web server site discovery problems resolved")
		} else {
			l.warn("web server site discovery problems; run csm doctor for the fixes", "count", report.count, "complete", report.complete, "first", report.first)
		}
		l.mu.Lock()
		if report.digest == l.latest.digest {
			l.writing = false
			l.mu.Unlock()
			return
		}
		report = l.latest
	}
}
