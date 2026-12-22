package daemon

import (
	"slices"
	"strings"
	"sync"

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

	mu   sync.Mutex
	last string
}

func newSiteProblemLog() *siteProblemLog {
	return &siteProblemLog{warn: csmlog.Warn, info: csmlog.Info}
}

// observe takes problem text as is: discovery already escaped it.
func (l *siteProblemLog) observe(snap checks.SiteRoots) {
	var messages []string
	for _, issue := range snap.Problems() {
		messages = append(messages, issue.Message())
	}
	sorted := slices.Clone(messages)
	slices.Sort(sorted)
	set := strings.Join(sorted, "\n")

	l.mu.Lock()
	defer l.mu.Unlock()
	if set == l.last {
		return
	}
	l.last = set
	if len(messages) == 0 {
		l.info("web server site discovery problems resolved")
		return
	}
	l.warn("web server site discovery problems; run csm doctor for the fixes", "count", len(messages), "complete", snap.Complete,
		"first", strings.Join(messages[:min(len(messages), siteProblemsShown)], "; "))
}
