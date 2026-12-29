package checks

import (
	"context"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"sync"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/state"
)

const phishingCursorKey = "_phishing_cursor"

type webScanProgressKey struct{}

// A directory read can outlive even the deadline drain. Publish only whole
// accounts to the runner while the check works on the next one. Findings in
// the published prefix are immutable. The worker only appends.
type webScanProgress struct {
	mu sync.Mutex

	// A partial inventory can omit a nested site. In that case even a
	// completed parent is insufficient evidence to clear an old finding.
	roots    map[string]string // directory to account
	done     map[string]bool
	findings []alert.Finding

	next     string
	exposure *exposureCursor
	// positions holds the per-file positions of the finished accounts. The
	// worker keeps changing its own copy.
	positions map[string]int
}

func withWebScanProgress(ctx context.Context, owner string, st *state.Store) (context.Context, *webScanProgress) {
	if st == nil || st.Baselining() || owner != "phishing" && owner != "exposed_files" {
		return ctx, nil
	}
	p := &webScanProgress{done: make(map[string]bool)}
	return context.WithValue(ctx, webScanProgressKey{}, p), p
}

func webScanFrom(ctx context.Context) *webScanProgress {
	p, _ := ctx.Value(webScanProgressKey{}).(*webScanProgress)
	return p
}

func (p *webScanProgress) inventory(roots map[string]string) {
	p.mu.Lock()
	p.roots = roots
	p.mu.Unlock()
}

// If the account about to start takes the rest of the check, begin with next.
func (p *webScanProgress) start(next string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.next = next
	p.mu.Unlock()
}

func (p *webScanProgress) finish(account string, findings []alert.Finding) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.done[account] = true
	p.findings = findings
	p.mu.Unlock()
}

func (p *webScanProgress) keepPositions(at map[string]int) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.positions = maps.Clone(at)
	p.mu.Unlock()
}

// snapshot runs once in the caller, independent of any late worker. An
// ordinary return supplies the full results, including the last account's
// partial findings. Only a stuck worker needs the earlier prefix.
func (p *webScanProgress) snapshot(owner string, st *state.Store, timedOut, returned bool) (save func(), scopes map[string]bool, prefix []alert.Finding) {
	if p == nil {
		return nil, nil, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	next := p.next
	if owner == "exposed_files" {
		if cursor := p.exposure; returned && cursor != nil {
			save = func() { storeExposureCursor(st, cursor) }
		} else if next != "" {
			// The unfinished worker still owns its per-file positions.
			// Keep those of the accounts it finished.
			positions := p.positions
			save = func() {
				cursor := loadExposureCursor(st)
				cursor.Account = next
				if positions != nil {
					cursor.At = positions
				}
				storeExposureCursor(st, cursor)
			}
		}
	} else if next != "" || !timedOut && p.roots != nil {
		if !timedOut {
			next = ""
		}
		save = func() { storePhishingCursor(st, next) }
	}
	if timedOut && len(p.done) != 0 && len(p.roots) != 0 {
		scopes = state.WebFileScopes(p.roots, p.done)
	}
	if !returned {
		prefix = slices.Clone(p.findings)
	}
	return save, scopes, prefix
}

func storePhishingCursor(st *state.Store, next string) {
	var err error
	if next != "" {
		// JSON alone would change non-UTF-8 directory names on restart.
		err = st.SetRawAndSave(phishingCursorKey, strconv.Quote(next))
	} else if _, ok := st.GetRaw(phishingCursorKey); ok {
		err = st.DeleteRawAndSave(phishingCursorKey)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "phishing: cursor write: %v\n", err)
	}
}
