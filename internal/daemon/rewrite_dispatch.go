package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

type fileRewrites map[string]*alert.Finding

// Keep the newest direct observation for a key with a verified rewrite.
// The receipt follows the rewrite even when an ordinary report arrived
// later. The untouched batch remains available for audit.
func currentFileReports(batch []alert.Finding) ([]alert.Finding, fileRewrites) {
	type report struct {
		index int
		at    time.Time
	}
	var selected map[string]report
	for i := range batch {
		f := &batch[i]
		if f.FileRewriteAt.IsZero() || f.ScanCarryForward {
			continue
		}
		if selected == nil {
			selected = make(map[string]report)
		}
		key := f.Key()
		if !f.FileRewriteAt.Before(selected[key].at) {
			selected[key] = report{i, f.FileRewriteAt}
		}
	}
	if selected == nil {
		return batch, nil
	}
	for i := range batch {
		f := &batch[i]
		if f.FilePath == "" || f.ScanCarryForward {
			continue
		}
		key := f.Key()
		if r, ok := selected[key]; ok && f.Timestamp.After(batch[r.index].Timestamp) {
			selected[key] = report{i, r.at}
		}
	}
	current := make([]alert.Finding, 0, len(batch))
	rewrites := make(fileRewrites)
	for i, f := range batch {
		if r, ok := selected[f.Key()]; ok {
			if i != r.index {
				continue
			}
			f.FileRewriteAt = r.at
			path := filepath.Clean(f.FilePath)
			if prev := rewrites[path]; prev == nil || f.Timestamp.After(prev.Timestamp) {
				rewrites[path] = &batch[i]
			}
		}
		current = append(current, f)
	}
	return current, rewrites
}

// A response on an earlier write does not cover the rewrite. Keep the
// other checks from the same event, even when they reported first.
// A restart loses the shared response pointer but retains the digest.
func (r fileRewrites) phpSources(sources []alert.Finding) []alert.Finding {
	if len(r) == 0 {
		return sources
	}
	return slices.DeleteFunc(sources, func(f alert.Finding) bool {
		if f.FilePath == "" {
			return false
		}
		current := r[filepath.Clean(f.FilePath)]
		if current == nil || f.Timestamp.After(current.Timestamp) {
			return false
		}
		if f.RealtimeFileResponse != nil && current.RealtimeFileResponse != nil {
			return f.RealtimeFileResponse != current.RealtimeFileResponse
		}
		// Equal bytes on replay can still belong to different writers.
		if f.Check == current.Check && !f.AutoFileResponseEvaluated && f.Timestamp.Before(current.Timestamp) {
			return true
		}
		if f.ContentSHA256 != "" && current.ContentSHA256 != "" {
			return f.ContentSHA256 != current.ContentSHA256
		}
		return f.Timestamp.Before(current.Timestamp)
	})
}

func (d *Daemon) recordShutdownHistory(batch []alert.Finding) {
	if !slices.ContainsFunc(batch, func(f alert.Finding) bool { return !f.FileRewriteAt.IsZero() }) {
		d.store.AppendHistory(batch)
		return
	}
	// Park the batch even on failure. Only a committed history write
	// lets replay skip the rewrite row while still running notifications.
	err := d.store.AppendHistoryDurable(batch)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] Could not record shutdown history: %v\n", ts(), err)
	}
	for i := range batch {
		batch[i].RewriteHistorySaved = err == nil && !batch[i].FileRewriteAt.IsZero()
	}
}

func missingRewriteHistory(findings []alert.Finding) []alert.Finding {
	saved := func(f alert.Finding) bool { return !f.FileRewriteAt.IsZero() && f.RewriteHistorySaved }
	if !slices.ContainsFunc(findings, saved) {
		return findings
	}
	return slices.DeleteFunc(slices.Clone(findings), saved)
}
