package daemon

import (
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

// Keep the newest direct observation for a key with a verified rewrite.
// The receipt follows the rewrite even when an ordinary report arrived
// later. The untouched batch remains available for audit.
func currentFileReports(batch []alert.Finding) []alert.Finding {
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
		return batch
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
	for i, f := range batch {
		if r, ok := selected[f.Key()]; ok {
			if i != r.index {
				continue
			}
			f.FileRewriteAt = r.at
		}
		current = append(current, f)
	}
	return current
}

func (d *Daemon) recordShutdownHistory(batch []alert.Finding) {
	// A later drain can supply a rewrite for an ordinary report's key.
	// Keep each direct report's own result until replay selects a row.
	direct := func(f alert.Finding) bool { return f.FilePath != "" && !f.ScanCarryForward }
	if !slices.ContainsFunc(batch, direct) {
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
		batch[i].RewriteHistorySaved = err == nil && direct(batch[i])
	}
}

func missingRewriteHistory(findings []alert.Finding) []alert.Finding {
	saved := func(f alert.Finding) bool { return !f.FileRewriteAt.IsZero() && f.RewriteHistorySaved }
	if !slices.ContainsFunc(findings, saved) {
		return findings
	}
	return slices.DeleteFunc(slices.Clone(findings), saved)
}
