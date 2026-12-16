package daemon

import "github.com/pidginhost/csm/internal/alert"

// sensitiveWrites folds the writes one process makes to one file. The first
// is evaluated at once, the rest once per flush against the file as it then
// is, and the finished file once more when the writer pauses. Evaluating
// every write(2) let a script that writes a file in thousands of pieces fill
// the event queue, which then lost other files' events. Only the monitor's
// event loop uses it.
type sensitiveWrites map[SensitiveFileEvent]*sensitiveWrite

type sensitiveWrite struct {
	last    alert.Finding // last one sent; zero before one is
	pending bool          // wrote since the last evaluation
	folded  bool          // wrote more than once
}

// sensitiveEvaluate sends a finding for the write ev unless it repeats last,
// and returns the last one sent. settled marks a writer that has paused.
type sensitiveEvaluate func(ev SensitiveFileEvent, last alert.Finding, settled bool) alert.Finding

func (w sensitiveWrites) add(ev SensitiveFileEvent, evaluate sensitiveEvaluate) {
	if cur, ok := w[ev]; ok {
		cur.pending = true
		return
	}
	w[ev] = &sensitiveWrite{last: evaluate(ev, alert.Finding{}, false)}
}

// flush evaluates the writers that wrote since the last flush. It settles and
// forgets the others, so their next write is evaluated at once again.
func (w sensitiveWrites) flush(evaluate sensitiveEvaluate) {
	for ev, cur := range w {
		if cur.pending {
			cur.pending, cur.folded = false, true
			cur.last = evaluate(ev, cur.last, false)
			continue
		}
		if cur.folded {
			evaluate(ev, cur.last, true)
		}
		delete(w, ev)
	}
}

// settle finishes every writer now.
func (w sensitiveWrites) settle(evaluate sensitiveEvaluate) {
	w.flush(evaluate)
	w.flush(evaluate)
}

// sensitiveWriteRepeats reports that f adds nothing to last, the finding
// already sent for its writer. While the writer goes on, changing content
// alone adds nothing; once it has settled, content last did not carry does.
func sensitiveWriteRepeats(last, f alert.Finding, settled bool) bool {
	return last.Check != "" && f.Severity == last.Severity && f.Message == last.Message && f.Details == last.Details &&
		(!settled || f.DedupKey == last.DedupKey)
}
