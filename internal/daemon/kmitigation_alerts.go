package daemon

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/kmitigation"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/queuehealth"
)

// kmitigationAlertWindow bounds findings per (uid, verdict, class): the
// first event reports at once, the rest of the window folds into one summary.
const kmitigationAlertWindow = time.Minute

// kmitigationSummaryProcs caps how many distinct processes a summary names.
const kmitigationSummaryProcs = 8

type coalesceKey struct {
	uid     uint32
	refused bool
	class   uint8
}

type coalesceState struct {
	windowStart time.Time
	pending     *alert.Finding // first finding that the ingest queue could not accept
	suppressed  uint64
	last        kmitigation.Event
	procs       []mitigationProcess
	otherProcs  uint64 // repeats from processes beyond the cap
}

type mitigationProcess struct {
	pid  uint32
	comm string
}

// mitigationAlerts turns one mitigation's kernel events into findings. A loop
// on a hooked call reaches the program once per attempt, so only the first
// event per (uid, verdict, class) and window reaches the shared alert
// channel; the rest fold into one summary. Only the consumer goroutine uses
// it.
type mitigationAlerts struct {
	id      string // names the mitigation in logs
	alertCh chan<- alert.Finding
	finding func(kmitigation.Event) alert.Finding // a window's first event
	report  func(kmitigation.Event) alert.Finding // base of a window's summary
	now     func() time.Time
	seen    map[coalesceKey]*coalesceState
	// class separates events whose findings differ in severity or message,
	// so a summary never speaks for an event it does not match. nil puts
	// every event in one class.
	class func(kmitigation.Event) uint8
}

func (m *mitigationAlerts) handle(ev kmitigation.Event) {
	if m.seen == nil {
		m.seen = map[coalesceKey]*coalesceState{}
	}
	now := m.clock()
	key := coalesceKey{uid: ev.UID, refused: ev.Verdict.Refused()}
	if m.class != nil {
		key.class = m.class(ev)
	}
	if st := m.seen[key]; st != nil {
		if now.Sub(st.windowStart) < kmitigationAlertWindow {
			st.add(ev)
			return
		}
		// The window ended between flush ticks: report it before reuse.
		m.finish(st)
	}
	st := &coalesceState{windowStart: now}
	m.seen[key] = st
	first := m.finding(ev)
	if !alert.TryEnqueueRetained(m.alertCh, first) {
		st.pending = &first
	}
}

func (st *coalesceState) add(ev kmitigation.Event) {
	st.suppressed++
	st.last = ev
	for _, p := range st.procs {
		if p.pid == ev.PID {
			return
		}
	}
	if len(st.procs) < kmitigationSummaryProcs {
		st.procs = append(st.procs, mitigationProcess{pid: ev.PID, comm: ev.Comm})
		return
	}
	st.otherProcs++
}

// summary reports a window's repeats with the processes behind them.
func (m *mitigationAlerts) summary(st *coalesceState) alert.Finding {
	f := m.report(st.last)
	f.Message += fmt.Sprintf(", %d more within %s", st.suppressed, kmitigationAlertWindow)
	var procs strings.Builder
	for i, p := range st.procs {
		if i != 0 {
			procs.WriteString(", ")
		}
		fmt.Fprintf(&procs, "pid=%d comm=%q", p.pid, p.comm)
	}
	f.Details += "\nRepeats came from: " + procs.String()
	if st.otherProcs > 0 {
		f.Details += fmt.Sprintf(", and %d events from other processes", st.otherProcs)
	}
	return f
}

// flush retires expired windows, including partial windows when the reader stops.
func (m *mitigationAlerts) flush(final bool) {
	now := m.clock()
	for key, st := range m.seen {
		if !final && now.Sub(st.windowStart) < kmitigationAlertWindow {
			// Retry on the tick so a full queue cannot turn a tight syscall
			// loop into a tight retry loop.
			if st.pending != nil && alert.TryEnqueueRetained(m.alertCh, *st.pending) {
				st.pending = nil
			}
			continue
		}
		m.finish(st)
		delete(m.seen, key)
	}
}

func (m *mitigationAlerts) finish(st *coalesceState) {
	if st.suppressed == 0 {
		if st.pending != nil {
			m.emit(*st.pending)
		}
		return
	}
	f := m.summary(st)
	if st.pending != nil {
		// With only one queue slot available, preserve both the first event
		// and the repeats in the closing finding.
		f.Details = "First event: " + st.pending.Details + "\nLast repeat: " + f.Details
	}
	m.emit(f)
}

func (m *mitigationAlerts) clock() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

func (m *mitigationAlerts) emit(f alert.Finding) {
	if !alert.TryEnqueue(m.alertCh, f) {
		csmlog.Warn("kernel mitigation: alert channel full; finding dropped", "id", m.id, "message", f.Message)
	}
}

// consumeMitigationEvents runs a mitigation's event loop until ctx ends or
// the reader closes, retiring coalesced windows on a tick and on exit.
// readerLabel names the monitor in reader-error findings.
func consumeMitigationEvents(ctx context.Context, eventsCh <-chan queuehealth.Work[kmitigation.Event], errorsCh <-chan error, readerLabel string, alerts *mitigationAlerts, handle func(kmitigation.Event)) {
	tick := time.NewTicker(kmitigationAlertWindow / 6)
	defer tick.Stop()
	defer alerts.flush(true)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			alerts.flush(false)
		case err, ok := <-errorsCh:
			if !ok {
				errorsCh = nil
				continue
			}
			emitBPFReaderError(alerts.alertCh, readerLabel, err)
		case work, ok := <-eventsCh:
			if !ok {
				return
			}
			work.Process(handle)
		}
	}
}
