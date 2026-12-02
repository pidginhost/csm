package kmitigation

import (
	"encoding/json"
	"maps"
	"slices"
	"sort"
	"sync"

	"github.com/pidginhost/csm/internal/metrics"
)

// Status is one entry's state as status and doctor report it.
type Status struct {
	ID     string   `json:"id"`
	CVEs   []string `json:"cves"`
	Mode   Mode     `json:"mode"`
	Reason string   `json:"reason,omitempty"`
	// Failed marks an entry that should have run but did not load.
	Failed bool   `json:"failed,omitempty"`
	Events uint64 `json:"events"`
}

// StatusList is encoded as an array even in an offline or older snapshot.
type StatusList []Status

func (list StatusList) MarshalJSON() ([]byte, error) {
	if list == nil {
		return []byte("[]"), nil
	}
	return json.Marshal([]Status(list))
}

type statusRecord struct {
	status Status
	events func() uint64
}

var (
	statusMu sync.RWMutex
	statuses = map[string]statusRecord{}

	modeMetricOnce sync.Once
)

// Record publishes the entry state used by status and the mode gauge.
// A nil counter reports zero events. Recording the same ID replaces its state.
func Record(e Entry, r Resolution, events func() uint64) {
	record(e, r, events, false)
}

// RecordLoadFailure records an entry that resolved to a mode but could not
// load, so status and doctor can tell it from one that is off on purpose.
func RecordLoadFailure(e Entry, err error) {
	record(e, Resolution{Mode: ModeOff, Reason: "load failed: " + err.Error()}, nil, true)
}

func record(e Entry, r Resolution, events func() uint64, failed bool) {
	modeMetricOnce.Do(func() {
		metrics.MustRegister("csm_kernel_mitigation_mode", metrics.GaugeVecFunc(modeMetric))
	})
	st := Status{ID: e.ID, CVEs: slices.Clone(e.CVEs), Mode: r.Mode, Reason: r.Reason, Failed: failed}
	statusMu.Lock()
	statuses[e.ID] = statusRecord{status: st, events: events}
	statusMu.Unlock()
}

// Statuses returns every recorded entry sorted by ID. It is never nil, so
// status shows an empty list rather than null.
func Statuses() []Status {
	statusMu.RLock()
	records := maps.Clone(statuses)
	statusMu.RUnlock()
	out := make([]Status, 0, len(records))
	for _, rec := range records {
		st := rec.status
		st.CVEs = slices.Clone(st.CVEs)
		if rec.events != nil {
			st.Events = rec.events()
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func modeMetric() *metrics.GaugeVec {
	g := metrics.NewGaugeVec(
		"csm_kernel_mitigation_mode",
		"Mode of each kernel CVE mitigation; 1 for the active mode (off, detect or block), 0 otherwise.",
		[]string{"id", "mode"},
	)
	statusMu.RLock()
	defer statusMu.RUnlock()
	for id, rec := range statuses {
		for _, mode := range []Mode{ModeOff, ModeDetect, ModeBlock} {
			v := 0.0
			if mode == rec.status.Mode {
				v = 1
			}
			g.With(id, string(mode)).Set(v)
		}
	}
	return g
}
