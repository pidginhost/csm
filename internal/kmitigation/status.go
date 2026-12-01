package kmitigation

import (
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
	Events uint64   `json:"events"`
}

type statusRecord struct {
	entry  Entry
	res    Resolution
	events func() uint64
}

var (
	statusMu sync.RWMutex
	statuses = map[string]statusRecord{}

	modeMetricOnce sync.Once
	modeGauge      *metrics.GaugeVec
)

// Record stores the resolved mode of e for status and sets its mode gauge.
// events reports how many events the loaded program delivered; nil means
// the entry is not loaded. Recording the same ID again replaces it.
func Record(e Entry, r Resolution, events func() uint64) {
	statusMu.Lock()
	statuses[e.ID] = statusRecord{entry: e, res: r, events: events}
	statusMu.Unlock()

	g := modeMetric()
	for _, m := range []Mode{ModeOff, ModeDetect, ModeBlock} {
		v := 0.0
		if m == r.Mode {
			v = 1
		}
		g.With(e.ID, string(m)).Set(v)
	}
}

// Statuses returns every recorded entry sorted by ID. It is never nil, so
// status shows an empty list rather than null.
func Statuses() []Status {
	statusMu.RLock()
	defer statusMu.RUnlock()
	out := make([]Status, 0, len(statuses))
	for _, rec := range statuses {
		st := Status{
			ID:     rec.entry.ID,
			CVEs:   slices.Clone(rec.entry.CVEs),
			Mode:   rec.res.Mode,
			Reason: rec.res.Reason,
		}
		if rec.events != nil {
			st.Events = rec.events()
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func modeMetric() *metrics.GaugeVec {
	modeMetricOnce.Do(func() {
		modeGauge = metrics.NewGaugeVec(
			"csm_kernel_mitigation_mode",
			"Mode of each kernel CVE mitigation; 1 for the active mode (off, detect or block), 0 otherwise.",
			[]string{"id", "mode"},
		)
		metrics.MustRegister("csm_kernel_mitigation_mode", modeGauge)
	})
	return modeGauge
}
