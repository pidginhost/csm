package crawlreplay

import (
	"cmp"
	"maps"
	"slices"
)

// KeyReport is one key's seasonal and concentration evidence. The cohort
// flags and slots describe the key's final baseline; the samples cover every
// complete, scored and finite evaluation of the key, whatever its baseline
// was then. Cold is !Trained, independent of Evicted and Restored.
type KeyReport struct {
	Site     string      `json:"site"`
	Key      KeyID       `json:"key"`
	Cold     bool        `json:"cold"`
	Trained  bool        `json:"trained"`
	Evicted  bool        `json:"evicted"`
	Restored bool        `json:"restored"`
	Slots    []SlotState `json:"slots"`
	Judged   int64       `json:"judged"`
	// Rate is the window's requests per minute. Ramp is its rise from the
	// previous minute when that minute was judged too; a fall counts as zero.
	Rate Quantiles `json:"rate"`
	Ramp Quantiles `json:"ramp"`
	// TopKShare is the share of bound window requests the K largest
	// bindings hold, over windows with bound requests.
	TopKShare Quantiles `json:"top_k_share"`
	// PeakWindow is the earliest minute of the largest window total, and
	// PeakFrequencies its requests per binding, one sample per binding.
	PeakWindow      int64     `json:"peak_window"`
	PeakFrequencies Quantiles `json:"peak_frequencies"`
}

type siteKeyID struct {
	site string
	key  KeyID
}

type keySamples struct {
	judged       int64
	rates, ramps map[int64]int64 // histograms of window totals and of their rises
	shares       []float64
	last         int64 // latest judged minute
	lastTotal    int64
	peak, peakAt int64
	peakFreq     map[int64]int64
}

// KeyReporter collects key evidence from the scored ticks of a session
// whose configuration asks for Frequencies. It uses only exact window
// counts, even when a sketch decides.
type KeyReporter struct {
	w       int
	keys    map[siteKeyID]*keySamples
	entries int64
}

// NewKeyReporter starts a reporter for windows of w minutes.
func NewKeyReporter(w int) *KeyReporter {
	return &KeyReporter{w: w, keys: map[siteKeyID]*keySamples{}}
}

// Tick takes one tick of a site, in minute order. Unscored ticks and
// incomplete evaluations contribute nothing.
func (r *KeyReporter) Tick(t Tick) {
	if !t.Complete || !t.Scored {
		return
	}
	for _, e := range t.Evaluations {
		if e.Incomplete || !finite(e.Expected) {
			continue
		}
		id := siteKeyID{t.Site, e.Key}
		k := r.keys[id]
		if k == nil {
			k = &keySamples{rates: map[int64]int64{}, ramps: map[int64]int64{}}
			r.keys[id] = k
			r.entries++
		}
		r.count(k.rates, e.Total)
		// Only a judged previous minute gives a rise: never bridge a gap
		// or invent a zero before the key was first judged.
		if k.judged > 0 && k.last == t.Minute-1 {
			r.count(k.ramps, max(0, e.Total-k.lastTotal))
		}
		k.judged++
		k.last, k.lastTotal = t.Minute, e.Total
		// Bound requests exclude unbound ones; the session keeps them at
		// most the window total, so the sum cannot overflow.
		var bound int64
		for v, n := range e.Frequencies {
			bound += v * n
		}
		if bound > 0 {
			k.shares = append(k.shares, float64(bound-e.ExactResidual)/float64(bound))
			r.entries++
		}
		if k.judged == 1 || e.Total > k.peak {
			r.entries += int64(len(e.Frequencies) - len(k.peakFreq))
			k.peak, k.peakAt, k.peakFreq = e.Total, t.Minute, maps.Clone(e.Frequencies)
		}
	}
}

func (r *KeyReporter) count(hist map[int64]int64, v int64) {
	if hist[v] == 0 {
		r.entries++
	}
	hist[v]++
}

// Entries counts what the reporter retains: one per key, histogram
// bucket, share sample and peak frequency.
func (r *KeyReporter) Entries() int64 { return r.entries }

// Report joins the evidence to the final key states by site and key, one
// report per key in stats, sorted like KeyStats. A key without judged
// windows keeps empty samples.
func (r *KeyReporter) Report(stats []KeyStats) []KeyReport {
	out := make([]KeyReport, 0, len(stats))
	for _, st := range stats {
		rep := KeyReport{Site: st.Site, Key: st.Key, Cold: !st.Trained, Trained: st.Trained, Evicted: st.Evicted,
			Restored: st.Restored, Slots: slices.Clone(st.Slots[:])}
		if k := r.keys[siteKeyID{st.Site, st.Key}]; k != nil {
			rep.Judged, rep.PeakWindow = k.judged, k.peakAt
			rep.Rate, rep.Ramp = r.perMinute(SummarizeCounts(k.rates)), r.perMinute(SummarizeCounts(k.ramps))
			rep.TopKShare, rep.PeakFrequencies = Summarize(k.shares), SummarizeCounts(k.peakFreq)
		}
		out = append(out, rep)
	}
	slices.SortFunc(out, func(a, b KeyReport) int { return cmp.Or(cmp.Compare(a.Site, b.Site), keyOrder(a.Key, b.Key)) })
	return out
}

// perMinute turns quantiles of window totals into requests per minute.
func (r *KeyReporter) perMinute(q Quantiles) Quantiles {
	w := float64(r.w)
	return Quantiles{N: q.N, P50: q.P50 / w, P99: q.P99 / w, Max: q.Max / w}
}
