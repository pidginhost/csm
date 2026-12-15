package crawlreplay

import (
	"cmp"
	"maps"
	"math"
	"slices"
)

// Quantiles are nearest-rank summary statistics of a sample.
type Quantiles struct {
	N   int     `json:"n"`
	P50 float64 `json:"p50"`
	P99 float64 `json:"p99"`
	Max float64 `json:"max"`
}

// SummarizeCounts computes nearest-rank quantiles of a histogram that maps
// each integer value to how often it occurred. A histogram whose total
// overflows summarizes as empty; SummarizeCountsChecked refuses it.
func SummarizeCounts(hist map[int64]int64) Quantiles {
	q, _ := SummarizeCountsChecked(hist)
	return q
}

// SummarizeCountsChecked is SummarizeCounts, refusing a histogram whose
// total overflows with ErrLimits.
func SummarizeCountsChecked(hist map[int64]int64) (Quantiles, error) {
	values := make([]int64, 0, len(hist))
	var n int64
	for v, c := range hist {
		if c < 0 {
			return Quantiles{}, overflow("histogram count")
		}
		if c > 0 {
			values = append(values, v)
			var ok bool
			if n, ok = checkedSum(n, c); !ok {
				return Quantiles{}, overflow("histogram total")
			}
		}
	}
	if n == 0 {
		return Quantiles{}, nil
	}
	if n > math.MaxInt {
		return Quantiles{}, overflow("histogram size")
	}
	slices.Sort(values)
	rank := func(p int64) float64 {
		target := nearestRank(n, p)
		var seen int64
		for _, v := range values {
			// seen stays below target <= n, so it cannot overflow.
			if seen += hist[v]; seen >= target {
				return float64(v)
			}
		}
		return float64(values[len(values)-1])
	}
	return Quantiles{N: int(n), P50: rank(50), P99: rank(99), Max: float64(values[len(values)-1])}, nil
}

// nearestRank is the 1-based nearest rank ceil(p*n/100) for a positive
// sample size n and percent p in [1,100], without multiplying n.
func nearestRank(n, p int64) int64 {
	return n - (n/100*(100-p) + n%100*(100-p)/100)
}

// Summarize computes nearest-rank quantiles; an empty sample is all zero.
func Summarize(sample []float64) Quantiles {
	if len(sample) == 0 {
		return Quantiles{}
	}
	s := slices.Clone(sample)
	slices.Sort(s)
	n := int64(len(s))
	rank := func(p int64) float64 { return s[nearestRank(n, p)-1] }
	return Quantiles{N: len(s), P50: rank(50), P99: rank(99), Max: s[len(s)-1]}
}

// HostVolume summarizes logged lines and bytes per minute for the host and
// per site-minute. SummarizeVolume and SummarizeVolumePeriods sample every
// host minute of the observed extent, a minute no site logged as zero, and
// only the site-minutes with lines. SummarizeVolumeCertified samples only
// certified minutes, silent ones as zeros, for the host and every site.
type HostVolume struct {
	LinesPerMinute     Quantiles `json:"lines_per_minute"`
	BytesPerMinute     Quantiles `json:"bytes_per_minute"`
	SiteLinesPerMinute Quantiles `json:"site_lines_per_minute"`
	SiteBytesPerMinute Quantiles `json:"site_bytes_per_minute"`
}

// SiteVolume is one site's logged lines and bytes per certified minute.
type SiteVolume struct {
	Site           string    `json:"site"`
	LinesPerMinute Quantiles `json:"lines_per_minute"`
	BytesPerMinute Quantiles `json:"bytes_per_minute"`
}

// SummarizeVolumeCertified aggregates volume over each site's certified
// minutes, which must be chronological and disjoint: one host sample for
// every minute some site certifies, summing those sites, and one site sample
// for every site and certified minute. A certified minute without a row is a
// zero; a row outside its site's certified minutes is ignored. Overflowing
// sums are refused with ErrLimits.
func SummarizeVolumeCertified(rows []Volume, certified map[string][]Span) (HostVolume, error) {
	host, _, err := SummarizeVolumeCertifiedBySite(rows, certified)
	return host, err
}

// SummarizeVolumeCertifiedBySite also returns each site's distributions in
// site order. A site with no certified spans has empty distributions.
func SummarizeVolumeCertifiedBySite(rows []Volume, certified map[string][]Span) (HostVolume, []SiteVolume, error) {
	for _, spans := range certified {
		for i, s := range spans {
			if err := CheckMinuteEnd(s.To); err != nil {
				return HostVolume{}, nil, err
			}
			if s.From <= 0 || s.To < s.From || (i > 0 && s.From <= spans[i-1].To) {
				return HostVolume{}, nil, ErrSite
			}
		}
	}
	lines, bytes := map[siteMinute]int64{}, map[siteMinute]int64{}
	for _, v := range rows {
		if !inSpans(certified[v.Site], v.Minute) {
			continue
		}
		k := siteMinute{v.Site, v.Minute}
		var ok bool
		if lines[k], ok = checkedSum(lines[k], v.Lines); !ok {
			return HostVolume{}, nil, overflow("volume lines")
		}
		if bytes[k], ok = checkedSum(bytes[k], v.Bytes); !ok {
			return HostVolume{}, nil, overflow("volume bytes")
		}
	}
	hostLines, hostBytes := map[int64]int64{}, map[int64]int64{}
	var siteLines, siteBytes []float64
	sites := make([]SiteVolume, 0, len(certified))
	for _, site := range slices.Sorted(maps.Keys(certified)) {
		start := len(siteLines)
		for _, span := range certified[site] {
			for m := span.From; m <= span.To; m++ {
				l, b := lines[siteMinute{site, m}], bytes[siteMinute{site, m}]
				siteLines, siteBytes = append(siteLines, float64(l)), append(siteBytes, float64(b))
				var ok bool
				if hostLines[m], ok = checkedSum(hostLines[m], l); !ok {
					return HostVolume{}, nil, overflow("volume lines")
				}
				if hostBytes[m], ok = checkedSum(hostBytes[m], b); !ok {
					return HostVolume{}, nil, overflow("volume bytes")
				}
			}
		}
		// Each site's samples are contiguous in the pooled distributions.
		sites = append(sites, SiteVolume{Site: site, LinesPerMinute: Summarize(siteLines[start:]),
			BytesPerMinute: Summarize(siteBytes[start:])})
	}
	host, hostB := make([]float64, 0, len(hostLines)), make([]float64, 0, len(hostLines))
	for m, l := range hostLines {
		host, hostB = append(host, float64(l)), append(hostB, float64(hostBytes[m]))
	}
	return HostVolume{LinesPerMinute: Summarize(host), BytesPerMinute: Summarize(hostB),
		SiteLinesPerMinute: Summarize(siteLines), SiteBytesPerMinute: Summarize(siteBytes)}, sites, nil
}

// SummarizeVolume aggregates volume rows across sites.
func SummarizeVolume(rows []Volume) HostVolume {
	return SummarizeVolumePeriods(rows, nil)
}

// SummarizeVolumePeriods excludes gaps between recording periods. Periods
// must be chronological and disjoint and contain every row. A nil list
// uses the full observed extent, as SummarizeVolume does.
func SummarizeVolumePeriods(rows []Volume, periods []Span) HostVolume {
	v, _ := SummarizeVolumePeriodsChecked(rows, periods)
	return v
}

// SummarizeVolumePeriodsChecked refuses overflowing per-minute totals
// before converting the integer samples to report values.
func SummarizeVolumePeriodsChecked(rows []Volume, periods []Span) (HostVolume, error) {
	if len(rows) == 0 {
		return HostVolume{}, nil
	}
	lines, bytes := map[int64]int64{}, map[int64]int64{}
	type siteMinute struct {
		site   string
		minute int64
	}
	siteLines, siteBytes := map[siteMinute]int64{}, map[siteMinute]int64{}
	first, last := rows[0].Minute, rows[0].Minute
	for _, v := range rows {
		var ok bool
		if lines[v.Minute], ok = checkedSum(lines[v.Minute], v.Lines); !ok {
			return HostVolume{}, overflow("volume lines")
		}
		if bytes[v.Minute], ok = checkedSum(bytes[v.Minute], v.Bytes); !ok {
			return HostVolume{}, overflow("volume bytes")
		}
		siteLines[siteMinute{v.Site, v.Minute}] += v.Lines // bounded by host lines
		siteBytes[siteMinute{v.Site, v.Minute}] += v.Bytes // and bytes
		first, last = min(first, v.Minute), max(last, v.Minute)
	}
	site, siteB := make([]float64, 0, len(siteLines)), make([]float64, 0, len(siteLines))
	for k, n := range siteLines {
		site, siteB = append(site, float64(n)), append(siteB, float64(siteBytes[k]))
	}
	var l, b []float64
	if periods == nil {
		periods = []Span{{From: first, To: last}}
	}
	for _, period := range periods {
		if err := CheckMinuteEnd(period.To); err != nil {
			return HostVolume{}, err
		}
		for m := max(first, period.From); m <= min(last, period.To); m++ {
			l = append(l, float64(lines[m]))
			b = append(b, float64(bytes[m]))
		}
	}
	return HostVolume{LinesPerMinute: Summarize(l), BytesPerMinute: Summarize(b), SiteLinesPerMinute: Summarize(site),
		SiteBytesPerMinute: Summarize(siteB)}, nil
}

// LongestSilence returns the longest run of minutes in span with no logged
// line, given the sorted minutes that have volume rows. A long silence in a
// site's coverage may be missing log data rather than no traffic; the
// ledger reviews it before any baseline trains on it.
func LongestSilence(logged []int64, span Span) int64 {
	var longest int64
	next := span.From
	for _, m := range logged {
		if m < span.From || m > span.To {
			continue
		}
		longest = max(longest, m-next)
		next = m + 1
	}
	return max(longest, span.To+1-next)
}

// SiteShape is one site's lateness and key churn, the inputs for choosing
// the lateness watermark and the K1/K2/S detail bounds.
type SiteShape struct {
	// Lateness counts records by how many seconds their time trails the
	// latest time already logged in the same file, in logged order.
	Lateness map[int64]int64
	// WindowKeys holds, per level, the distinct keys with traffic in each
	// W-minute window ending at a covered minute.
	WindowKeys map[uint8][]float64
	// WindowBindings holds the distinct bindings in each site-level window.
	WindowBindings []float64
	// NewKeys holds, per level, the keys first seen in each covered hour.
	NewKeys map[uint8][]float64
}

// ShapeSite measures one site's records over its coverage.
func ShapeSite(site Site, w int) SiteShape {
	tracker := NewShapeTracker(w)
	tracker.Add(site)
	return tracker.Report()
}

// ShapeTracker carries one site's diagnostic windows and first-seen keys
// across chronological bundles. Only the current window's records remain
// retained; earlier traffic contributes summary samples and key identities.
type ShapeTracker struct {
	w                       int
	shape                   SiteShape
	firstSeen               map[KeyID]bool
	keyCounts               map[KeyID]int
	bindCounts              map[string]int
	window                  map[int64][]Record
	last, coveredFrom, hour int64
}

// NewShapeTracker starts one site's diagnostics with a positive window.
func NewShapeTracker(w int) *ShapeTracker {
	return &ShapeTracker{w: w, hour: -1, firstSeen: map[KeyID]bool{},
		shape: SiteShape{Lateness: map[int64]int64{}, WindowKeys: map[uint8][]float64{}, NewKeys: map[uint8][]float64{}}}
}

// Add measures a validated bundle segment after every minute already added.
// File numbers belong to this bundle; lateness never joins distinct copies.
func (s *ShapeTracker) Add(site Site) {
	ordered := slices.Clone(site.Records)
	slices.SortStableFunc(ordered, func(a, b Record) int {
		return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Seq, b.Seq))
	})
	latest := map[int]int64{}
	byMinute := map[int64][]Record{}
	for _, r := range ordered {
		if top, ok := latest[r.File]; ok && top > r.T {
			s.shape.Lateness[top-r.T]++
		} else {
			latest[r.File] = r.T
			s.shape.Lateness[0]++
		}
		if r.Class != ClassOther && !r.Infra {
			byMinute[r.T/60] = append(byMinute[r.T/60], r)
		}
	}
	for _, span := range site.Coverage {
		if s.last == 0 || span.From-1 != s.last {
			s.coveredFrom = span.From
			s.keyCounts = map[KeyID]int{}
			s.bindCounts = map[string]int{}
			s.window = map[int64][]Record{}
		}
		for m := span.From; m <= span.To; m++ {
			s.minute(m, byMinute[m])
		}
	}
}

func (s *ShapeTracker) minute(m int64, records []Record) {
	if m/60 != s.hour {
		s.hour = m / 60
		for level := uint8(1); level <= 3; level++ {
			s.shape.NewKeys[level] = append(s.shape.NewKeys[level], 0)
		}
	}
	for _, r := range records {
		for _, id := range SessionKeys(&r) {
			s.keyCounts[id]++
			if !s.firstSeen[id] {
				s.firstSeen[id] = true
				counts := s.shape.NewKeys[id.Level]
				counts[len(counts)-1]++
			}
		}
		if r.Binding != "" {
			s.bindCounts[r.Binding]++
		}
	}
	if len(records) > 0 {
		s.window[m] = records
	}
	old := m - int64(s.w)
	for _, r := range s.window[old] {
		for _, id := range SessionKeys(&r) {
			if s.keyCounts[id]--; s.keyCounts[id] == 0 {
				delete(s.keyCounts, id)
			}
		}
		if r.Binding != "" {
			if s.bindCounts[r.Binding]--; s.bindCounts[r.Binding] == 0 {
				delete(s.bindCounts, r.Binding)
			}
		}
	}
	delete(s.window, old)
	if m-s.coveredFrom+1 >= int64(s.w) {
		levels := map[uint8]float64{}
		for id := range s.keyCounts {
			levels[id.Level]++
		}
		for level := uint8(1); level <= 3; level++ {
			s.shape.WindowKeys[level] = append(s.shape.WindowKeys[level], levels[level])
		}
		s.shape.WindowBindings = append(s.shape.WindowBindings, float64(len(s.bindCounts)))
	}
	s.last = m
}

// WindowEntries counts the retained records and binding index.
func (s *ShapeTracker) WindowEntries() int64 {
	n := int64(len(s.bindCounts))
	for _, records := range s.window {
		n += int64(len(records))
	}
	return n
}

// SampleCount counts retained samples without copying the diagnostics.
func (s *ShapeTracker) SampleCount() int64 {
	n := int64(len(s.shape.Lateness)) + int64(len(s.shape.WindowBindings))
	for level := uint8(1); level <= 3; level++ {
		n += int64(len(s.shape.WindowKeys[level])) + int64(len(s.shape.NewKeys[level]))
	}
	return n
}

// Report returns diagnostics independent of later additions to the tracker.
func (s *ShapeTracker) Report() SiteShape {
	out := SiteShape{Lateness: maps.Clone(s.shape.Lateness), WindowBindings: slices.Clone(s.shape.WindowBindings),
		WindowKeys: map[uint8][]float64{}, NewKeys: map[uint8][]float64{}}
	for level, values := range s.shape.WindowKeys {
		out.WindowKeys[level] = slices.Clone(values)
	}
	for level, values := range s.shape.NewKeys {
		out.NewKeys[level] = slices.Clone(values)
	}
	return out
}

// profileBytes is one key's hour-of-week profile: 168 slots of a mean and
// a count.
const profileBytes = 168 * (8 + 8)

// Footprint estimates the retained bytes of one key's detector state: the
// hour-of-week profile plus W minutes of summaries with m counters and h
// hashes. It is a sizing aid for K1, K2 and S, not a measurement of
// production code, which must be measured against this estimate. A size
// that overflows is math.MaxInt64; FootprintChecked reports it.
func Footprint(p Params, s SketchParams) int64 {
	if n, ok := FootprintChecked(p, s); ok {
		return n
	}
	return math.MaxInt64
}

// FootprintChecked is Footprint, reporting overflow instead of saturating.
func FootprintChecked(p Params, s SketchParams) (int64, bool) {
	const bindingBytes = 1 + 8 // family byte and the IPv6 /64, the larger form
	counters, ok := mulInt64(int64(s.M), bindingBytes+8+8)
	if !ok {
		return 0, false
	}
	hashes, ok := mulInt64(int64(s.H), 8)
	if !ok {
		return 0, false
	}
	perMinute, ok := checkedSum(counters, hashes, 8)
	if !ok {
		return 0, false
	}
	window, ok := mulInt64(int64(p.W), perMinute)
	if !ok {
		return 0, false
	}
	return checkedSum(profileBytes, window)
}
