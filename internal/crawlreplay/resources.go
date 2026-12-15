package crawlreplay

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// ErrMeasurement reports a resource measurement that is missing, partial,
// zero or not finite, or a synthetic load that could not fill the state it
// was sized for.
var ErrMeasurement = errors.New("crawlreplay: measurement incomplete")

// ErrNoResourceSource reports a system without a process resource source.
// It is an ErrMeasurement.
var ErrNoResourceSource = fmt.Errorf("%w: no process resource source", ErrMeasurement)

func measurementError(name string) error { return fmt.Errorf("%w: %s", ErrMeasurement, name) }

// ResourceSample is one full-bounds measurement. Times are seconds, sizes
// bytes. CPU is the process's combined user and system time over the
// measurement; PeakRSSBytes is the process high-water resident set, which
// includes everything the process did before. Every field is positive.
type ResourceSample struct {
	WallSeconds            float64 `json:"wall_seconds"`
	CPUSeconds             float64 `json:"cpu_seconds"`
	MaxMinuteSeconds       float64 `json:"max_minute_seconds"`
	MaxLagSeconds          float64 `json:"max_lag_seconds"`
	CheckpointWriteSeconds float64 `json:"checkpoint_write_seconds"`
	RestoreSeconds         float64 `json:"restore_seconds"`
	PeakRSSBytes           int64   `json:"peak_rss_bytes"`
	CheckpointBytes        int64   `json:"checkpoint_bytes"`
	ReadBytes              int64   `json:"read_bytes"`
	WriteBytes             int64   `json:"write_bytes"`
	Ticks                  int64   `json:"ticks"`
	PeakKeys               int64   `json:"peak_keys"`
	PeakRecords            int64   `json:"peak_records"`
	PeakWork               int64   `json:"peak_work"`
	PinnedKeys             int64   `json:"pinned_keys"`
	RetiredKeys            int64   `json:"retired_keys"`
	RestoredKeys           int64   `json:"restored_keys"`
	ReintroducedKeys       int64   `json:"reintroduced_keys"`
	FullKeyMinutes         int64   `json:"full_key_minutes"`
	PopulatedSlots         int64   `json:"populated_slots"`
	PeakHeapBytes          uint64  `json:"peak_heap_bytes"`
	TotalAllocBytes        uint64  `json:"total_alloc_bytes"`
}

// Validate refuses a sample with a field that is not finite and positive,
// naming the first.
func (s ResourceSample) Validate() error {
	for _, f := range []struct {
		name string
		v    float64
	}{
		{"wall_seconds", s.WallSeconds}, {"cpu_seconds", s.CPUSeconds}, {"max_minute_seconds", s.MaxMinuteSeconds},
		{"max_lag_seconds", s.MaxLagSeconds}, {"checkpoint_write_seconds", s.CheckpointWriteSeconds},
		{"restore_seconds", s.RestoreSeconds},
	} {
		if !(f.v > 0) || math.IsInf(f.v, 0) {
			return measurementError(f.name)
		}
	}
	for _, f := range []struct {
		name string
		v    int64
	}{
		{"peak_rss_bytes", s.PeakRSSBytes}, {"checkpoint_bytes", s.CheckpointBytes}, {"read_bytes", s.ReadBytes},
		{"write_bytes", s.WriteBytes}, {"ticks", s.Ticks}, {"peak_keys", s.PeakKeys}, {"peak_records", s.PeakRecords},
		{"peak_work", s.PeakWork}, {"pinned_keys", s.PinnedKeys}, {"retired_keys", s.RetiredKeys},
		{"restored_keys", s.RestoredKeys}, {"reintroduced_keys", s.ReintroducedKeys},
		{"full_key_minutes", s.FullKeyMinutes}, {"populated_slots", s.PopulatedSlots},
	} {
		if f.v < 1 {
			return measurementError(f.name)
		}
	}
	switch {
	case s.PeakHeapBytes == 0:
		return measurementError("peak_heap_bytes")
	case s.TotalAllocBytes == 0:
		return measurementError("total_alloc_bytes")
	}
	return nil
}

// ResourceSeries summarizes one sample per measured inventory minute:
// replay seconds, completion lag in seconds, records and work units.
type ResourceSeries struct {
	MinuteSeconds Quantiles `json:"minute_seconds"`
	LagSeconds    Quantiles `json:"lag_seconds"`
	Records       Quantiles `json:"records"`
	Work          Quantiles `json:"work"`
}

// MeasurementBounds size a synthetic full-bounds measurement of one run:
// Inventory sites, the first Detail.S of them detailed with K1 L1 keys
// under K2 L2 keys; a prelude that retires Retired L1 IDs and evicts one
// live L1 key; RetentionMinutes of low-rate history from one client per
// site; then Minutes measured minutes with PerKey fresh clients on every L1
// key and every site without detail. ReadBudget, when set, caps a follower
// read exercise; every cap is then positive.
type MeasurementBounds struct {
	Inventory, Minutes, Retired, RetentionMinutes, PerKey int
	ReadBudget                                            ReadBudget
}

// MeasurementLogBytes is the size of one synthetic log.
const MeasurementLogBytes = 10_000

// ReadPlan reserves the minimum ticks and site turns needed to drain the
// synthetic logs. The caller charges additional ticks and turns at runtime.
type ReadPlan struct {
	Bytes, Ticks, Turns, Entries int64
}

// Plan sizes the read exercise for one inventory. Each log needs a turn
// for every file-sized chunk and all logs share the tick byte cap.
func (b ReadBudget) Plan(inventory int) (ReadPlan, error) {
	if b.validate() != nil || inventory < 1 {
		return ReadPlan{}, ErrParams
	}
	if inventory > maxInventory {
		return ReadPlan{}, overflow("inventory sites")
	}
	// The site namespace bounds even one turn and one tick per byte.
	n := int64(inventory)
	total := n * MeasurementLogBytes
	perFile := 1 + (MeasurementLogBytes-1)/min(b.PerFileBytes, b.PerTickBytes)
	ticks := max(perFile, 1+(total-1)/b.PerTickBytes)
	turns := n * perFile
	// The sample, series, tick list and both per-site maps survive the run.
	return ReadPlan{Bytes: total, Ticks: ticks, Turns: turns, Entries: 2 + ticks + 2*turns}, nil
}

// maxInventory is the six hexadecimal digits of a site pseudonym.
const maxInventory = 1 << 24

// validate checks the shapes a measurement can fill: a sketch and detail
// to size, detailed sites within the inventory, every L2 key with a leaf,
// W full summaries, a summary too small for one minute's clients, retired
// IDs to count, and history that teaches every hour-of-week slot.
func (b MeasurementBounds) validate(r WorkloadRun) error {
	if r.Sketch == nil || r.Detail == nil {
		return ErrParams
	}
	d, p := *r.Detail, r.Params
	switch {
	case b.Inventory < d.S, d.K2 > d.K1, b.Minutes < p.W, b.Retired < 1,
		b.RetentionMinutes < 1, int64(b.RetentionMinutes) < p.Baseline.MinAge,
		b.PerKey <= max(r.Sketch.M, r.Sketch.H):
		return ErrParams
	}
	if b.ReadBudget != (ReadBudget{}) && b.ReadBudget.validate() != nil {
		return ErrParams
	}
	if historyObservations(p.W, b.RetentionMinutes) < int64(max(1, p.Baseline.MinObs)) {
		return ErrParams
	}
	return nil
}

// historyObservations is the fewest minutes any hour-of-week slot learns
// from h minutes of history that start on an hour. A key whose window
// starts with the history judges, and so learns, nothing in its first W-1
// minutes.
func historyObservations(w, h int) int64 {
	// in counts the minutes of hour j of the week among the first n.
	in := func(j, n int64) int64 { return 60*(n/10080) + min(60, max(0, n%10080-60*j)) }
	least := int64(math.MaxInt64)
	for j := range int64(168) {
		least = min(least, in(j, int64(h))-in(j, int64(w-1)))
	}
	return least
}

// JSON byte maxima of the snapshot elements a measurement writes, so the
// checkpoint can be reserved before it exists.
const (
	jsonHeader  = 4096 // format, parameters, sketch and versions
	jsonSite    = 256  // a site's own members
	jsonSpan    = 160  // a coverage span or state declaration
	jsonKeyID   = 96   // a retired key
	jsonKey     = 512  // a key's own members and its finding's
	jsonSlot    = 128  // a learned or pinned slot
	jsonMinute  = 160  // a minute's own members
	jsonCount   = 96   // a binding or label count
	jsonSketch  = 160  // a summary's own members
	jsonCounter = 96   // a summary counter
	jsonHash    = 24   // a summary hash
)

// measurementPlan is a measurement's layout and the resources it reserves.
type measurementPlan struct {
	first    int64 // the first history minute, on an hour
	live     int64 // live keys at the checkpoint
	rows     int64 // records of one measured inventory minute
	entries  int64 // entries held at once, three session copies included
	snapshot int64 // entries a checkpoint of the live state holds
	raw      int64 // checkpoint bytes
	bytes    int64 // packed state of two sessions and two checkpoint copies
	work     int64 // work units, cumulative
	read     ReadPlan
}

// chain is checked nonnegative arithmetic that remembers any overflow.
type chain struct{ ok bool }

func (c *chain) mul(a, b int64) int64 {
	v, ok := mulInt64(a, b)
	c.ok = c.ok && ok
	return v
}

func (c *chain) add(vs ...int64) int64 {
	v, ok := checkedSum(vs...)
	c.ok = c.ok && ok
	return v
}

// planMeasurement sizes a measurement whose domain r.validate accepted. Site
// records: one per leaf, or one queryless, per history minute; PerKey per
// leaf, or PerKey queryless, per measured minute. Bindings: each record's
// keys hold its fresh client, so one measured minute adds 3*PerKey per
// leaf and PerKey per site without detail across all keys.
func planMeasurement(r WorkloadRun) (measurementPlan, error) {
	b, d := *r.Measurement, *r.Detail
	inv, s, k1, k2 := int64(b.Inventory), int64(d.S), int64(d.K1), int64(d.K2)
	rt, h, n, per := int64(b.Retired), int64(b.RetentionMinutes), int64(b.Minutes), int64(b.PerKey)
	w, m, hs := int64(r.Params.W), int64(r.Sketch.M), int64(r.Sketch.H)
	c := chain{ok: true}
	var p measurementPlan
	leaves := c.mul(s, k1)
	p.live = c.add(inv, c.mul(s, c.add(k1, k2)))
	p.rows = c.mul(per, c.add(leaves, inv-s))
	bindings := c.mul(per, c.add(c.mul(3, leaves), inv-s))
	// The W kept minutes plus the one being expired.
	kept := c.add(w, 1)
	perMinute := c.add(3, c.mul(2, m), hs)
	p.snapshot = c.add(c.mul(4, inv), rt, 1, c.mul(p.live, c.add(340, c.mul(kept, perMinute))),
		c.mul(c.mul(2, kept), bindings))
	samples := c.mul(4, n)
	// Summarize sorts one copy alongside the four raw series.
	p.entries = c.add(c.mul(3, p.snapshot), c.mul(2, p.rows), samples, n, 8)
	minuteBytes := c.add(jsonMinute, jsonCount, jsonSketch, c.mul(m, jsonCounter), c.mul(hs, jsonHash))
	p.raw = c.add(jsonHeader, c.mul(inv, jsonSite+2*jsonSpan), c.mul(c.add(rt, 1), jsonKeyID),
		c.mul(p.live, jsonKey+2*168*jsonSlot), c.mul(c.mul(p.live, kept), minuteBytes),
		c.mul(c.mul(kept, bindings), jsonCount))
	if !c.ok {
		return measurementPlan{}, overflow("measurement size")
	}
	perKey, err := packedKeyBytes(r)
	if err != nil {
		return measurementPlan{}, err
	}
	p.bytes = c.add(c.mul(c.mul(2, p.live), perKey), c.mul(2, p.raw))
	segment := func(rows, keys int64) int64 {
		v, segmentErr := SegmentWork(r, rows, 1, keys)
		c.ok = c.ok && segmentErr == nil
		return v
	}
	detailKeys := c.add(1, k1, k2)
	prelude := c.mul(c.add(rt, 1), segment(1, 3))
	history := c.mul(h, c.add(c.mul(s, segment(k1, detailKeys)), c.mul(inv-s, segment(1, 1))))
	measured := c.mul(n, c.add(c.mul(s, segment(c.mul(per, k1), detailKeys)), c.mul(inv-s, segment(per, 1))))
	generated := c.add(rt, 1, c.mul(h, c.add(leaves, inv-s)), c.mul(n, p.rows))
	// Each measured minute counts every record's keys and visits W
	// summaries per key.
	counted := c.mul(n, c.add(c.mul(3, p.rows), c.mul(p.live, w)))
	// Snapshot, write, read, decode and check, restore, snapshot again and
	// compare; restore also moves hashes and scans counters per binding.
	checkpoint := c.add(c.mul(7, p.snapshot), c.mul(c.mul(kept, c.add(hs, m)), bindings))
	p.work = c.add(prelude, history, measured, generated, counted, checkpoint, c.mul(2*168, p.live), c.mul(2, samples), 8)
	if b.ReadBudget != (ReadBudget{}) {
		p.read, err = b.ReadBudget.Plan(b.Inventory)
		if err != nil {
			return measurementPlan{}, err
		}
		// Generate and transfer each byte once, scan the inventory per tick.
		p.work = c.add(p.work, c.mul(2, p.read.Bytes), c.mul(inv, p.read.Ticks))
	}
	if !c.ok {
		return measurementPlan{}, overflow("measurement work")
	}
	return p, nil
}

// checkMeasurement checks a measured run against the limits in a fixed
// order: inventory, keys, minutes, times, records, rows, bindings, then the
// entries it holds. It returns the plan.
func (l ExperimentLimits) checkMeasurement(r WorkloadRun) (measurementPlan, error) {
	b, d := *r.Measurement, *r.Detail
	if b.Inventory > l.MaxSites {
		return measurementPlan{}, exceeds("max_sites", "inventory sites")
	}
	if b.Inventory > maxInventory {
		return measurementPlan{}, overflow("inventory sites")
	}
	c := chain{ok: true}
	live := c.add(int64(b.Inventory), c.mul(int64(d.S), c.add(int64(d.K1), int64(d.K2))))
	keys := c.add(live, int64(b.Retired))
	if !c.ok {
		return measurementPlan{}, overflow("measured keys")
	}
	if keys > l.MaxKeys {
		return measurementPlan{}, exceeds("max_keys", "measured keys")
	}
	span := c.add(int64(b.Retired), 1, int64(b.RetentionMinutes), int64(b.Minutes))
	if !c.ok {
		return measurementPlan{}, overflow("measured minutes")
	}
	if span > l.MaxCoverageMinutes {
		return measurementPlan{}, exceeds("max_coverage_minutes", "measured minutes")
	}
	first, err := measurementFirst(b)
	if err != nil {
		return measurementPlan{}, err
	}
	end := c.add(first, int64(b.RetentionMinutes), int64(b.Minutes)) - 1
	if !c.ok {
		return measurementPlan{}, overflow("measurement end")
	}
	if err = CheckMinuteEnd(end); err != nil {
		return measurementPlan{}, err
	}
	siteRecords := c.mul(int64(b.PerKey), int64(d.K1))
	if !c.ok {
		return measurementPlan{}, overflow("measured site records")
	}
	if siteRecords > l.MaxSiteRecords {
		return measurementPlan{}, exceeds("max_site_records", "measured site records")
	}
	p, err := planMeasurement(r)
	if err != nil {
		return measurementPlan{}, err
	}
	p.first = first
	if p.rows > l.MaxRows {
		return measurementPlan{}, exceeds("max_rows", "measured rows")
	}
	// Each site's generator numbers its fresh clients below the marker bit.
	if bindings := c.mul(int64(b.Minutes), siteRecords); !c.ok || bindings > maxSynthBindings {
		return measurementPlan{}, overflow("measured bindings")
	}
	if p.entries > l.MaxEntries {
		return measurementPlan{}, exceeds("max_entries", "measurement entries")
	}
	return p, nil
}

// measurementFirst is the first history minute: the first hour after the
// prelude, which starts at the fixtures' first minute.
func measurementFirst(b MeasurementBounds) (int64, error) {
	after, ok := checkedSum(fixtureFirstMinute, int64(b.Retired), 1)
	if ok {
		after, ok = checkedSum(after, 59)
	}
	if !ok {
		return 0, overflow("measurement start")
	}
	return after / 60 * 60, nil
}

// MeasurementCost returns the work including the planned reads and the
// temporary entries of the measurement. ReadPlan.Entries stays in the
// report and is reserved separately across runs.
func MeasurementCost(r WorkloadRun) (work, entries int64, err error) {
	if r.Measurement == nil {
		return 0, 0, ErrParams
	}
	if err = r.validate(); err != nil {
		return 0, 0, err
	}
	p, err := planMeasurement(r)
	if err != nil {
		return 0, 0, err
	}
	return p.work, p.entries, nil
}

// FullBoundsConfig is one synthetic measurement: a run's parameters and
// detail, the limits it must fit, the MeasurementBounds sizes, a seed for
// the generators and the directory the checkpoint is written to.
type FullBoundsConfig struct {
	Params                                                Params
	Sketch                                                SketchParams
	Detail                                                DetailBounds
	Limits                                                ExperimentLimits
	Inventory, Minutes, Retired, RetentionMinutes, PerKey int
	Seed                                                  uint64
	Dir                                                   string
}

// snapshotName is the checkpoint a measurement writes in its directory.
const snapshotName = "full-bounds.snapshot"

// MeasureFullBounds replays a synthetic inventory at the run's full
// detail, checkpoints it to disk and restores it, and measures what that
// costs this process. It refuses the configuration, its sizes against the
// limits and an existing checkpoint before it allocates anything. It fails
// with ErrMeasurement when a measurement is missing or zero, or the load
// did not fill the state it was sized for. A process measures one
// configuration: peak RSS is the process's high-water mark.
func MeasureFullBounds(cfg FullBoundsConfig) (ResourceSample, ResourceSeries, error) {
	if cfg.Dir == "" || cfg.Sketch.Hash != nil {
		return ResourceSample{}, ResourceSeries{}, ErrParams
	}
	sketch, detail := cfg.Sketch, cfg.Detail
	run := WorkloadRun{Params: cfg.Params, Sketch: &sketch, Detail: &detail, Measurement: &MeasurementBounds{
		Inventory: cfg.Inventory, Minutes: cfg.Minutes, Retired: cfg.Retired, RetentionMinutes: cfg.RetentionMinutes, PerKey: cfg.PerKey}}
	if err := cfg.Limits.Validate(Workload{Runs: []WorkloadRun{run}}); err != nil {
		return ResourceSample{}, ResourceSeries{}, err
	}
	plan, err := cfg.Limits.checkMeasurement(run)
	if err != nil {
		return ResourceSample{}, ResourceSeries{}, err
	}
	dir, err := filepath.Abs(cfg.Dir)
	if err != nil {
		return ResourceSample{}, ResourceSeries{}, err
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return ResourceSample{}, ResourceSeries{}, err
	}
	if resolved != dir {
		return ResourceSample{}, ResourceSeries{}, ErrParams
	}
	// Keep the checked directory open across the replay. A rename must
	// not redirect the checkpoint between preflight and creation.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return ResourceSample{}, ResourceSeries{}, err
	}
	if _, err = root.Lstat(snapshotName); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			err = &os.PathError{Op: "create", Path: filepath.Join(dir, snapshotName), Err: os.ErrExist}
		}
		return ResourceSample{}, ResourceSeries{}, errors.Join(err, root.Close())
	}
	m := &measurement{cfg: cfg, plan: plan, root: root}
	sample, series, err := m.run()
	if closeErr := root.Close(); closeErr != nil {
		return ResourceSample{}, ResourceSeries{}, errors.Join(err, closeErr)
	}
	return sample, series, err
}

// measurement is one MeasureFullBounds run in progress.
type measurement struct {
	cfg     FullBoundsConfig
	plan    measurementPlan
	root    *os.Root
	session *ReplaySession
	sites   []string
	gens    []*Synth
	heap    uint64
	sample  ResourceSample
}

// The layout's keys: the planned L2 keys 1..K2, the leaves after them and
// the temporary retired L1 keys after the leaves. Leaf j has parent j%K2.
func (m *measurement) parent(j int) string { return keyAt(1 + j%m.cfg.Detail.K2) }

func (m *measurement) leaf(j int) string { return keyAt(1 + m.cfg.Detail.K2 + j) }

func (m *measurement) temporary(t int) string {
	return keyAt(1 + m.cfg.Detail.K2 + m.cfg.Detail.K1 + t)
}

// #nosec G115 -- a positive key number the plan bounded by max_keys.
func keyAt(n int) string { return SynthKey(uint64(n)) }

// client is the one binding every site's history comes from.
var client = synthBinding(1)

// heapNow samples the runtime heap, keeping the peak.
func (m *measurement) heapNow() {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	m.heap = max(m.heap, ms.HeapAlloc)
}

func (m *measurement) run() (ResourceSample, ResourceSeries, error) {
	user0, sys0, _, err := rusage()
	if err != nil {
		return ResourceSample{}, ResourceSeries{}, err
	}
	var ms0 runtime.MemStats
	runtime.ReadMemStats(&ms0)
	start := time.Now()
	sketch := m.cfg.Sketch
	if m.session, err = NewReplaySession(SessionConfig{Params: m.cfg.Params, Sketch: &sketch}); err != nil {
		return ResourceSample{}, ResourceSeries{}, err
	}
	for i := range m.cfg.Inventory {
		site := fmt.Sprintf("dom-%06x.example", i)
		m.sites = append(m.sites, site)
		// #nosec G115 -- a nonnegative index below the inventory.
		m.gens = append(m.gens, NewSynth(site, m.cfg.Seed+uint64(i)))
	}
	m.heapNow() // at setup, with the session and generators live
	if err = m.prelude(); err != nil {
		return ResourceSample{}, ResourceSeries{}, err
	}
	if err = m.history(); err != nil {
		return ResourceSample{}, ResourceSeries{}, err
	}
	m.heapNow()
	series, err := m.measured()
	if err != nil {
		return ResourceSample{}, ResourceSeries{}, err
	}
	if err = m.checkpoint(); err != nil {
		return ResourceSample{}, ResourceSeries{}, err
	}
	user1, sys1, rss, err := rusage()
	if err != nil {
		return ResourceSample{}, ResourceSeries{}, err
	}
	m.sample.WallSeconds = time.Since(start).Seconds()
	m.sample.CPUSeconds = (user1 + sys1 - user0 - sys0).Seconds()
	m.sample.PeakRSSBytes = rss
	var ms1 runtime.MemStats
	runtime.ReadMemStats(&ms1)
	m.sample.PeakHeapBytes = m.heap
	m.sample.TotalAllocBytes = ms1.TotalAlloc - ms0.TotalAlloc
	if err = m.sample.Validate(); err != nil {
		return ResourceSample{}, ResourceSeries{}, err
	}
	return m.sample, series, nil
}

// feed replays one site minute and fails on evidence the measurement
// cannot use. It calls tick for every tick.
func (m *measurement) feed(site int, minute int64, records []Record, states []StateSpan, tick func(Tick)) error {
	seg := ReplaySegment{Site: m.sites[site], Records: records, Coverage: []Span{{From: minute, To: minute}}, States: states}
	return m.session.Feed(seg, func(t Tick) error {
		for _, e := range t.Evaluations {
			if e.Incomplete {
				return measurementError("incomplete evaluation")
			}
		}
		if tick != nil {
			// A later pin would include high traffic in the trained baseline.
			first := m.plan.first + int64(m.cfg.RetentionMinutes)
			if len(t.Active) != len(t.Evaluations) {
				return measurementError("pinned keys")
			}
			for _, finding := range t.Active {
				if finding.Since != first {
					return measurementError("pin minute")
				}
			}
			tick(t)
		}
		return nil
	})
}

// prelude cycles the retired IDs through the first site, one minute each
// from its client, then evicts one live leaf so the history reintroduces
// it. The retention cut leaves only the site key and the planned parent,
// which the boundary check verifies.
func (m *measurement) prelude() error {
	g := m.gens[0]
	minute := m.plan.first - int64(m.cfg.Retired) - 1
	cycle := func(l1 string) error {
		r := g.record(minute, Traffic{L2: m.parent(0), L1: l1}, client)
		if err := m.feed(0, minute, []Record{r}, nil, nil); err != nil {
			return err
		}
		minute++
		return m.session.Evict(m.sites[0], KeyID{Level: 1, Key: l1, Parent: m.parent(0)})
	}
	for t := range m.cfg.Retired {
		if err := cycle(m.temporary(t)); err != nil {
			return err
		}
	}
	if err := cycle(m.leaf(0)); err != nil {
		return err
	}
	site := m.session.sites[m.sites[0]]
	if len(site.keys) != 2 || len(site.retired) != m.cfg.Retired+1 {
		return measurementError("retention boundary")
	}
	return nil
}

// history replays RetentionMinutes of normal traffic from each site's one
// client: one request per leaf, or one queryless request, per minute.
func (m *measurement) history() error {
	first := m.plan.first
	end := first + int64(m.cfg.RetentionMinutes) + int64(m.cfg.Minutes) - 1
	normal := []StateSpan{{From: first, To: end, State: StateNormal}}
	for minute := first; minute < first+int64(m.cfg.RetentionMinutes); minute++ {
		for i := range m.sites {
			records := m.minuteRecords(i, minute, 1, func() string { return client })
			var states []StateSpan
			if minute == first {
				states = normal
			}
			if err := m.feed(i, minute, records, states, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// minuteRecords is one site's minute: per requests on each leaf of a
// detailed site, else per queryless requests, each from binding().
func (m *measurement) minuteRecords(site int, minute int64, per int, binding func() string) []Record {
	g := m.gens[site]
	if site >= m.cfg.Detail.S {
		out := make([]Record, 0, per)
		for range per {
			out = append(out, g.record(minute, Traffic{}, binding()))
		}
		return out
	}
	out := make([]Record, 0, per*m.cfg.Detail.K1)
	for j := range m.cfg.Detail.K1 {
		t := Traffic{L2: m.parent(j), L1: m.leaf(j)}
		for range per {
			out = append(out, g.record(minute, t, binding()))
		}
	}
	return out
}

// measured replays Minutes inventory minutes of PerKey fresh clients per
// leaf and per site without detail. Each minute's records exist before its
// clock starts; its work is counted after the clock stops.
func (m *measurement) measured() (ResourceSeries, error) {
	n := m.cfg.Minutes
	seconds, lags, records, work := make([]float64, 0, n), make([]float64, 0, n), make([]float64, 0, n), make([]float64, 0, n)
	var lag float64
	first := m.plan.first + int64(m.cfg.RetentionMinutes)
	for i := range n {
		minute := first + int64(i)
		batch := make([][]Record, len(m.sites))
		var rows int64
		for s := range m.sites {
			g := m.gens[s]
			batch[s] = m.minuteRecords(s, minute, m.cfg.PerKey, g.newBinding)
			rows += int64(len(batch[s]))
		}
		evaluated := make([][]KeyID, len(m.sites))
		begin := time.Now()
		for s := range m.sites {
			err := m.feed(s, minute, batch[s], nil, func(t Tick) {
				m.sample.Ticks++
				for _, e := range t.Evaluations {
					evaluated[s] = append(evaluated[s], e.Key)
				}
			})
			if err != nil {
				return ResourceSeries{}, err
			}
		}
		elapsed := time.Since(begin).Seconds()
		if elapsed <= 0 {
			return ResourceSeries{}, measurementError("minute_seconds")
		}
		// Releases are one minute apart: the backlog left at the next
		// release carries over.
		lag = max(0, lag-60) + elapsed
		var units, keys int64
		for s, site := range m.sites {
			for _, r := range batch[s] {
				units += int64(len(SessionKeys(&r)))
			}
			ss := m.session.sites[site]
			keys += int64(len(ss.keys))
			for _, id := range evaluated[s] {
				ks := ss.keys[id]
				for j := minute - int64(m.cfg.Params.W) + 1; j <= minute; j++ {
					if sk := ks.sketches[j]; sk != nil {
						units += int64(len(sk.ss.entries) + len(sk.hs.hashes))
					}
				}
			}
		}
		if keys != m.plan.live || rows != m.plan.rows || units <= 0 {
			return ResourceSeries{}, measurementError("minute workload")
		}
		seconds, lags = append(seconds, elapsed), append(lags, lag)
		records, work = append(records, float64(rows)), append(work, float64(units))
		m.sample.PeakKeys = max(m.sample.PeakKeys, keys)
		m.sample.PeakRecords = max(m.sample.PeakRecords, rows)
		m.sample.PeakWork = max(m.sample.PeakWork, units)
		m.sample.MaxMinuteSeconds = max(m.sample.MaxMinuteSeconds, elapsed)
		m.sample.MaxLagSeconds = max(m.sample.MaxLagSeconds, lag)
		m.heapNow()
	}
	return ResourceSeries{MinuteSeconds: Summarize(seconds), LagSeconds: Summarize(lags),
		Records: Summarize(records), Work: Summarize(work)}, nil
}

// checkpoint writes the session to disk exclusively, reads it back,
// checks the state it holds, restores it and serializes it again.
func (m *measurement) checkpoint() error {
	if m.session.SnapshotEntries() > m.plan.snapshot {
		return exceeds("max_entries", "snapshot entries")
	}
	raw, err := m.session.Snapshot()
	if err != nil {
		return err
	}
	if int64(len(raw)) > m.plan.raw {
		return exceeds("max_state_bytes", "checkpoint bytes")
	}
	m.sample.CheckpointBytes = int64(len(raw))
	m.heapNow()
	written, err := m.write(raw)
	if err != nil {
		return err
	}
	read, err := m.readBack(written)
	if err != nil {
		return err
	}
	if !bytes.Equal(read, raw) {
		return measurementError("checkpoint read back")
	}
	if err = m.occupancy(read); err != nil {
		return err
	}
	sketch := m.cfg.Sketch
	begin := time.Now()
	restored, inv, err := Restore(read, SessionConfig{Params: m.cfg.Params, Sketch: &sketch})
	m.sample.RestoreSeconds = time.Since(begin).Seconds()
	if err != nil {
		return fmt.Errorf("%w: restore: %w", ErrMeasurement, err)
	}
	if inv != (Invalidation{}) {
		return measurementError("restore invalidated state")
	}
	m.heapNow()
	// Release the readback buffer before allocating the second snapshot.
	runtime.KeepAlive(read)
	again, err := restored.Snapshot()
	if err != nil {
		return fmt.Errorf("%w: resnapshot: %w", ErrMeasurement, err)
	}
	if !bytes.Equal(again, raw) {
		return measurementError("resnapshot")
	}
	before, after := m.session.KeyStats(), restored.KeyStats()
	if len(before) != len(after) {
		return measurementError("restored keys")
	}
	for i, st := range after {
		was := before[i]
		if st.Site != was.Site || st.Key != was.Key || !st.Restored {
			return measurementError("restored keys")
		}
		for j, sl := range st.Slots {
			if sl.Observations != was.Slots[j].Observations || sl.Mean != was.Slots[j].Mean || sl.LastLearned != was.Slots[j].LastLearned {
				return measurementError("restored slots")
			}
		}
		m.sample.RestoredKeys++
	}
	return nil
}

// write creates the checkpoint at 0600, never over an existing path, and
// returns it after a complete write, sync and close.
func (m *measurement) write(raw []byte) (os.FileInfo, error) {
	begin := time.Now()
	f, err := m.root.OpenFile(snapshotName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	n, err := f.Write(raw)
	m.sample.WriteBytes = int64(n)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	var fi os.FileInfo
	if err == nil {
		fi, err = f.Stat()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	m.sample.CheckpointWriteSeconds = time.Since(begin).Seconds()
	return fi, nil
}

// readBack reads the checkpoint the measurement wrote, at most its planned
// size, from the same file.
func (m *measurement) readBack(written os.FileInfo) ([]byte, error) {
	current, err := m.root.Lstat(snapshotName)
	if err != nil {
		return nil, err
	}
	if !os.SameFile(current, written) {
		return nil, measurementError("checkpoint replaced")
	}
	f, err := m.root.Open(snapshotName)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && (!os.SameFile(fi, written) || fi.Size() != m.sample.CheckpointBytes) {
		err = measurementError("checkpoint changed")
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	read := make([]byte, m.sample.CheckpointBytes)
	n, err := io.ReadFull(f, read)
	m.sample.ReadBytes = int64(n)
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, fmt.Errorf("%w: checkpoint read: %w", ErrMeasurement, err)
	}
	return read, nil
}

// occupancy decodes the checkpoint and counts the state it holds, failing
// unless it is all there: the site key on every site and K1 L1 and K2 L2
// keys on exactly S; on every key W full summaries, every slot learned
// MinObs times and a finding whose pin keeps every slot; Retired retired
// IDs and one reintroduced key.
func (m *measurement) occupancy(raw []byte) error {
	var snap sessionSnapshot
	if err := DecodeStrictJSON(raw, &snap); err != nil {
		return fmt.Errorf("%w: decode: %w", ErrMeasurement, err)
	}
	p, d, sk := m.cfg.Params, m.cfg.Detail, m.cfg.Sketch
	if len(snap.Sites) != m.cfg.Inventory {
		return measurementError("inventory")
	}
	minObs := max(1, p.Baseline.MinObs)
	var detailed int
	for _, site := range snap.Sites {
		levels := map[uint8]int{}
		for _, k := range site.Keys {
			levels[k.Key.Level]++
			if site.ProcessedTo-k.First < p.Baseline.MinAge {
				return measurementError("key age")
			}
			var full int64
			for _, s := range k.Sketches {
				if len(s.Summary.Entries) == sk.M && len(s.Summary.Hashes) == sk.H {
					full++
				}
			}
			if full != int64(p.W) {
				return measurementError("full summaries")
			}
			m.sample.FullKeyMinutes += full
			var slots int64
			for _, s := range k.Slots {
				if s.Obs >= minObs {
					slots++
				}
			}
			if slots != 168 {
				return measurementError("populated slots")
			}
			m.sample.PopulatedSlots += slots
			if k.Finding == nil || len(k.Finding.PinSlots) != 168 {
				return measurementError("pinned keys")
			}
			m.sample.PinnedKeys++
			if k.From != 0 {
				m.sample.ReintroducedKeys++
			}
		}
		m.sample.RetiredKeys += int64(len(site.Retired))
		switch {
		case levels[3] != 1:
			return measurementError("site keys")
		case levels[1] == d.K1 && levels[2] == d.K2:
			detailed++
		case levels[1] != 0 || levels[2] != 0:
			return measurementError("detailed keys")
		}
	}
	if detailed != d.S || m.sample.RetiredKeys != int64(m.cfg.Retired) || m.sample.ReintroducedKeys != 1 {
		return measurementError("inventory")
	}
	return nil
}
