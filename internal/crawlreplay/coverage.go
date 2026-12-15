package crawlreplay

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strings"
)

// ProofVersion is the coverage proof format.
const ProofVersion = 1

// Reasons a proof gives for minutes of the recording period it does not
// certify, and the reason ValidateBundle gives for certified minutes that a
// bundle's own loss accounting removes.
const (
	ExcludedPartialMinute   = "partial_minute"
	ExcludedCollectionGap   = "collection_gap"
	ExcludedLivenessUnknown = "liveness_unknown"
	ExcludedTopologyChange  = "topology_change"
	ExcludedUnknownLoss     = "unknown_loss"
)

// Kinds of independent evidence a proof cites by digest.
const (
	EvidenceCollection     = "collection"
	EvidenceLiveness       = "logging_liveness"
	EvidenceLateness       = "lateness"
	EvidencePreApplication = "pre_application"
)

// ErrProof reports a coverage proof that breaks its format or does not
// describe the bundle it names.
var ErrProof = errors.New("crawlreplay: invalid coverage proof")

func proofError(field string) error { return fmt.Errorf("%w: %s", ErrProof, field) }

// CoverageProof is the operator's certificate of complete minutes, built
// from evidence independent of the logs: the collection record, logging and
// handler liveness, and the measured completion delay. The logs alone can
// never certify a minute, least of all a silent one.
type CoverageProof struct {
	FormatVersion  int    `json:"format_version"`
	ManifestSHA256 string `json:"manifest_sha256"`
	// LatenessSeconds bounds how long after its logged time a request can
	// be written, which bounds where an untimed lost line belongs.
	LatenessSeconds int64           `json:"lateness_seconds"`
	Evidence        []ProofEvidence `json:"evidence"`
	Sites           []ProofSite     `json:"sites"`

	digest        string
	contentDigest [sha256.Size]byte
}

// ProofEvidence names one independent evidence file by digest; its content
// stays with the operator.
type ProofEvidence struct {
	Kind   string `json:"kind"`
	SHA256 string `json:"sha256"`
}

// ProofSite tiles the recording period for one site: certified spans and
// reasoned exclusions, disjoint, sorted and covering every minute.
type ProofSite struct {
	Site     string         `json:"site"`
	Spans    []Span         `json:"spans"`
	Excluded []Exclusion    `json:"excluded,omitempty"`
	Rejects  []RejectWaiver `json:"rejects,omitempty"`
}

// Exclusion is an inclusive range of minutes the proof cannot certify.
type Exclusion struct {
	From   int64  `json:"from"`
	To     int64  `json:"to"`
	Reason string `json:"reason"`
}

// RejectWaiver states that exactly Lines lost lines of Category within an
// inclusive minute range were rejected before the application ran, as the
// cited pre-application evidence shows. The HTTP status alone is not that
// evidence. A waived line does not remove its minutes from coverage.
type RejectWaiver struct {
	From     int64  `json:"from"`
	To       int64  `json:"to"`
	Category string `json:"category"`
	Lines    int64  `json:"lines"`
	Evidence string `json:"evidence"`
}

// Digest returns the SHA-256 of the proof bytes DecodeCoverageProof read.
func (p *CoverageProof) Digest() string { return p.digest }

// DecodeCoverageProof decodes and checks a proof's closed format.
func DecodeCoverageProof(raw []byte) (*CoverageProof, error) {
	var p CoverageProof
	if err := DecodeStrictJSON(raw, &p); err != nil {
		return nil, proofError("syntax")
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	p.digest = hex.EncodeToString(sum[:])
	canonical, err := json.Marshal(p)
	if err != nil {
		return nil, proofError("encoding")
	}
	p.contentDigest = sha256.Sum256(canonical)
	return &p, nil
}

var (
	exclusionReasons = map[string]bool{ExcludedPartialMinute: true, ExcludedCollectionGap: true, ExcludedLivenessUnknown: true, ExcludedTopologyChange: true}
	evidenceKinds    = map[string]bool{EvidenceCollection: true, EvidenceLiveness: true, EvidenceLateness: true, EvidencePreApplication: true}
	waivable         = map[string]bool{LossNoTarget: true, LossOversized: true}
)

// Validate checks the proof's own format; ValidateBundle checks it against
// a manifest.
func (p *CoverageProof) Validate() error {
	if p.digest != "" {
		// Proofs permit operator formatting, so retain both the original
		// byte digest and a formatting-independent seal of the decoded data.
		canonical, err := json.Marshal(p)
		if err != nil || sha256.Sum256(canonical) != p.contentDigest {
			return proofError("digest")
		}
	}
	switch {
	case p.FormatVersion != ProofVersion:
		return proofError("format_version")
	case !sha256Hex.MatchString(p.ManifestSHA256):
		return proofError("manifest_sha256")
	case p.LatenessSeconds < 1 || p.LatenessSeconds > math.MaxInt32:
		return proofError("lateness_seconds")
	case len(p.Sites) == 0:
		return proofError("sites")
	}
	kinds := map[string]bool{}
	preApplication := map[string]bool{}
	seen := map[ProofEvidence]bool{}
	for _, e := range p.Evidence {
		if !evidenceKinds[e.Kind] || !sha256Hex.MatchString(e.SHA256) || seen[e] {
			return proofError("evidence")
		}
		seen[e], kinds[e.Kind] = true, true
		if e.Kind == EvidencePreApplication {
			preApplication[e.SHA256] = true
		}
	}
	if !kinds[EvidenceCollection] || !kinds[EvidenceLiveness] || !kinds[EvidenceLateness] {
		return proofError("evidence")
	}
	sites := map[string]bool{}
	for _, s := range p.Sites {
		if !ValidSite(s.Site) || sites[s.Site] || s.Spans == nil {
			return proofError("sites")
		}
		sites[s.Site] = true
		for i, span := range s.Spans {
			if span.From < 1 || span.To < span.From || (i > 0 && span.From <= s.Spans[i-1].To) {
				return proofError("spans")
			}
		}
		for _, e := range s.Excluded {
			if !exclusionReasons[e.Reason] || e.From < 1 || e.To < e.From {
				return proofError("excluded")
			}
		}
		for _, w := range s.Rejects {
			if !waivable[w.Category] || !preApplication[w.Evidence] || w.Lines < 1 || w.From < 1 || w.To < w.From {
				return proofError("rejects")
			}
		}
		// Sorted by category and start, two waivers of one category
		// overlap only if some adjacent pair does.
		waivers := sortedWaivers(s.Rejects)
		for i := 1; i < len(waivers); i++ {
			if prev, w := waivers[i-1], waivers[i]; prev.Category == w.Category && w.From <= prev.To {
				return proofError("rejects")
			}
		}
	}
	return nil
}

// sortedWaivers copies waivers ordered by category, then start.
func sortedWaivers(rejects []RejectWaiver) []RejectWaiver {
	out := slices.Clone(rejects)
	slices.SortFunc(out, func(a, b RejectWaiver) int {
		return cmp.Or(cmp.Compare(a.Category, b.Category), cmp.Compare(a.From, b.From))
	})
	return out
}

// waiverFor returns the index of the waiver of category in sorted that
// contains every minute of b, or -1. Waivers of one category are disjoint,
// so only the first one ending at or after b.From can.
func waiverFor(sorted []RejectWaiver, category string, b Span) int {
	i, _ := slices.BinarySearchFunc(sorted, RejectWaiver{Category: category, To: b.From}, func(w, target RejectWaiver) int {
		return cmp.Or(cmp.Compare(w.Category, target.Category), cmp.Compare(w.To, target.To))
	})
	if i < len(sorted) && sorted[i].Category == category && sorted[i].From <= b.From && b.To <= sorted[i].To {
		return i
	}
	return -1
}

// BundleInput is a decoded manifest, an optional proof and the two outputs.
type BundleInput struct {
	Manifest Manifest       // from DecodeManifest
	Proof    *CoverageProof // nil: coverage is unqualified
	Volume   io.Reader
	Records  io.Reader
	// Budget, when set, counts both outputs after decompression and holds
	// the bundle's declared and streamed sizes to its limits.
	Budget *InputBudget
}

// BundleVisitor receives a bundle's contents as ValidateBundle checks them:
// every volume row, then the validated sites, then every record in stream
// order. Anything built from them must be discarded if ValidateBundle
// returns an error, which it can do after the last callback.
// Sites receives an owned copy, independent of validation and return values.
type BundleVisitor struct {
	// BeforeRow reserves work and validator entries before a decoded
	// volume or record row can grow any maps.
	BeforeRow func() error
	Volume    func(Volume) error
	Sites     func([]BundleSite) error
	Record    func(Record) error
}

// BundleSite is one validated site. Extent is the observed first and last
// placed minute. Certified is what the proof certifies and Coverage what a
// replay may use: certified minutes less any with unknown loss. Both are nil
// without a proof; an extent is never coverage.
type BundleSite struct {
	Site      string
	Account   string
	Extent    *Span
	Records   int64
	Certified []Span
	Coverage  []Span
	// Excluded counts period minutes outside Coverage by reason.
	Excluded map[string]int64
}

// ValidateBundle checks a bundle against its manifest and, when present,
// the coverage proof bound to that manifest, reading each output once. It
// returns every manifest site, including sites without records. Errors
// wrap ErrManifest, ErrProof, ErrBundle, ErrRecord, ErrDecode or, with a
// budget, ErrLimits, and name fields only. A budget refusal wins over the
// decoder or visitor error it caused.
func ValidateBundle(in BundleInput, identityVersion int, v BundleVisitor) ([]BundleSite, error) {
	sites, err := validateBundle(in, identityVersion, v)
	if in.Budget != nil && in.Budget.Err() != nil {
		return nil, in.Budget.Err()
	}
	return sites, err
}

func validateBundle(in BundleInput, identityVersion int, v BundleVisitor) ([]BundleSite, error) {
	c, err := newBundleCheck(in.Manifest, in.Proof, identityVersion, in.Budget)
	if err != nil {
		return nil, err
	}
	c.beforeRow = v.BeforeRow
	counted := func(r io.Reader) io.Reader {
		if in.Budget == nil {
			return r
		}
		return in.Budget.Reader(r)
	}
	volume, err := ReadBundleFile(in.Volume, func(r io.Reader) error {
		return ReadVolume(counted(r), func(row Volume) error {
			if rowErr := c.volume(row); rowErr != nil {
				return rowErr
			}
			if v.Volume != nil {
				return v.Volume(row)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sites, err := c.siteList()
	if err != nil {
		return nil, err
	}
	if v.Sites != nil {
		if err = v.Sites(cloneBundleSites(sites)); err != nil {
			return nil, err
		}
	}
	records, err := ReadBundleFile(in.Records, func(r io.Reader) error {
		return ReadRecords(counted(r), func(rec Record) error {
			if rowErr := c.record(rec); rowErr != nil {
				return rowErr
			}
			if v.Record != nil {
				return v.Record(rec)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	if err = c.finish(records, volume); err != nil {
		return nil, err
	}
	return sites, nil
}

func cloneBundleSites(sites []BundleSite) []BundleSite {
	out := slices.Clone(sites)
	for i := range out {
		s := &out[i]
		if s.Extent != nil {
			extent := *s.Extent
			s.Extent = &extent
		}
		s.Certified = slices.Clone(s.Certified)
		s.Coverage = slices.Clone(s.Coverage)
		s.Excluded = maps.Clone(s.Excluded)
	}
	return out
}

type siteMinute struct {
	site   string
	minute int64
}

type siteState struct {
	m      *SiteManifest
	proof  *ProofSite
	inputs []inputState
	extent *Span
	done   bool
	seq    int64
	file   int
	// From records.
	records, unbound, infra int64
	labels                  map[string]int64
	lines, unboundLines     map[int64]int64
	// From volume rows.
	volumeLines, volumeUnbound, volumeNoTarget map[int64]int64
	volumeBytes                                int64
}

type inputState struct {
	m        Input
	extent   *Span
	latest   int64
	disorder int64
}

type bundleCheck struct {
	beforeRow func() error
	limits    *ExperimentLimits // nil without a budget
	m         Manifest
	episodes  map[string]bool // declared episode pseudonym -> seen in a record
	proof     *CoverageProof
	sites     map[string]*siteState
	volumes   map[siteMinute]bool
	l1Parent  map[string]string
	l2Site    map[string]string
	current   *siteState
	vRows     int64
	rRows     int64
}

func bundleError(field string) error { return fmt.Errorf("%w: %s", ErrBundle, field) }

func newBundleCheck(m Manifest, proof *CoverageProof, identityVersion int, budget *InputBudget) (*bundleCheck, error) {
	if budget != nil {
		if budget.Err() != nil {
			return nil, budget.Err()
		}
		if err := budget.l.CheckManifest(m); err != nil {
			return nil, err
		}
		if proof != nil {
			if err := budget.l.CheckProof(proof); err != nil {
				return nil, err
			}
		}
	}
	// Exported fields can change after decoding. Rebind the canonical bytes
	// and take an owned snapshot before callbacks can touch the caller's data.
	raw, err := EncodeManifest(m)
	if err != nil {
		return nil, err
	}
	digest := m.digest
	m, err = DecodeManifest(raw)
	if err != nil {
		return nil, err
	}
	if m.IdentityVersion != identityVersion {
		return nil, manifestError("identity_version")
	}
	if digest != m.digest {
		return nil, manifestError("digest")
	}
	c := &bundleCheck{m: m, proof: proof, sites: map[string]*siteState{}, volumes: map[siteMinute]bool{},
		l1Parent: map[string]string{}, l2Site: map[string]string{}, episodes: map[string]bool{}}
	if budget != nil {
		c.limits = &budget.l
	}
	for _, id := range m.Identities {
		if strings.HasPrefix(id.Pseudonym, "e-") {
			c.episodes[id.Pseudonym] = false
		}
	}
	for i := range m.Sites {
		c.sites[m.Sites[i].Site] = &siteState{m: &m.Sites[i], labels: map[string]int64{},
			lines: map[int64]int64{}, unboundLines: map[int64]int64{},
			volumeLines: map[int64]int64{}, volumeUnbound: map[int64]int64{}, volumeNoTarget: map[int64]int64{}}
	}
	for _, in := range m.Inputs {
		s := c.sites[in.Site]
		s.inputs = append(s.inputs, inputState{m: in})
	}
	if proof == nil {
		return c, nil
	}
	if err := proof.Validate(); err != nil {
		return nil, err
	}
	snapshot := *proof
	snapshot.Evidence = slices.Clone(proof.Evidence)
	snapshot.Sites = slices.Clone(proof.Sites)
	for i := range snapshot.Sites {
		s := &snapshot.Sites[i]
		s.Spans = slices.Clone(s.Spans)
		s.Excluded = slices.Clone(s.Excluded)
		s.Rejects = slices.Clone(s.Rejects)
	}
	proof = &snapshot
	c.proof = proof
	if proof.ManifestSHA256 != m.digest {
		return nil, proofError("manifest_sha256")
	}
	// A bound below the disorder the copies themselves show is false, or
	// the copies are not in completion order; either way no bracket built
	// from it can be trusted.
	for _, in := range m.Inputs {
		if in.DisorderSeconds > proof.LatenessSeconds {
			return nil, proofError("lateness_seconds")
		}
	}
	if len(proof.Sites) != len(m.Sites) {
		return nil, proofError("sites")
	}
	for i := range proof.Sites {
		ps := &proof.Sites[i]
		s := c.sites[ps.Site]
		if s == nil || s.proof != nil {
			return nil, proofError("sites")
		}
		s.proof = ps
		if err := tiles(ps, m.Period); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// tiles checks that spans and exclusions cover the period exactly once.
func tiles(ps *ProofSite, period Span) error {
	parts := slices.Clone(ps.Spans)
	for _, e := range ps.Excluded {
		parts = append(parts, Span{From: e.From, To: e.To})
	}
	slices.SortFunc(parts, func(a, b Span) int { return cmp.Compare(a.From, b.From) })
	next := period.From
	for _, s := range parts {
		if s.From != next || s.To > period.To {
			return proofError("period")
		}
		next = s.To + 1
	}
	if next != period.To+1 {
		return proofError("period")
	}
	for _, w := range ps.Rejects {
		if !within(Span{From: w.From, To: w.To}, period) {
			return proofError("rejects")
		}
	}
	return nil
}

func (c *bundleCheck) placed(s *siteState, minute int64) bool {
	return s.m.Extent != nil && minute >= s.m.Extent.From && minute <= s.m.Extent.To
}

func (c *bundleCheck) volume(v Volume) error {
	if err := c.row(nil); err != nil {
		return err
	}
	s := c.sites[v.Site]
	key := siteMinute{v.Site, v.Minute}
	switch {
	case s == nil:
		return bundleError("volume site")
	case c.volumes[key]:
		return bundleError("duplicate volume row")
	case !c.placed(s, v.Minute):
		return bundleError("volume minute")
	}
	c.volumes[key] = true
	c.vRows++
	var ok bool
	if s.volumeBytes, ok = checkedSum(s.volumeBytes, v.Bytes); !ok {
		if c.limits != nil {
			return overflow("volume bytes")
		}
		return bundleError("volume bytes")
	}
	s.volumeLines[v.Minute] = v.Lines
	s.volumeUnbound[v.Minute] = v.NoBinding
	s.volumeNoTarget[v.Minute] = v.NoTarget
	return nil
}

func (c *bundleCheck) record(r Record) error {
	s := c.sites[r.Site]
	if s == nil {
		return bundleError("record site")
	}
	if err := c.row(s); err != nil {
		return err
	}
	if s != c.current {
		if c.current != nil {
			c.current.done = true
		}
		if s.done {
			return bundleError("site order")
		}
		c.current = s
	}
	minute := r.T / 60
	switch {
	case r.Account != s.m.Account:
		return bundleError("account")
	case r.BotProof != "" && c.m.BotEvidence == nil:
		return bundleError("bot evidence")
	case r.Episode != "" && !c.declaredEpisode(r.Episode):
		return bundleError("episode identity")
	case r.Seq <= s.seq, r.Seq > s.m.Lines, r.File < s.file, r.File >= len(s.inputs):
		return bundleError("file order")
	case !c.placed(s, minute):
		return bundleError("record minute")
	}
	if r.L2 != "" {
		if site, ok := c.l2Site[r.L2]; ok && site != r.Site {
			return bundleError("l2 site")
		}
		c.l2Site[r.L2] = r.Site
		if parent, ok := c.l1Parent[r.L1]; ok && parent != r.L2 {
			return bundleError("l1 parent")
		}
		c.l1Parent[r.L1] = r.L2
	}
	s.seq, s.file = r.Seq, r.File
	observeMinute(&s.extent, minute)
	in := &s.inputs[r.File]
	observeMinute(&in.extent, minute)
	if r.T < in.latest {
		in.disorder = max(in.disorder, in.latest-r.T)
	} else {
		in.latest = r.T
	}
	c.rRows++
	s.records++
	s.lines[minute]++
	s.labels[r.Label]++
	if r.Binding == "" {
		s.unbound++
		s.unboundLines[minute]++
	}
	if r.Infra {
		s.infra++
	}
	return nil
}

func observeMinute(extent **Span, minute int64) {
	if *extent == nil {
		*extent = &Span{From: minute, To: minute}
	}
	(*extent).From = min((*extent).From, minute)
	(*extent).To = max((*extent).To, minute)
}

func sameExtent(a, b *Span) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

// CheckMinuteEnd checks that the exclusive end of an inclusive Unix
// minute is representable in seconds.
func CheckMinuteEnd(to int64) error {
	if to >= math.MaxInt64/60 {
		return overflow("minute end")
	}
	return nil
}

// CheckProof checks time bounds before the proof is tiled or any
// output opened. Proofs without a budget retain their full minute range.
func (l ExperimentLimits) CheckProof(p *CoverageProof) error {
	if len(p.Sites) > l.MaxSites {
		return exceeds("max_sites", "proof sites")
	}
	for _, site := range p.Sites {
		for _, span := range site.Spans {
			if err := CheckMinuteEnd(span.To); err != nil {
				return err
			}
		}
		for _, exclusion := range site.Excluded {
			if err := CheckMinuteEnd(exclusion.To); err != nil {
				return err
			}
		}
		for _, waiver := range site.Rejects {
			if err := CheckMinuteEnd(waiver.To); err != nil {
				return err
			}
		}
	}
	return nil
}

// CheckManifest holds the manifest's declared sizes to the limits before any
// output is read: its period, its sites, its rows and each site's records.
func (l ExperimentLimits) CheckManifest(m Manifest) error {
	period := m.Period
	minutes, ok := checkedSum(period.To-period.From, 1)
	if !ok {
		return overflow("period minutes")
	}
	if minutes > l.MaxCoverageMinutes {
		return exceeds("max_coverage_minutes", "period minutes")
	}
	if err := CheckMinuteEnd(period.To); err != nil {
		return err
	}
	if len(m.Sites) > l.MaxSites {
		return exceeds("max_sites", "manifest sites")
	}
	var rows, volumes, records int64
	for _, o := range m.Outputs {
		if o.Kind == "volume" {
			volumes = o.Rows
		}
		if rows, ok = checkedSum(rows, o.Rows); !ok {
			return overflow("manifest rows")
		}
	}
	if rows > l.MaxRows {
		return exceeds("max_rows", "manifest rows")
	}
	for _, sm := range m.Sites {
		if records, ok = checkedSum(records, sm.Records); !ok {
			return overflow("site records")
		}
		if sm.Records > l.MaxSiteRecords {
			return exceeds("max_site_records", "manifest records")
		}
	}
	declared, ok := checkedSum(records, volumes)
	if !ok {
		return overflow("manifest rows")
	}
	if declared > l.MaxRows {
		return exceeds("max_rows", "site records and volume")
	}
	return nil
}

// row holds one more streamed row, of site s when it is a record, to the
// limits before any validator map grows for it.
func (c *bundleCheck) row(s *siteState) error {
	if c.limits != nil {
		if c.vRows+c.rRows >= c.limits.MaxRows {
			return exceeds("max_rows", "rows")
		}
		if s != nil && s.records >= c.limits.MaxSiteRecords {
			return exceeds("max_site_records", "records")
		}
	}
	if c.beforeRow != nil {
		return c.beforeRow()
	}
	return nil
}

func (c *bundleCheck) declaredEpisode(episode string) bool {
	if _, ok := c.episodes[episode]; !ok {
		return false
	}
	c.episodes[episode] = true
	return true
}

// finish compares what was read with the manifest's outputs and totals.
func (c *bundleCheck) finish(records, volume Digest) error {
	for _, seen := range c.episodes {
		if !seen {
			return bundleError("episode identity")
		}
	}
	for _, o := range c.m.Outputs {
		got, rows := records, c.rRows
		if o.Kind == "volume" {
			got, rows = volume, c.vRows
		}
		if got.SHA256 != o.SHA256 || got.Bytes != o.Bytes || rows != o.Rows {
			return bundleError("output " + o.Kind)
		}
	}
	for _, sm := range c.m.Sites {
		s := c.sites[sm.Site]
		if !sameExtent(s.extent, sm.Extent) {
			return bundleError("site extent")
		}
		for _, in := range s.inputs {
			// Records are a subset of the copy's timed lines, so their
			// disorder cannot exceed the copy's.
			if in.disorder > in.m.DisorderSeconds {
				return bundleError("input disorder")
			}
			if !sameExtent(in.extent, in.m.Extent) {
				return bundleError("input extent")
			}
		}
		volumeUnbound, noTarget := int64(0), int64(0)
		for m, n := range s.volumeUnbound {
			volumeUnbound += n
			noTarget += s.volumeNoTarget[m]
		}
		switch {
		case s.records != sm.Records, len(s.lines) != len(s.volumeLines):
			return bundleError("site records")
		case s.volumeBytes != sm.Bytes-sm.UnplacedBytes:
			return bundleError("site bytes")
		case s.unbound != sm.AttributionLoss+sm.InvalidClient, volumeUnbound != s.unbound:
			return bundleError("site bindings")
		case noTarget != sm.NoTarget:
			return bundleError("site targets")
		case s.infra != sm.Infrastructure:
			return bundleError("site infrastructure")
		}
		for m, n := range s.lines {
			if s.volumeLines[m] != n || s.volumeUnbound[m] != s.unboundLines[m] {
				return bundleError("site minutes")
			}
		}
		for label, n := range sm.Labels {
			if s.labels[label] != n {
				return bundleError("site labels")
			}
		}
	}
	return nil
}

// siteList returns every manifest site with its coverage, which requires every
// volume row: loss is counted per minute there.
func (c *bundleCheck) siteList() ([]BundleSite, error) {
	out := make([]BundleSite, 0, len(c.m.Sites))
	for _, sm := range c.m.Sites {
		s := c.sites[sm.Site]
		b := BundleSite{Site: sm.Site, Account: sm.Account, Extent: sm.Extent, Records: sm.Records}
		if s.proof != nil {
			var err error
			if b.Coverage, b.Excluded, err = c.coverage(s); err != nil {
				return nil, err
			}
			b.Certified = slices.Clone(s.proof.Spans)
		}
		out = append(out, b)
	}
	return out, nil
}

// coverage removes from the certified spans every minute a lost line may
// belong to, unless pre-application evidence waives exactly that loss.
func (c *bundleCheck) coverage(s *siteState) ([]Span, map[string]int64, error) {
	period, late := c.m.Period, c.proof.LatenessSeconds
	excluded := map[string]int64{}
	for _, e := range s.proof.Excluded {
		excluded[e.Reason] += e.To - e.From + 1
	}
	// Each loss belongs to at most one waiver, found by binary search; a
	// waiver keeps its minutes only if its lines sum exactly.
	waivers := sortedWaivers(s.proof.Rejects)
	lines := make([]int64, len(waivers))
	waive := func(i int, n int64) error {
		var ok bool
		if lines[i], ok = checkedSum(lines[i], n); !ok {
			return proofError("rejects")
		}
		return nil
	}
	var cut []Span
	for m, n := range s.volumeNoTarget {
		waiver := -1
		if n > 0 {
			if waiver = waiverFor(waivers, LossNoTarget, Span{From: m, To: m}); waiver >= 0 {
				if err := waive(waiver, n); err != nil {
					return nil, nil, err
				}
			}
		}
		if (n > 0 && waiver < 0) || s.volumeUnbound[m] > 0 {
			cut = append(cut, Span{From: m, To: m})
		}
	}
	for _, u := range s.m.Untimed {
		b, ok := bracket(u, period, late)
		if !ok {
			continue
		}
		waiver := -1
		if u.Category == LossOversized {
			waiver = waiverFor(waivers, LossOversized, b)
		}
		if waiver < 0 {
			cut = append(cut, b)
			continue
		}
		if err := waive(waiver, u.Lines); err != nil {
			return nil, nil, err
		}
	}
	for i, w := range waivers {
		if lines[i] != w.Lines {
			return nil, nil, proofError("rejects")
		}
	}
	coverage := subtract(s.proof.Spans, cut)
	var certified, kept int64
	for _, sp := range s.proof.Spans {
		certified += sp.To - sp.From + 1
	}
	for _, sp := range coverage {
		kept += sp.To - sp.From + 1
	}
	if certified > kept {
		excluded[ExcludedUnknownLoss] = certified - kept
	}
	return coverage, excluded, nil
}

// bracket is the minute range an untimed lost line may belong to, within
// the period; ok is false when the range lies wholly outside it.
func bracket(u UntimedLoss, period Span, late int64) (Span, bool) {
	lo, hi := period.From, period.To
	after, before := u.After, u.Before
	if after > 0 && before > 0 && after > before {
		// Out-of-order neighbours: take the wider bound of the two.
		after, before = before, after
	}
	if after > 0 {
		lo = max(lo, floorMinute(after-late))
	}
	if before > 0 {
		upper, ok := checkedSum(before, late)
		if !ok {
			upper = math.MaxInt64
		}
		hi = min(hi, floorMinute(upper))
	}
	return Span{From: lo, To: hi}, lo <= hi
}

func floorMinute(sec int64) int64 {
	if sec < 0 {
		return (sec - 59) / 60
	}
	return sec / 60
}

// subtract removes every minute of cut from sorted disjoint spans. The
// cuts are merged in a sorted copy and walked once with a forward cursor;
// a cut reaching past one span stays in place for the next.
func subtract(spans, cut []Span) []Span {
	cuts := slices.Clone(cut)
	slices.SortFunc(cuts, func(a, b Span) int { return cmp.Compare(a.From, b.From) })
	merged := cuts[:0]
	for _, c := range cuts {
		if n := len(merged); n > 0 && c.From <= merged[n-1].To {
			merged[n-1].To = max(merged[n-1].To, c.To)
			continue
		}
		merged = append(merged, c)
	}
	var out []Span
	next := 0
spansLoop:
	for _, s := range spans {
		for next < len(merged) && merged[next].To < s.From {
			next++
		}
		from := s.From
		for _, c := range merged[next:] {
			if c.From > s.To {
				break
			}
			if c.From > from {
				out = append(out, Span{From: from, To: c.From - 1})
			}
			// No successor is needed when the cut consumes the rest. In
			// particular, the last representable minute has no successor.
			if c.To >= s.To {
				continue spansLoop
			}
			from = c.To + 1
		}
		out = append(out, Span{From: from, To: s.To})
	}
	return out
}

// RestrictToCoverage returns the records whose minute lies in coverage, in
// their original order, for a replay over validated coverage.
func RestrictToCoverage(records []Record, coverage []Span) []Record {
	var out []Record
	for _, r := range records {
		m := r.T / 60
		i, found := slices.BinarySearchFunc(coverage, m, func(s Span, m int64) int { return cmp.Compare(s.To, m) })
		if found || (i < len(coverage) && coverage[i].From <= m) {
			out = append(out, r)
		}
	}
	return out
}
