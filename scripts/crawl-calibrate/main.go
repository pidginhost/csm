// Command crawl-calibrate replays a private experiment through replay
// sessions of the exact crawl-detector models into an aggregate report.
//
//	crawl-calibrate --experiment experiment.json --limits limits.json --out report.json
//
// The experiment lists domlog-stream bundles in chronological order, each
// with its coverage proof, a training or scoring role and the learning
// states the operator declares for its minutes, plus the parameter sets to
// replay and the predeclared truth of every scored episode. Every bundle is
// read once and checked against its manifest; bundles must share one salt
// and identity contract, follow one another in time and agree on every
// identity digest. Without parameter sets the report holds only volume,
// silence and shape diagnostics, over each site's observed extent where a
// bundle has no proof. A replay needs a proof bound to every manifest and
// uses only certified minutes without unknown loss.
//
// Each parameter set runs one session over all bundles, so scored minutes
// are judged against history learned only from earlier minutes, with
// windows running on across adjacent bundles. The report records the
// experiment's and every bundle's provenance, per-bundle coverage and line
// counts, volume over usable minutes, load and key churn, and for every run
// the scored High transitions, per-site and per-day denominators, episode
// outcomes against the truth, findings already active when scoring began,
// each key's seasonal profile and concentration and, with a sketch, how an
// independent exact session's decisions compare. Sites appear only
// as pseudonyms. A replay is a hypothesis about the detector; its numbers
// feed a private review and approve no setting.
//
// The limits file caps input bytes, rows, sites, keys, minutes, runs,
// events, packed state, metadata entries and work. The experiment is held
// to it before any bundle is opened and again while bundles stream; a run
// past any cap ends without a report.
//
// With --full-bounds DIR, every run also measures what replaying a
// synthetic inventory at its full detail costs this process, checkpoints
// and restores it in its own run directory, and drains synthetic logs
// through a budgeted follower model; --profile DIR adds CPU, heap and
// allocation profiles.
//
// With --assertions FILE, a private assertions file frozen with the
// experiment's digest judges the report. The report, with every check, is
// written first; any failed check then exits 1.
package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"syscall"

	"github.com/pidginhost/csm/internal/crawlreplay"
)

// cliError is a fixed message: a refusal never repeats a path or input bytes.
type cliError string

func (e cliError) Error() string { return string(e) }

const (
	errUsage             cliError = "usage: crawl-calibrate --experiment FILE --limits FILE --out FILE [--full-bounds DIR [--profile DIR]] [--assertions FILE]"
	errExperiment        cliError = "experiment is invalid"
	errManifest          cliError = "manifest is missing, not canonical or unsupported"
	errCoverage          cliError = "a replay needs a coverage proof for every bundle, and each proof must match its manifest"
	errBundle            cliError = "bundle files or rows do not match the manifest"
	errSequence          cliError = "bundles must share one salt and follow one another in time"
	errIdentity          cliError = "bundles disagree on an identity digest: their registries forked or were restored"
	errTruth             cliError = "episode truth is invalid or disagrees with the labeled records"
	errGrid              cliError = "grid is invalid"
	errLimits            cliError = "experiment exceeds its limits"
	errOutput            cliError = "report cannot be written or already exists"
	errDirtyBuild        cliError = "tool revision unknown or modified: build from a clean checkout with go build"
	errMeasurement       cliError = "resource measurement is unavailable on this system"
	errMeasurementFailed cliError = "resource measurement failed or is incomplete"
)

// Coverage kinds a report can rest on.
const (
	coverageCertified   = "certified"
	coverageUnqualified = "unqualified_extent"
)

type fixtureResult struct {
	Fixture string                      `json:"fixture"`
	Episode crawlreplay.EpisodeResult   `json:"episode"`
	Sketch  *crawlreplay.SketchAccuracy `json:"sketch,omitempty"`
}

type runResult struct {
	Run            gridRun             `json:"run"`
	FootprintBytes int64               `json:"footprint_bytes,omitempty"`
	Scoring        crawlreplay.Scoring `json:"scoring"`
	// Exact is the independent exact session's scoring when a sketch
	// decides, so the two end-to-end outcomes can be compared.
	Exact       *crawlreplay.Scoring        `json:"exact,omitempty"`
	Evaluations int64                       `json:"evaluations"` // scored minutes only, as below
	Anomalous   int64                       `json:"anomalous"`
	ScopeLevels map[uint8]int               `json:"scope_levels"` // selected level at minutes with anomalies
	MaxActive   map[uint8]int               `json:"max_active"`   // most keys judged in one minute, per level
	Keys        map[uint8]int               `json:"keys"`         // distinct site keys judged, per level
	MaxBindings int64                       `json:"max_bindings"` // most distinct bindings in one key's window
	Sketch      *crawlreplay.SketchAccuracy `json:"sketch,omitempty"`
	Fixtures    []fixtureResult             `json:"fixtures"`
	// KeyReports hold every key of the deciding session: cohort flags and
	// slots of its final baseline, samples of all its scored windows.
	KeyReports []crawlreplay.KeyReport `json:"key_reports"`
	// FullBounds, Resources and ReadTicks are the run's synthetic
	// measurement under --full-bounds: its resource sample, per-minute
	// series and the read exercise's ticks by site.
	FullBounds *crawlreplay.ResourceSample `json:"full_bounds,omitempty"`
	Resources  *crawlreplay.ResourceSeries `json:"resources,omitempty"`
	ReadTicks  []crawlreplay.BudgetTick    `json:"read_ticks,omitempty"`
}

type shapeReport struct {
	Lateness       crawlreplay.Quantiles           `json:"lateness_seconds"`
	WindowKeys     map[uint8]crawlreplay.Quantiles `json:"window_keys"`
	WindowBindings crawlreplay.Quantiles           `json:"window_bindings"`
	NewKeysPerHour map[uint8]crawlreplay.Quantiles `json:"new_keys_per_hour"`
}

type siteSilence struct {
	Bundle  int    `json:"bundle"`
	Site    string `json:"site"`
	Minutes int64  `json:"minutes"`
}

// bundleProvenance names what one bundle contributed.
type bundleProvenance struct {
	Role            string                      `json:"role"`
	Score           []crawlreplay.Span          `json:"score,omitempty"`
	ManifestSHA256  string                      `json:"manifest_sha256"`
	Converter       crawlreplay.ToolRevision    `json:"converter"`
	Period          crawlreplay.Span            `json:"period"`
	BotEvidence     *crawlreplay.BotEvidenceRef `json:"bot_evidence,omitempty"`
	Coverage        string                      `json:"coverage"`
	ProofSHA256     string                      `json:"proof_sha256,omitempty"`
	LatenessSeconds int64                       `json:"lateness_seconds,omitempty"`
}

// provenance names what a report rests on: the experiment, the calibrator,
// the shared salt and identity contract, and every bundle.
type provenance struct {
	ExperimentSHA256 string                   `json:"experiment_sha256"`
	LimitsSHA256     string                   `json:"limits_sha256"`
	Calibrator       crawlreplay.ToolRevision `json:"calibrator"`
	StreamVersion    int                      `json:"stream_version"`
	IdentityVersion  int                      `json:"identity_version"`
	SaltFingerprint  string                   `json:"salt_fingerprint"`
	Coverage         string                   `json:"coverage"`
	Bundles          []bundleProvenance       `json:"bundles"`
}

// siteCoverage is one bundle site's minutes and line accounting.
type siteCoverage struct {
	Bundle           int               `json:"bundle"`
	Site             string            `json:"site"`
	Extent           *crawlreplay.Span `json:"extent,omitempty"`
	CertifiedMinutes int64             `json:"certified_minutes"`
	CoveredMinutes   int64             `json:"covered_minutes"`
	Excluded         map[string]int64  `json:"excluded,omitempty"`
	Lines            map[string]int64  `json:"lines"`
	UnplacedBytes    int64             `json:"unplaced_bytes"`
	// Usable are the certified minutes left after unknown loss, none
	// without a proof; the rest of the bundle period is unknown.
	Usable         []crawlreplay.Span `json:"usable"`
	UnknownMinutes int64              `json:"unknown_minutes"`
}

type report struct {
	Provenance provenance     `json:"provenance"`
	Window     int            `json:"window"`
	Sites      int            `json:"sites"`
	Coverage   []siteCoverage `json:"coverage"`
	// Volume samples only usable minutes, silent ones as zeros: the host
	// over their union, sites over their own. ObservedVolume is the
	// unqualified observed extent within the bundle periods.
	Volume         crawlreplay.HostVolume   `json:"volume"`
	ObservedVolume *crawlreplay.HostVolume  `json:"observed_volume,omitempty"`
	SiteVolumes    []crawlreplay.SiteVolume `json:"site_volumes"`
	UnplacedBytes  int64                    `json:"unplaced_bytes"` // sum of coverage unplaced bytes
	// Silences is each bundle site's longest run without a logged line
	// within the minutes the report rests on, longest first. Without a
	// proof that is the observed extent, and silence there proves nothing.
	Silences []siteSilence `json:"silences"`
	Shape    shapeReport   `json:"shape"`
	Runs     []runResult   `json:"runs"`
	// Acceptance holds the assertions' checks, only with --assertions.
	Acceptance *acceptanceResult `json:"acceptance,omitempty"`
	// Acceptance starts while the report's entries are still held.
	usage ledger
}

// env is what tests replace: the build stamp the report records, and the
// replay, so a report too hard to produce can be judged.
type env struct {
	revision  func() crawlreplay.ToolRevision
	calibrate func(experiment, crawlreplay.ExperimentLimits, crawlreplay.ToolRevision) (report, error)
}

func defaultEnv() env { return env{revision: readBuildRevision, calibrate: calibrate} }

func readBuildRevision() crawlreplay.ToolRevision {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return crawlreplay.ToolRevision{Dirty: true}
	}
	t := crawlreplay.ToolRevision{GoVersion: info.GoVersion, Dirty: true}
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			t.Revision = s.Value
		case "vcs.modified":
			t.Dirty = s.Value != "false"
		}
	}
	return t
}

// cli runs the command and reports a refusal, always a fixed message, on
// stderr. It returns the process exit status.
func cli(args []string, stderr io.Writer, e env) int {
	if err := run(args, e); err != nil {
		fmt.Fprintln(stderr, "crawl-calibrate:", err)
		return 1
	}
	return 0
}

func main() { os.Exit(cli(os.Args[1:], os.Stderr, defaultEnv())) }

func run(args []string, e env) error {
	var path, limitsPath, out, fullBounds, profile, assertionsPath string
	fs := flag.NewFlagSet("crawl-calibrate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&path, "experiment", "", "")
	fs.StringVar(&limitsPath, "limits", "", "")
	fs.StringVar(&out, "out", "", "")
	fs.StringVar(&fullBounds, "full-bounds", "", "")
	fs.StringVar(&profile, "profile", "", "")
	fs.StringVar(&assertionsPath, "assertions", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || path == "" || limitsPath == "" || out == "" {
		return errUsage
	}
	var emptyDir, judged bool
	fs.Visit(func(f *flag.Flag) {
		if (f.Name == "full-bounds" || f.Name == "profile") && f.Value.String() == "" {
			emptyDir = true
		}
		// An empty name is a control that cannot be read, never no control.
		judged = judged || f.Name == "assertions"
	})
	if emptyDir {
		return errGrid
	}
	tool := e.revision()
	if !tool.Clean() {
		return errDirtyBuild
	}
	if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
		return errOutput
	}
	l, limitsSHA256, err := loadLimits(limitsPath)
	if err != nil {
		return err
	}
	x, err := loadExperiment(path, l)
	if err != nil {
		return err
	}
	var assertions assertionsFile
	var assertionsSHA256 string
	if judged {
		if assertions, assertionsSHA256, err = loadAssertions(assertionsPath); err != nil {
			return err
		}
	}
	if fullBounds != "" {
		if x.fullBoundsDir, err = filepath.Abs(fullBounds); err != nil {
			return errOutput
		}
	}
	if profile != "" {
		if x.profileDir, err = filepath.Abs(profile); err != nil {
			return errOutput
		}
	}
	if err = checkMeasurement(x); err != nil {
		return err
	}
	if err = preflightMeasurement(x, out); err != nil {
		return err
	}
	// The assertions stay in memory during replay. Leave their entries
	// available for judgeWithinLimits to charge alongside the report.
	replayLimits := l
	replayLimits.MaxEntries -= int64(len(assertions.Assertions))
	if replayLimits.MaxEntries <= 0 {
		return errLimits
	}
	rep, err := e.calibrate(x, replayLimits, tool)
	if err != nil {
		return err
	}
	rep.Provenance.LimitsSHA256 = limitsSHA256
	if judged {
		if rep.Acceptance, err = judgeWithinLimits(rep, assertions, l); err != nil {
			return err
		}
		rep.Acceptance.AssertionsSHA256 = assertionsSHA256
	}
	if err = writeReport(out, rep); err != nil {
		return err
	}
	if rep.Acceptance != nil && !rep.Acceptance.Passed {
		return errAcceptance
	}
	return nil
}

// calibrate replays an experiment into its report, once run has checked
// its controls and destinations.
func calibrate(x experiment, l crawlreplay.ExperimentLimits, tool crawlreplay.ToolRevision) (report, error) {
	c, err := newCalibration(x, l)
	if err != nil {
		return report{}, err
	}
	for _, b := range x.Bundles {
		if err = c.lifecycle(b); err != nil {
			return report{}, err
		}
		if err = c.bundle(b); err != nil {
			return report{}, err
		}
	}
	for _, r := range c.runs {
		if err = r.addFixtures(x.Fixtures); err != nil {
			return report{}, err
		}
	}
	if x.fullBoundsDir != "" {
		for i, r := range c.runs {
			if err = r.measure(x, i); err != nil {
				return report{}, err
			}
		}
	}
	return c.report(tool)
}

// openInput opens a private input without following a symlink or blocking
// on a FIFO, and refuses anything but a regular file.
func openInput(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- operator-chosen private input; symlinks refused
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, errBundle
	}
	return f, nil
}

// readMetadata reads a bundle's manifest or proof through the input
// budget. A budget refusal is errLimits; any other failure is errBundle.
func (c *calibration) readMetadata(path string) ([]byte, int64, error) {
	f, err := openInput(path)
	if err != nil {
		return nil, 0, err
	}
	raw, readErr := io.ReadAll(c.input.Reader(f))
	closeErr := f.Close()
	switch {
	case c.input.Err() != nil:
		return nil, 0, errLimits
	case readErr != nil || closeErr != nil:
		return nil, 0, errBundle
	}
	// Count the document's array elements before decoding allocates them;
	// they stay held while the bundle is read.
	elements, err := countElements(raw, c.ledger.l.MaxEntries-c.ledger.entries, "sites", c.ledger.l.MaxSites)
	if err != nil {
		return nil, 0, err
	}
	// The validator takes an owned snapshot and indexes the metadata.
	held, err := c.ledger.holdAll([2]int64{elements, 3})
	if err != nil {
		return nil, 0, err
	}
	if err = c.ledger.charge(elements); err != nil {
		return nil, 0, err
	}
	return raw, held, nil
}

// runState is one parameter set's sessions and scorers across all bundles.
type runState struct {
	ledger      *ledger
	readPlan    crawlreplay.ReadPlan
	result      runResult
	config      crawlreplay.SessionConfig // the deciding session's
	session     *crawlreplay.ReplaySession
	scorer      *crawlreplay.Scorer
	reporter    *crawlreplay.KeyReporter   // fed by the deciding session
	exact       *crawlreplay.ReplaySession // with a sketch: the independent exact session
	exactScorer *crawlreplay.Scorer
	pairing     *crawlreplay.Pairing
	keys        map[siteKey]bool
}

// exactConfig is the configuration of the independent exact session.
func (r *runState) exactConfig() crawlreplay.SessionConfig {
	cfg := r.config
	cfg.Sketch, cfg.Frequencies = nil, false
	return cfg
}

type siteKey struct {
	site string
	key  crawlreplay.KeyID
}

// calibration accumulates the report while bundles stream through
// validation. Nothing it holds is written unless every bundle validates.
type calibration struct {
	x      experiment
	input  *crawlreplay.InputBudget
	ledger *ledger
	// keys are the site keys every session holds, retained and retired;
	// siteKeys counts them per site.
	keys         map[siteKey]bool
	siteKeys     map[string]int64
	windows      map[string]int64
	sessions     int64
	shapeSamples int64
	onsets       map[episodeSite]bool
	salt         string
	lastTo       int64
	certified    bool
	identity     map[string]string // pseudonym -> digest across bundles
	sites        map[string]bool
	volumes      []crawlreplay.Volume
	usable       map[string][]crawlreplay.Span // usable minutes of every bundle, by site
	shapes       shapeTrackers
	coverage     []siteCoverage
	silences     []siteSilence
	bundles      []bundleProvenance
	runs         []*runState
	// The bundle being read.
	spec     experimentBundle
	index    int
	minutes  map[string][]crawlreplay.Span // what each site's replay may use
	logged   map[string][]int64
	current  []crawlreplay.Record
	replayed map[string]bool
	held     int64 // entries released when the bundle ends
	prepaid  int64 // declared rows still available to the stream
}

func newCalibration(x experiment, l crawlreplay.ExperimentLimits) (*calibration, error) {
	var err error
	c := &calibration{x: x, certified: true, identity: map[string]string{}, sites: map[string]bool{},
		shapes: shapeTrackers{}, ledger: &ledger{l: l}, keys: map[siteKey]bool{}, siteKeys: map[string]int64{}}
	c.windows = map[string]int64{}
	c.onsets = map[episodeSite]bool{}
	c.usable = map[string][]crawlreplay.Span{}
	for _, g := range x.Runs {
		c.sessions += g.sessions()
	}
	if err = c.reserveControls(); err != nil {
		return nil, err
	}
	// Fixture replays are known products: reserve them before any bundle.
	var peak int64
	for _, g := range x.Runs {
		for _, f := range x.Fixtures {
			entries, entryErr := crawlreplay.FixtureEntries(f, g.workload())
			if entryErr != nil {
				return nil, errLimits
			}
			peak = max(peak, entries+fixtureTruthEntries)
			n, workErr := crawlreplay.FixtureWork(f, g.workload())
			if workErr != nil {
				return nil, errLimits
			}
			if err = c.ledger.charge(n); err != nil {
				return nil, err
			}
		}
	}
	// Synthetic logs share the experiment's input budget with the bundles.
	inputLimits := l
	for _, g := range x.Runs {
		r := &runState{ledger: c.ledger, result: newRunResult(g)}
		c.runs = append(c.runs, r)
		if g.FullBounds == nil {
			continue
		}
		work, entries, costErr := crawlreplay.MeasurementCost(g.workload())
		if costErr != nil {
			return nil, gridError(costErr)
		}
		peak = max(peak, entries)
		r.readPlan, err = g.FullBounds.ReadBudget.Plan(g.FullBounds.Inventory)
		if err != nil {
			return nil, gridError(err)
		}
		if readFileBytes > l.MaxInputBytes || r.readPlan.Bytes > inputLimits.MaxTotalInputBytes {
			return nil, errLimits
		}
		inputLimits.MaxTotalInputBytes -= r.readPlan.Bytes
		if err = c.ledger.hold(r.readPlan.Entries); err != nil {
			return nil, err
		}
		if err = c.ledger.charge(work); err != nil {
			return nil, err
		}
	}
	if c.input, err = crawlreplay.NewInputBudget(inputLimits); err != nil {
		return nil, errLimits
	}
	if peak > l.MaxEntries-c.ledger.entries {
		return nil, errLimits
	}
	for _, r := range c.runs {
		g := r.result.Run
		r.keys = map[siteKey]bool{}
		r.reporter = crawlreplay.NewKeyReporter(g.Params.W)
		r.config = crawlreplay.SessionConfig{Params: g.Params, Sketch: g.Sketch, Shuffle: g.Shuffle, IdentityVersion: x.IdentityVersion, Frequencies: true}
		if g.Sketch != nil {
			footprint, ok := crawlreplay.FootprintChecked(g.Params, *g.Sketch)
			if !ok {
				return nil, errLimits
			}
			r.result.FootprintBytes = footprint
		}
		if r.session, err = crawlreplay.NewReplaySession(r.config); err != nil {
			return nil, gridError(err)
		}
		if r.scorer, err = crawlreplay.NewScorer(g.Params, x.Truth); err != nil {
			return nil, errTruth
		}
		if g.Sketch != nil {
			if r.exact, err = crawlreplay.NewReplaySession(r.exactConfig()); err != nil {
				return nil, gridError(err)
			}
			if r.exactScorer, err = crawlreplay.NewScorer(g.Params, x.Truth); err != nil {
				return nil, errTruth
			}
			r.pairing = crawlreplay.NewPairing()
		}
	}
	return c, nil
}

// lifecycle restores and evicts, before a later bundle, in every deciding
// and paired session alike. Scorers and reporters carry on unchanged.
func (c *calibration) lifecycle(b experimentBundle) error {
	if !b.RestoreBefore && len(b.EvictBefore) == 0 {
		return nil
	}
	held := int64(len(b.EvictBefore))
	if err := c.ledger.hold(held); err != nil {
		return err
	}
	defer c.ledger.release(held)
	affected := make(map[string]bool)
	for _, ev := range b.EvictBefore {
		affected[ev.Site] = true
	}
	for _, r := range c.runs {
		next, err := c.renew(r.session, r.config, b)
		if err != nil {
			return err
		}
		r.session = next
		if r.exact != nil {
			if next, err = c.renew(r.exact, r.exactConfig(), b); err != nil {
				return err
			}
			r.exact = next
		}
	}
	// An evicted site may never appear in another bundle.
	for site := range affected {
		c.releaseWindows(site)
	}
	return nil
}

// renew restores a snapshot of s under its own configuration, then evicts
// the declared detail. A session that refuses either is a grid error.
func (c *calibration) renew(s *crawlreplay.ReplaySession, cfg crawlreplay.SessionConfig, b experimentBundle) (*crawlreplay.ReplaySession, error) {
	if b.RestoreBefore {
		// The snapshot bytes, their decoded form and the restored state
		// coexist; each entry is written, read and rebuilt.
		n := s.SnapshotEntries()
		validation, err := s.RestoreValidationWork()
		if err != nil || c.ledger.chargeAll([2]int64{n, 3}, [2]int64{validation, 1}) != nil {
			return nil, errLimits
		}
		held, err := c.ledger.holdAll([2]int64{n, 3})
		if err != nil {
			return nil, err
		}
		defer c.ledger.release(held)
		raw, err := s.Snapshot()
		if err != nil {
			return nil, errGrid
		}
		restored, inv, err := crawlreplay.Restore(raw, cfg)
		if err != nil || inv != (crawlreplay.Invalidation{}) {
			return nil, errGrid
		}
		s = restored
	}
	if err := c.ledger.charge(int64(len(b.EvictBefore))); err != nil {
		return nil, err
	}
	for _, ev := range b.EvictBefore {
		if s.Evict(ev.Site, ev.Key) != nil {
			return nil, errGrid
		}
	}
	return s, nil
}

// bundle validates one bundle and replays its sites through every run.
func (c *calibration) bundle(b experimentBundle) error {
	c.held = 0
	defer func() {
		c.logged, c.minutes, c.replayed = nil, nil, nil
		c.ledger.release(c.held)
	}()
	raw, elements, err := c.readMetadata(b.Manifest)
	if errors.Is(err, errLimits) {
		return errLimits
	}
	if err != nil {
		return errManifest
	}
	c.held += elements
	m, err := crawlreplay.DecodeManifest(raw)
	if err != nil {
		return errManifest
	}
	switch {
	case c.salt != "" && m.SaltFingerprint != c.salt,
		c.salt != "" && m.Period.From <= c.lastTo:
		return errSequence
	}
	c.salt, c.lastTo = m.SaltFingerprint, m.Period.To
	if err = c.reserveBundle(b, m); err != nil {
		return err
	}
	if err = checkBundle(b, m); err != nil {
		return err
	}
	for _, id := range m.Identities {
		if d, ok := c.identity[id.Pseudonym]; ok && d != id.Digest {
			return errIdentity
		}
		c.identity[id.Pseudonym] = id.Digest
	}
	prov := bundleProvenance{Role: b.Role, Score: b.Score, ManifestSHA256: m.Digest(), Converter: m.Tool, Period: m.Period,
		BotEvidence: m.BotEvidence, Coverage: coverageUnqualified}
	var proof *crawlreplay.CoverageProof
	if b.Coverage != "" {
		pb, elements, readErr := c.readMetadata(b.Coverage)
		if errors.Is(readErr, errLimits) {
			return errLimits
		}
		if readErr != nil {
			return errCoverage
		}
		c.held += elements
		if proof, err = crawlreplay.DecodeCoverageProof(pb); err != nil {
			return errCoverage
		}
		if c.ledger.l.CheckProof(proof) != nil {
			return errLimits
		}
		prov.Coverage, prov.ProofSHA256, prov.LatenessSeconds = coverageCertified, proof.Digest(), proof.LatenessSeconds
	} else {
		c.certified = false
	}
	volumeFile, err := openInput(b.Volume)
	if err != nil {
		return errBundle
	}
	defer volumeFile.Close()
	recordsFile, err := openInput(b.Records)
	if err != nil {
		return errBundle
	}
	defer recordsFile.Close()
	c.begin(b)
	sites, err := crawlreplay.ValidateBundle(crawlreplay.BundleInput{Manifest: m, Proof: proof, Volume: volumeFile, Records: recordsFile,
		Budget: c.input}, c.x.IdentityVersion, crawlreplay.BundleVisitor{BeforeRow: c.beforeRow, Volume: c.volume, Sites: c.bundleSites, Record: c.record})
	if err == nil {
		err = c.flush()
	}
	if err == nil {
		err = c.quietSites(sites)
	}
	switch {
	case errors.Is(err, errLimits), errors.Is(err, crawlreplay.ErrLimits):
		return errLimits
	case errors.Is(err, crawlreplay.ErrProof):
		return errCoverage
	case errors.Is(err, crawlreplay.ErrManifest):
		return errManifest
	case errors.Is(err, crawlreplay.ErrTruth):
		return errTruth
	case errors.Is(err, crawlreplay.ErrSession):
		return errExperiment
	case err != nil:
		return errBundle
	}
	c.bundles = append(c.bundles, prov)
	c.finishBundle(m, sites)
	return nil
}

// reserveBundle holds a decoded manifest to the limits before any output
// is read: the sites it adds to the experiment, its identities, its
// declared rows as work and the validator maps those rows can grow.
func (c *calibration) reserveBundle(b experimentBundle, m crawlreplay.Manifest) error {
	if c.ledger.l.CheckManifest(m) != nil {
		return errLimits
	}
	var sites, identities, rows int64
	for _, s := range m.Sites {
		if !c.sites[s.Site] {
			sites++
		}
	}
	if int64(len(c.sites))+sites > int64(c.ledger.l.MaxSites) {
		return errLimits
	}
	for _, id := range m.Identities {
		if _, ok := c.identity[id.Pseudonym]; !ok {
			identities++
		}
	}
	for _, o := range m.Outputs {
		var ok bool
		if rows, ok = checkedAdd(rows, o.Rows); !ok {
			return errLimits
		}
	}
	// State selection walks every declaration for each manifest site.
	count := int64(len(m.Sites))
	if err := c.ledger.chargeAll([2]int64{count, int64(len(b.States))}, [2]int64{count, 2}); err != nil {
		return err
	}
	// Each site has an identity in both the site and usable span indexes.
	// Each bundle contributes provenance, coverage and silence samples.
	if _, err := c.ledger.holdAll([2]int64{sites, 2}, [2]int64{identities, 1}, [2]int64{count, 2}, [2]int64{1, 1}); err != nil {
		return err
	}
	c.prepaid = rows
	return c.reserveRows(rows)
}

func (c *calibration) reserveRows(rows int64) error {
	if err := c.ledger.charge(rows); err != nil {
		return err
	}
	// Volume rows index the site-minute and three counters. Records
	// can add two hierarchy edges and two minute counters.
	held, err := c.ledger.holdAll([2]int64{rows, 4})
	c.held += held
	return err
}

func (c *calibration) beforeRow() error {
	if c.prepaid == 0 {
		return c.reserveRows(1)
	}
	c.prepaid--
	return nil
}

// begin starts reading one bundle.
func (c *calibration) begin(b experimentBundle) {
	c.spec, c.index, c.minutes, c.logged, c.current, c.replayed = b, len(c.bundles), map[string][]crawlreplay.Span{},
		map[string][]int64{}, nil, map[string]bool{}
}

// volume keeps a volume row for the report and its minute for this
// bundle's silences.
func (c *calibration) volume(v crawlreplay.Volume) error {
	if err := c.ledger.hold(2); err != nil {
		return err
	}
	c.held++
	c.volumes = append(c.volumes, v)
	c.logged[v.Site] = append(c.logged[v.Site], v.Minute)
	return nil
}

// bundleSites picks the minutes each site's replay may use: its certified
// coverage, or, without a proof, its observed extent for diagnostics only.
func (c *calibration) bundleSites(sites []crawlreplay.BundleSite) error {
	for _, s := range sites {
		if !c.sites[s.Site] && c.spec.Coverage == "" {
			c.usable[s.Site] = nil
		}
		c.sites[s.Site] = true
		switch {
		case c.spec.Coverage != "":
			// The usable spans stay for coverage and certified volume.
			if _, err := c.ledger.holdAll([2]int64{int64(len(s.Coverage)), 2}); err != nil {
				return err
			}
			c.minutes[s.Site] = s.Coverage
			c.usable[s.Site] = append(c.usable[s.Site], s.Coverage...)
		case s.Extent != nil:
			c.minutes[s.Site] = []crawlreplay.Span{*s.Extent}
		}
	}
	return nil
}

func (c *calibration) record(r crawlreplay.Record) error {
	if len(c.current) > 0 && r.Site != c.current[0].Site {
		if err := c.flush(); err != nil {
			return err
		}
	}
	if err := c.ledger.hold(1); err != nil {
		return err
	}
	c.current = append(c.current, r)
	return nil
}

func (c *calibration) flush() error {
	if len(c.current) == 0 {
		return nil
	}
	err := c.replaySite(c.current[0].Site, c.current)
	c.ledger.release(int64(len(c.current)))
	c.current = nil
	return err
}

// quietSites replays the sites that logged nothing in this bundle, so keys
// learned earlier see their covered silent minutes.
func (c *calibration) quietSites(sites []crawlreplay.BundleSite) error {
	for _, s := range sites {
		if !c.replayed[s.Site] {
			if err := c.replaySite(s.Site, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// replaySite feeds one site's validated records, including those in
// excluded minutes, to every run: the scorers take onsets from all of them,
// the sessions replay the covered ones.
func (c *calibration) replaySite(name string, records []crawlreplay.Record) error {
	c.replayed[name] = true
	cov := c.minutes[name]
	// Filtering and diagnostics both copy records before replay.
	all := int64(len(records))
	if err := c.ledger.charge(all); err != nil {
		return err
	}
	copies, err := c.ledger.holdAll([2]int64{all, 3})
	if err != nil {
		return err
	}
	defer c.ledger.release(copies)
	restricted := crawlreplay.RestrictToCoverage(records, cov)
	held, err := c.reserveSite(name, records, restricted, cov)
	defer c.ledger.release(held)
	if err != nil {
		return err
	}
	// Timestamp disorder describes the source stream; excluded minutes
	// must not hide it.
	tracker := c.shapes[name]
	if tracker == nil {
		tracker = crawlreplay.NewShapeTracker(c.x.Window)
		c.shapes[name] = tracker
	}
	before := tracker.SampleCount()
	tracker.Add(crawlreplay.Site{Records: records, Coverage: cov})
	added := tracker.SampleCount() - before
	c.shapeSamples += added
	c.ledger.release(all + 7*minutes(cov) - added)
	if len(c.runs) == 0 {
		c.releaseWindows(name)
		return nil
	}
	seg := crawlreplay.ReplaySegment{Site: name, Records: restricted, Coverage: cov,
		Score: c.spec.Score, States: statesFor(c.spec, name)}
	for _, r := range c.runs {
		if err := r.feed(seg, records); err != nil {
			return err
		}
	}
	c.releaseWindows(name)
	return nil
}

func (r *runState) feed(seg crawlreplay.ReplaySegment, all []crawlreplay.Record) error {
	// A tick can use bindings carried from the previous segment plus
	// three levels per new row. Feed builds the histograms before the
	// callback, including on training ticks.
	held, err := r.ledger.holdAll([2]int64{r.session.WindowEntries(seg.Site), 1}, [2]int64{int64(len(seg.Records)), 3})
	if err != nil {
		return err
	}
	defer r.ledger.release(held)
	if err := r.scorer.Observe(seg.Site, all, seg.Score); err != nil {
		return err
	}
	if r.exact != nil {
		if err := r.exactScorer.Observe(seg.Site, all, seg.Score); err != nil {
			return err
		}
		if err := r.exact.Feed(seg, func(t crawlreplay.Tick) error {
			if err := r.admit(t); err != nil {
				return err
			}
			if t.Scored {
				r.pairing.Exact(t)
			}
			r.exactScorer.Tick(t)
			return nil
		}); err != nil {
			return err
		}
	}
	return r.session.Feed(seg, func(t crawlreplay.Tick) error {
		if err := r.admit(t); err != nil {
			return err
		}
		r.scorer.Tick(t)
		if r.pairing != nil && t.Scored {
			r.pairing.Sketch(t)
		}
		if t.Scored {
			r.count(t)
		}
		return r.observe(t)
	})
}

// observe hands a scored tick to the key reporter. It holds
// everything the reporter could add for each evaluation (a
// key, a rate and ramp bucket, a share and a peak copy), then keeps only
// what the reporter retained.
func (r *runState) observe(t crawlreplay.Tick) error {
	if !t.Scored {
		return nil
	}
	var freq int64
	for _, e := range t.Evaluations {
		freq += int64(len(e.Frequencies))
	}
	upper, err := r.ledger.holdAll([2]int64{freq, 1}, [2]int64{int64(len(t.Evaluations)), 4})
	if err != nil {
		return err
	}
	before := r.reporter.Entries()
	r.reporter.Tick(t)
	r.ledger.release(upper - (r.reporter.Entries() - before))
	return nil
}

// admit refuses a tick before a scorer takes it: an incomplete evaluation
// is unknown evidence no report may rest on, and a scored tick's events
// count against the report's event cap.
func (r *runState) admit(t crawlreplay.Tick) error {
	for _, e := range t.Evaluations {
		if e.Incomplete {
			return errLimits
		}
	}
	if t.Scored {
		if err := r.ledger.event(len(t.Events)); err != nil {
			return err
		}
		for _, ev := range t.Events {
			// A scorer copies the selected keys and labels into every
			// transition and clones the evidence for the final report.
			n := int64(1 + len(ev.Scope.Keys) + len(ev.Labels))
			if _, err := r.ledger.holdAll([2]int64{n, 2}); err != nil {
				return err
			}
			if err := r.ledger.chargeAll([2]int64{n, 2}); err != nil {
				return err
			}
		}
	}
	return nil
}

// count adds one scored tick to the run's load figures.
func (r *runState) count(t crawlreplay.Tick) {
	perLevel := map[uint8]int{}
	anomalous := false
	for _, e := range t.Evaluations {
		r.result.Evaluations++
		perLevel[e.Key.Level]++
		if k := (siteKey{t.Site, e.Key}); !r.keys[k] {
			r.keys[k] = true
			r.result.Keys[e.Key.Level]++
		}
		r.result.MaxBindings = max(r.result.MaxBindings, e.Bindings)
		if e.Anomalous {
			r.result.Anomalous++
			anomalous = true
		}
	}
	for level, n := range perLevel {
		r.result.MaxActive[level] = max(r.result.MaxActive[level], n)
	}
	if anomalous {
		r.result.ScopeLevels[t.Scope.Level]++
	}
}

func (c *calibration) finishBundle(m crawlreplay.Manifest, sites []crawlreplay.BundleSite) {
	for i, s := range sites {
		sm := m.Sites[i]
		sc := siteCoverage{Bundle: c.index, Site: s.Site, Extent: s.Extent, Excluded: s.Excluded, UnplacedBytes: sm.UnplacedBytes, Lines: map[string]int64{
			"records": sm.Records, "oversized": sm.Oversized, "rejected": sm.Rejected, "time_invalid": sm.TimeInvalid,
			"time_future": sm.TimeFuture, "out_of_period": sm.OutOfPeriod, "incomplete": sm.Incomplete,
			"no_target": sm.NoTarget, "attribution_loss": sm.AttributionLoss, "invalid_client": sm.InvalidClient,
			"infrastructure": sm.Infrastructure,
		}}
		sc.CertifiedMinutes, sc.CoveredMinutes = minutes(s.Certified), minutes(s.Coverage)
		sc.Usable = []crawlreplay.Span{}
		if c.spec.Coverage != "" {
			sc.Usable = append(sc.Usable, s.Coverage...)
		}
		sc.UnknownMinutes = minutes([]crawlreplay.Span{m.Period}) - minutes(sc.Usable)
		c.coverage = append(c.coverage, sc)
		logged := c.logged[s.Site]
		slices.Sort(logged)
		var longest int64
		spans := c.minutes[s.Site]
		for j := 0; j < len(spans); j++ {
			span := spans[j]
			// Only an unknown minute interrupts a continuous span.
			for j+1 < len(spans) && spans[j+1].From-1 == span.To {
				j++
				span.To = spans[j].To
			}
			// A gap can split the period into many spans. Consume each
			// logged minute only once across all of them.
			end, _ := slices.BinarySearch(logged, span.To+1)
			longest = max(longest, crawlreplay.LongestSilence(logged[:end], span))
			logged = logged[end:]
		}
		c.silences = append(c.silences, siteSilence{Bundle: c.index, Site: s.Site, Minutes: longest})
	}
}

func (c *calibration) report(tool crawlreplay.ToolRevision) (report, error) {
	rep := report{Window: c.x.Window, Sites: len(c.sites), Coverage: c.coverage, Silences: c.silences, Provenance: provenance{
		ExperimentSHA256: c.x.digest, Calibrator: tool, StreamVersion: crawlreplay.StreamVersion,
		IdentityVersion: c.x.IdentityVersion, SaltFingerprint: c.salt, Coverage: coverageUnqualified, Bundles: c.bundles,
	}}
	if c.certified {
		rep.Provenance.Coverage = coverageCertified
	}
	// Site distributions stay in the report while the other summaries
	// are built, including empty rows for sites that lack proof.
	held := int64(len(c.sites))
	if err := c.ledger.hold(held); err != nil {
		return report{}, err
	}
	defer func() { c.ledger.release(held) }()
	var err error
	if rep.Volume, rep.SiteVolumes, err = c.certifiedVolume(); err != nil {
		return report{}, err
	}
	if len(c.volumes) > 0 {
		var observed crawlreplay.HostVolume
		if observed, err = c.volumeReport(); err != nil {
			return report{}, err
		}
		rep.ObservedVolume = &observed
	}
	for _, sc := range c.coverage {
		var ok bool
		if rep.UnplacedBytes, ok = checkedAdd(rep.UnplacedBytes, sc.UnplacedBytes); !ok {
			return report{}, errLimits
		}
	}
	slices.SortStableFunc(rep.Silences, func(a, b siteSilence) int {
		return cmp.Or(cmp.Compare(b.Minutes, a.Minutes), cmp.Compare(a.Bundle, b.Bundle), cmp.Compare(a.Site, b.Site))
	})
	if err = c.ledger.charge(c.shapeSamples); err != nil {
		return report{}, err
	}
	// The combined samples coexist with a tracker copy or a sorted copy.
	scratch, err := c.ledger.holdAll([2]int64{c.shapeSamples, 2})
	if err != nil {
		return report{}, err
	}
	rep.Shape, err = c.shapes.report()
	c.ledger.release(scratch)
	if err != nil {
		return report{}, err
	}
	rep.Runs = []runResult{}
	for _, r := range c.runs {
		r.result.Scoring = r.scorer.Report()
		if r.exact != nil {
			exact := r.exactScorer.Report()
			acc := r.pairing.Accuracy()
			r.result.Exact, r.result.Sketch = &exact, &acc
		}
		var n int64
		n, err = r.keyReports(int64(len(c.keys)))
		held += n
		if err != nil {
			return report{}, err
		}
		rep.Runs = append(rep.Runs, r.result)
	}
	rep.usage = *c.ledger
	return rep, nil
}

// keyReports joins the reporter's samples to the deciding session's final
// key states, for at most keys keys. It returns the entries the reports
// hold; the key states, baseline copies and sort scratch are held only
// while the reports are built. Folding an idle key's silent minutes spends
// key-minutes the segments already charged and the session never used.
func (r *runState) keyReports(keys int64) (int64, error) {
	const perKey = 168 + 8 // slots, identity and summaries
	samples := r.reporter.Entries()
	if err := r.ledger.chargeAll([2]int64{keys, 3 * perKey}, [2]int64{samples, 1}); err != nil {
		return 0, err
	}
	held, err := r.ledger.holdAll([2]int64{keys, perKey})
	if err != nil {
		return 0, err
	}
	scratch, err := r.ledger.holdAll([2]int64{keys, 2 * perKey}, [2]int64{samples, 1})
	if err != nil {
		return held, err
	}
	r.result.KeyReports = r.reporter.Report(r.session.KeyStats())
	r.ledger.release(scratch)
	return held, nil
}

// certifiedVolume summarizes volume over every bundle's usable minutes: the
// host over their union, then each site, in site order.
func (c *calibration) certifiedVolume() (crawlreplay.HostVolume, []crawlreplay.SiteVolume, error) {
	var empty crawlreplay.HostVolume
	var usable int64
	for _, spans := range c.usable {
		var ok bool
		if usable, ok = checkedAdd(usable, minutes(spans)); !ok {
			return empty, nil, errLimits
		}
	}
	sites := int64(len(c.sites))
	rows := int64(len(c.volumes))
	// Lines and bytes go into the pooled and individual site summaries
	// and at most one host minute. Rows are accumulated only once.
	if err := c.ledger.chargeAll([2]int64{usable, 6}, [2]int64{rows, 1}, [2]int64{sites, 1}); err != nil {
		return empty, nil, errLimits
	}
	// Sums by site-minute and by minute, samples, sort scratch and site names.
	scratch, err := c.ledger.holdAll([2]int64{usable, 8}, [2]int64{rows, 2}, [2]int64{sites, 1})
	if err != nil {
		return empty, nil, err
	}
	defer c.ledger.release(scratch)
	host, out, err := crawlreplay.SummarizeVolumeCertifiedBySite(c.volumes, c.usable)
	if err != nil {
		return empty, nil, errLimits
	}
	return host, out, nil
}

func (c *calibration) volumeReport() (crawlreplay.HostVolume, error) {
	var empty crawlreplay.HostVolume
	if len(c.volumes) == 0 {
		return empty, nil
	}
	if err := c.ledger.hold(int64(len(c.bundles))); err != nil {
		return empty, err
	}
	defer c.ledger.release(int64(len(c.bundles)))
	periods := make([]crawlreplay.Span, 0, len(c.bundles))
	var periodMinutes int64
	for _, b := range c.bundles {
		periods = append(periods, b.Period)
		var ok bool
		if periodMinutes, ok = checkedAdd(periodMinutes, minutes([]crawlreplay.Span{b.Period})); !ok {
			return empty, errLimits
		}
	}
	// Two host samples per minute and two per site row. Reserve the
	// aggregate maps, sample slices and the copy used for sorting.
	samples, ok := sumProducts([2]int64{periodMinutes, 2}, [2]int64{int64(len(c.volumes)), 2})
	if !ok || c.ledger.charge(samples) != nil {
		return empty, errLimits
	}
	scratch, err := c.ledger.holdAll([2]int64{samples, 3})
	if err != nil {
		return empty, err
	}
	defer c.ledger.release(scratch)
	volume, err := crawlreplay.SummarizeVolumePeriodsChecked(c.volumes, periods)
	if err != nil {
		return empty, errLimits
	}
	return volume, nil
}

func minutes(spans []crawlreplay.Span) int64 {
	var n int64
	for _, s := range spans {
		n += s.To - s.From + 1
	}
	return n
}

func newRunResult(g gridRun) runResult {
	return runResult{Run: g, ScopeLevels: map[uint8]int{}, MaxActive: map[uint8]int{}, Keys: map[uint8]int{}, Fixtures: []fixtureResult{}}
}

// fixtureTruthEntries is a fixture's truth table: its episode and one key.
const fixtureTruthEntries = 2

// addFixtures replays the synthetic fixtures cold, each scored against its
// attack L1 key. Their work was reserved before the first bundle.
func (r *runState) addFixtures(fixtures []crawlreplay.Fixture) error {
	for _, f := range fixtures {
		entries, err := crawlreplay.FixtureEntries(f, r.result.Run.workload())
		if err != nil || r.ledger.hold(entries+fixtureTruthEntries) != nil {
			return errLimits
		}
		site := f.Site()
		truth, err := fixtureTruth(f, site)
		if err != nil {
			r.ledger.release(entries + fixtureTruthEntries)
			return err
		}
		rep, err := crawlreplay.EvaluateSite(site, r.result.Run.Params,
			crawlreplay.Options{Sketch: r.result.Run.Sketch, Shuffle: r.result.Run.Shuffle, Truth: truth})
		r.ledger.release(entries + fixtureTruthEntries)
		if err != nil {
			return gridError(err)
		}
		if rep.Incomplete > 0 {
			return errLimits
		}
		fr := fixtureResult{Fixture: f.Name, Sketch: rep.Sketch}
		for _, ep := range rep.Episodes {
			if ep.Episode == f.Name {
				fr.Episode = ep
			}
		}
		r.result.Fixtures = append(r.result.Fixtures, fr)
	}
	return nil
}

// fixtureTruth names the L1 key the fixture's attack records feed as the
// only key whose finding detects it, so an ancestor finding never does.
func fixtureTruth(f crawlreplay.Fixture, site crawlreplay.Site) ([]crawlreplay.EpisodeTruth, error) {
	for i := range site.Records {
		r := &site.Records[i]
		if keys := crawlreplay.SessionKeys(r); r.Episode == f.Name && len(keys) == 3 && keys[2].Level == 1 {
			return []crawlreplay.EpisodeTruth{{Episode: f.Name, Label: r.Label, Site: r.Site, Keys: keys[2:]}}, nil
		}
	}
	return nil, errGrid
}

type shapeTrackers map[string]*crawlreplay.ShapeTracker

func (s shapeTrackers) report() (shapeReport, error) {
	all := &shapeAccumulator{lateness: map[int64]int64{}, keys: map[uint8][]float64{}, newKeys: map[uint8][]float64{}}
	for _, tracker := range s {
		all.add(tracker.Report())
	}
	return all.report()
}

type shapeAccumulator struct {
	lateness      map[int64]int64
	bindings      []float64
	keys, newKeys map[uint8][]float64
	overflow      bool // a merged lateness count overflowed
}

func (s *shapeAccumulator) add(sh crawlreplay.SiteShape) {
	for v, n := range sh.Lateness {
		total, ok := checkedAdd(s.lateness[v], n)
		s.overflow = s.overflow || !ok
		s.lateness[v] = total
	}
	s.bindings = append(s.bindings, sh.WindowBindings...)
	for level, v := range sh.WindowKeys {
		s.keys[level] = append(s.keys[level], v...)
	}
	for level, v := range sh.NewKeys {
		s.newKeys[level] = append(s.newKeys[level], v...)
	}
}

func (s *shapeAccumulator) report() (shapeReport, error) {
	lateness, err := crawlreplay.SummarizeCountsChecked(s.lateness)
	if err != nil || s.overflow {
		return shapeReport{}, errLimits
	}
	out := shapeReport{Lateness: lateness, WindowBindings: crawlreplay.Summarize(s.bindings),
		WindowKeys: map[uint8]crawlreplay.Quantiles{}, NewKeysPerHour: map[uint8]crawlreplay.Quantiles{}}
	for level, v := range s.keys {
		out.WindowKeys[level] = crawlreplay.Summarize(v)
	}
	for level, v := range s.newKeys {
		out.NewKeysPerHour[level] = crawlreplay.Summarize(v)
	}
	return out, nil
}

func writeReport(path string, rep report) error {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return errOutput
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- operator-chosen private report
	if err != nil {
		return errOutput
	}
	_, writeErr := f.Write(append(b, '\n'))
	if err := errors.Join(writeErr, f.Close()); err != nil {
		_ = os.Remove(path)
		return errOutput
	}
	return nil
}
