package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"math"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
)

// compare sets the legacy path's automatic blocks against what the
// admission preview did with the same findings. It reads the
// anonymized streams of one verified joined run, so a report repeats no host
// identity; it is still private, since it describes one host's responses.
//
//	finding-stream compare --findings findings.jsonl.gz --actions actions.jsonl.gz --status status.json
//
// Each daemon run is reported alone, and only the run the host's status
// was taken in is judged: the status names the entries that run expects.
// It passes the gate once it spans compareMinWindow with nothing
// unexplained and every expected entry covered; an entry still short of
// its floor holds the gate until the run spans compareMaxWindow, and is
// then named unproven. Each preview flip the status names is judged apart
// on its legacy writer's blocks: it passes once compareFlipMinWindow and
// its floor are met with nothing unexplained or refused, in a run whose
// only shortfall is entry coverage. A block whose preview the owner
// withheld for customer standing is explained by that step but adds
// nothing to the floor. A flip that fails fails the run; one still short
// does not.

const errCompareUsage cliError = "usage: finding-stream compare --findings FILE --actions FILE [--status FILE]"

const (
	errCompareWrite    cliError = "comparison output failed"
	errCompareCount    cliError = "comparison count overflow"
	errCompareConflict cliError = "conflicting action identity in comparison evidence"
	errCompareStatus   cliError = "invalid admission run, block entries, preview entries or preview flips in status file"
)

const (
	// compareMinWindow is the shortest run the gate accepts.
	compareMinWindow = 48 * time.Hour
	// compareMaxWindow is the longest a run waits for entries short of
	// their floor before the gate names them unproven.
	compareMaxWindow = 7 * 24 * time.Hour
	// compareFloor is how many matched blocks cover an entry, a scan
	// check that blocked, or a preview flip.
	compareFloor = 3
	// compareFlipMinWindow is the shortest run that can pass a preview
	// flip: single-address paths need three days of previews.
	compareFlipMinWindow = 72 * time.Hour
)

// Only entries that compare can match to a legacy writer may be expected.
var blockEntries = func() map[string]admission.Entry {
	entries := make(map[string]admission.Entry)
	for _, e := range []admission.Entry{
		admission.EntryScan, admission.EntryChallengeTimeout, admission.EntryIncident,
		admission.EntryIncidentSpray, admission.EntryCentral, admission.EntryMailSubnet,
		admission.EntryASNCrawl, admission.EntryNetblock,
	} {
		entries[e.String()] = e
	}
	return entries
}()

// legacyAutomatic are the reason kinds of the legacy automatic block paths.
var legacyAutomatic = map[string]bool{
	"scan": true, "scan_subnet": true, "asn_crawl": true, "challenge_timeout": true, "credential_spray": true,
	"incident": true, "netblock": true, "permblock": true, "central_intel": true,
}

// designedRefusals explain only the listed scan provenance gaps, derived
// responses without a retained root and blocks of a target with customer
// standing. Other refusals remain unexplained.
var designedRefusals = []string{"attribution", "policy", stepRefusal}

// explainedRefusals are the reasons a report names for blocks judged with
// their entry: the designed refusals and a range preview withheld as
// collateral, which only the owner's refused step explains.
var explainedRefusals = append(slices.Clone(designedRefusals), rangeRefusal)

// compareShown bounds the unexplained blocks a report lists.
const compareShown = 20

type summaryKey struct {
	hourEnd  time.Time
	check    string
	decision string
	refusal  string
	entry    string
	kind     string
	preview  string
}

// Shape checks cannot prove a token was emitted by a particular run; the
// joined run's verifier does that. They refuse raw identities and unknown
// vocabulary before a comparison can print any input-derived field.
func compareToken(s, prefix string, bytes int) bool {
	if !strings.HasPrefix(s, prefix) || len(s) != len(prefix)+2*bytes {
		return false
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(s, prefix))
	return err == nil && len(decoded) == bytes && strings.ToLower(s) == s
}

func compareActionShape(o anonAction) bool {
	a := NewAnonymizer(make([]byte, 32))
	for s, kind := range map[string]idKind{o.FindingID: idFinding, o.ActionID: idAction, o.IncidentID: idIncident, o.UndoOf: idAction} {
		if s != "" {
			if !compareToken(s, idPrefixes[kind]+"-", 16) {
				return false
			}
			a.ids[s] = kind
		}
	}
	for _, item := range []struct{ value, prefix string }{{o.Hostname, "host-"}, {o.Account, "acct-"}} {
		if item.value != "" {
			if !compareToken(item.value, item.prefix, 3) {
				return false
			}
			a.remember(item.value)
		}
	}
	for _, value := range []string{o.Target, o.ActorIP} {
		if value == "" {
			continue
		}
		addr, err := netip.ParseAddr(value)
		switch {
		case err == nil && addr.String() == value && (anonIPv4Space.Contains(addr) || anonIPv6Space.Contains(addr)):
			a.remember(value)
		case compareToken(value, "tid-", 16):
			a.ids[value] = idTarget
			a.remember(value)
		default:
			return false
		}
	}
	return a.VerifyAction(o) == nil
}

func legacyEntry(o anonAction) string {
	switch o.ReasonKind {
	case "scan":
		return "scan"
	case "scan_subnet":
		// The mail spray subnet block, submitted with its constituents.
		return "mail_subnet"
	case "asn_crawl":
		return "asn_crawl"
	case "credential_spray":
		// The incident spray block of one address.
		return "incident_spray"
	case "central_intel":
		return "central"
	default:
		return o.ReasonKind
	}
}

// stepOnly reports a mail spray range block. While the owner executes after
// the live start, its preview writes a step for every observation or
// withhold, so an hourly count must not stand in for a missing one. A dry
// run or an owner before the live start writes refused steps for its
// withholds but no observe steps, so its observations stay hourly counts.
func stepOnly(o anonAction) bool {
	return legacyEntry(o) == "mail_subnet" && legacyKind(o) == "block_subnet"
}

func legacyKind(o anonAction) string {
	switch o.Action {
	case "block":
		return "block_ip"
	case "block_subnet":
		return "block_subnet"
	case "permblock", "promote":
		return "block_ip"
	default:
		return ""
	}
}

// listedRule identifies the exact intentionally unsupported provenance
// paths. Other policy or attribution refusals remain unexplained. The
// blocks of a judged flip's entries submit rooted work, so a policy
// refusal there is no longer designed. Customer standing withholds a
// block of any entry; a block with no finding spends the unknown check's
// count.
func listedRule(o anonAction, check, reason string, judged []string) (string, bool) {
	if reason == stepRefusal {
		if o.FindingID == "" {
			return "unknown", true
		}
		return check, check != ""
	}
	entry := legacyEntry(o)
	if reason == "policy" && (entry == "netblock" || entry == "permblock" || entry == "challenge_timeout" || entry == "incident" || entry == "incident_spray") {
		if slices.ContainsFunc(judged, func(flip string) bool { return admission.PreviewFlipMatchesEntry(flip, entry) }) {
			return "", false
		}
		return "unknown", true
	}
	if check == "" || check == "local_threat_score" {
		return "", false
	}
	scanPass := false
	for _, producer := range checkpolicy.ProducerTable() {
		if slices.Contains(producer.Spec.Checks, check) {
			scanPass = scanPass || producer.Spec.Observation == admission.ObservationScanPass
		}
	}
	if reason == "attribution" && scanPass {
		if entry == "scan" {
			return check, true
		}
		for _, derived := range checkpolicy.DerivedEntries() {
			if derived.Entry.String() == entry && slices.Contains(derived.Checks, check) &&
				(entry == "challenge_timeout" || entry == "central" || entry == "incident" || entry == "incident_spray" || entry == "asn_crawl" || entry == "mail_subnet") {
				return check, true
			}
		}
	}
	return "", false
}

// previewFlip identifies the legacy writer independently of the admission
// evidence. known is false when the stream lacks the field that separates
// this entry's preview blocks from its executable blocks.
func previewFlip(o anonAction, check string) (flip string, known bool) {
	if o.Action != "block" {
		return "", true
	}
	lifetime := time.Duration(o.DurationNS)
	switch legacyEntry(o) {
	case "incident", "incident_spray":
		return admission.StampedPreviewFlip(admission.EntryIncident, lifetime), lifetime > 0
	case "central":
		return admission.StampedPreviewFlip(admission.EntryCentral, lifetime), lifetime > 0
	case "scan":
		if slices.Contains(checks.MailSprayBlockChecks, check) {
			return admission.FlipMailLoginSpray, true
		}
		return "", check != ""
	default:
		return "", true
	}
}

type compareStepKey struct {
	finding string
	kind    string
	target  anonTarget
}

// compareStep is one observe or withheld step: when it was written, the
// flip a live preview's step names and, when the owner withheld that
// preview, why.
type compareStep struct {
	at      time.Time
	preview string
	refusal string
}

// withheldDecision marks a block explained by its preview's withheld step.
// It explains the block but adds no coverage.
const withheldDecision = "withheld"

func compare(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var findingsPath, actionsPath, statusPath string
	fs.StringVar(&findingsPath, "findings", "", "anonymized finding stream")
	fs.StringVar(&actionsPath, "actions", "", "anonymized action stream")
	fs.StringVar(&statusPath, "status", "", "csm status --json snapshot of the host")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || findingsPath == "" || actionsPath == "" {
		return errCompareUsage
	}
	var status *compareStatus
	if statusPath != "" {
		var err error
		if status, err = readStatus(statusPath); err != nil {
			return err
		}
	}
	checks := map[string]string{}
	if _, err := readStream(findingsPath, kindFindings, 1, func(_ int, data []byte) (time.Time, error) {
		var e alert.AuditEvent
		if err := decodeStrict(data, &e); err != nil {
			return time.Time{}, err
		}
		// Older recordings retain unstamped findings. Their IDs and checks
		// still join actions; the action summaries establish the window.
		if e.V != alert.AuditSchemaVersion || !checkName(e.Check) || e.Check == "unknown" ||
			(e.FindingID != "" && !compareToken(e.FindingID, "fid-", 16)) {
			return time.Time{}, errRowUnverified
		}
		if e.FindingID != "" {
			if prior, exists := checks[e.FindingID]; exists && prior != e.Check {
				return time.Time{}, errRowUnverified
			}
			checks[e.FindingID] = e.Check
		}
		return e.Timestamp, nil
	}); err != nil {
		return err
	}
	var actions []anonAction
	if _, err := readStream(actionsPath, kindActions, 1, func(_ int, data []byte) (time.Time, error) {
		var o anonAction
		if err := decodeStrict(data, &o); err != nil {
			return time.Time{}, err
		}
		if !compareActionShape(o) {
			return time.Time{}, errRowUnverified
		}
		actions = append(actions, o)
		return o.Timestamp, nil
	}); err != nil {
		return err
	}
	report, err := compareRuns(checks, actions, status)
	if err != nil {
		return err
	}
	if _, err = io.WriteString(stdout, report); err != nil {
		return errCompareWrite
	}
	return nil
}

// compareStatus is what a csm status --json snapshot tells compare: the
// run it was taken in, the ledger's ingress generation that the run's
// summaries carry as their epoch, the executable and previewed entries
// expected for coverage, the sorted preview flips, and
// whether the run lost a comparison row or reports no loss state.
type compareStatus struct {
	run        uint64
	entries    []string
	flips      []string
	incomplete *bool
	// executing is set when the owner runs blocks rather than previewing
	// or forecasting them, as when it lists preview flips.
	executing bool
}

// readStatus reads one health.StatusDocument of at most maxStatusBytes. It
// reads nothing else from the file and repeats none of it in an error.
func readStatus(path string) (*compareStatus, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-supplied local input
	if err != nil {
		return nil, errCompareStatus
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxStatusBytes+1))
	if err != nil || len(data) > maxStatusBytes {
		return nil, errCompareStatus
	}
	var doc struct {
		Admission *struct {
			Ledger *struct {
				Ingress struct {
					Generation uint64 `json:"generation"`
				} `json:"ingress"`
			} `json:"ledger"`
			Owner *struct {
				Executing      bool     `json:"executing"`
				BlockEntries   []string `json:"block_entries"`
				PreviewEntries []string `json:"preview_entries"`
				PreviewFlips   []string `json:"preview_flips"`
				DryRun         struct {
					ComparisonIncomplete *bool `json:"comparison_incomplete"`
				} `json:"dry_run"`
			} `json:"owner"`
		} `json:"admission"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err = dec.Decode(&doc); err != nil {
		return nil, errCompareStatus
	}
	if _, err = dec.Token(); err != io.EOF {
		return nil, errCompareStatus
	}
	a := doc.Admission
	if a == nil || a.Ledger == nil || a.Ledger.Ingress.Generation == 0 || a.Owner == nil {
		return nil, errCompareStatus
	}
	status := &compareStatus{
		run:        a.Ledger.Ingress.Generation,
		entries:    []string{},
		incomplete: a.Owner.DryRun.ComparisonIncomplete,
		executing:  a.Owner.Executing,
	}
	for _, e := range a.Owner.BlockEntries {
		if !blockEntries[e].Valid() {
			return nil, errCompareStatus
		}
		if !slices.Contains(status.entries, e) {
			status.entries = append(status.entries, e)
		}
	}
	for _, e := range a.Owner.PreviewEntries {
		if !blockEntries[e].Range() {
			return nil, errCompareStatus
		}
		if !slices.Contains(status.entries, e) {
			status.entries = append(status.entries, e)
		}
	}
	for _, f := range a.Owner.PreviewFlips {
		if !slices.Contains(admission.PreviewFlips(), f) {
			return nil, errCompareStatus
		}
		status.flips = append(status.flips, f)
	}
	slices.Sort(status.flips)
	status.flips = slices.Compact(status.flips)
	return status, nil
}

// maxStatusBytes bounds the status snapshot compare reads.
const maxStatusBytes = 64 << 20

// compareReport judges the records without a status file.
func compareReport(checks map[string]string, actions []anonAction) (string, error) {
	return compareRuns(checks, actions, nil)
}

// compareRun is one daemon run's summaries: their epoch, zero for
// summaries recorded before they named their run.
type compareRun struct {
	summaries         map[summaryKey]uint64
	first, last       time.Time
	invalid, overflow uint64
	unclassified      map[string][]anonAction
	legacy            []compareBlock
	matches           []string
	// flips is each flip the status names with its state in this run.
	flips []string
}

// compareBlock is one legacy block, with the judged flip it belongs to;
// one without a flip is judged with its entry.
type compareBlock struct {
	anonAction
	row  int
	flip string
}

// compareRuns reports each run apart and passes when the run the status
// was taken in passes the gate; status is nil without a status file.
func compareRuns(checks map[string]string, actions []anonAction, status *compareStatus) (string, error) {
	runs := map[uint64]*compareRun{}
	for _, o := range actions {
		if o.Count != 0 {
			r := runs[o.Epoch]
			if r == nil {
				r = &compareRun{summaries: map[summaryKey]uint64{}}
				runs[o.Epoch] = r
			}
			key := summaryKey{o.Timestamp.UTC(), o.Check, o.Result, o.Refusal, o.Entry, o.Action, o.Preview}
			if o.Count > math.MaxUint64-r.summaries[key] {
				return "", errCompareCount
			}
			r.summaries[key] += o.Count
			if r.first.IsZero() || o.Timestamp.Before(r.first) {
				r.first = o.Timestamp
			}
			if o.Timestamp.After(r.last) {
				r.last = o.Timestamp
			}
			switch o.Refusal {
			case "invalid":
				if o.Count > math.MaxUint64-r.invalid {
					return "", errCompareCount
				}
				r.invalid += o.Count
			case "queue_overflow":
				if o.Count > math.MaxUint64-r.overflow {
					return "", errCompareCount
				}
				r.overflow += o.Count
			}
		}
	}
	steps, legacyRows, err := comparisonEvidence(actions)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("admission comparison\n")
	b.WriteString("coverage: the window starts at the first summary, whose hour may be partial; counts are lower bounds; verify collector coverage, idle or missing hours and clean-stop completion\n")
	if len(runs) == 0 {
		b.WriteString("window: no admission summaries: FAIL\n")
	}
	passed := false
	var judged []string
	if status != nil {
		judged = status.flips
	}
	epochs := slices.Sorted(maps.Keys(runs))
	ordered := make([]*compareRun, 0, len(epochs))
	for _, epoch := range epochs {
		r := runs[epoch]
		r.collectLegacy(actions, legacyRows, checks, judged)
		ordered = append(ordered, r)
	}
	var executing *compareRun
	if status != nil && status.executing {
		executing = runs[status.run]
	}
	matchComparisons(checks, ordered, steps, judged, executing)
	for _, epoch := range epochs {
		label := "unmarked"
		if epoch != 0 {
			label = strconv.FormatUint(epoch, 10)
		}
		fmt.Fprintf(&b, "run %s\n", label)
		if runs[epoch].report(&b, checks, epoch, status) {
			passed = true
		}
	}
	b.WriteString("read elsewhere: Critical deferrals and queue evictions (csm status, admission outcomes), handoff p99 (csm_admission_handoff_seconds), corruption/damage (csm status and doctor), collection and clean-stop coverage (collector inventory)\n")
	switch {
	case status == nil:
		b.WriteString("verdict: FAIL: no status file\n")
	case runs[status.run] == nil:
		fmt.Fprintf(&b, "verdict: FAIL: no summaries of run %d\n", status.run)
	case passed:
		fmt.Fprintf(&b, "verdict: pass (run %d)\n", status.run)
	default:
		fmt.Fprintf(&b, "verdict: FAIL: run %d does not pass the gate\n", status.run)
	}
	if status != nil && runs[status.run] != nil && len(status.flips) > 0 {
		fmt.Fprintf(&b, "flips: %s\n", strings.Join(runs[status.run].flips, ", "))
	}
	return b.String(), nil
}

// comparisonEvidence keeps individual observe and withheld steps and
// successful legacy blocks. A durable action has one identity across
// deliveries and runs.
func comparisonEvidence(actions []anonAction) (map[compareStepKey][]compareStep, []int, error) {
	steps := map[compareStepKey][]compareStep{}
	var legacyRows []int
	seen := map[string]int{}
	for i, o := range actions {
		if o.Count != 0 || o.Op != "respond.block_ip" || o.Actor != "daemon" {
			continue
		}
		withheld := o.Result == string(actionlog.Refused) && validStepRefusal(o.Action, o.Refusal)
		step := (o.Result == "observe" || withheld) && strings.HasPrefix(o.ReasonKind, "admission_") &&
			(o.FindingID != "" || o.Action == "block_subnet")
		if !step && (!legacyAutomatic[o.ReasonKind] || legacyKind(o) == "" ||
			(o.Result != "verified" && o.Result != "applied" && o.Result != "dry_run")) {
			continue
		}
		if o.ActionID != "" && (step || o.Result == "verified") {
			// shortcut: assumes one verified row per action ID; revisit when firewall lifecycle rows (AttachLifecycle) are wired.
			if prior, ok := seen[o.ActionID]; ok {
				p := actions[prior]
				if p.Result != o.Result || p.FindingID != o.FindingID || p.Action != o.Action || p.anonTarget != o.anonTarget ||
					p.ReasonKind != o.ReasonKind || p.Preview != o.Preview || p.Refusal != o.Refusal || p.DurationNS != o.DurationNS ||
					((!step || withheld) && !p.Timestamp.Equal(o.Timestamp)) ||
					(withheld && p.ActionVersion != o.ActionVersion) {
					return nil, nil, errCompareConflict
				}
				continue
			}
			seen[o.ActionID] = i
		}
		if step {
			k := compareStepKey{o.FindingID, o.Action, o.anonTarget}
			steps[k] = append(steps[k], compareStep{at: o.Timestamp, preview: o.Preview, refusal: o.Refusal})
		} else {
			legacyRows = append(legacyRows, i)
		}
	}
	return steps, legacyRows, nil
}

func (r *compareRun) collectLegacy(actions []anonAction, rows []int, checks map[string]string, judged []string) {
	// A summary is stamped with the end of the hour it counts, which may
	// have begun before the run: blocks are judged from the start of that
	// hour, but the window counts from the stamp.
	start := r.first.Add(-time.Hour)
	r.unclassified = make(map[string][]anonAction)
	for _, i := range rows {
		o := actions[i]
		if o.Timestamp.Before(start) || !o.Timestamp.Before(r.last) {
			continue
		}
		flip, known := previewFlip(o, checks[o.FindingID])
		if !known {
			ambiguous := false
			for _, candidate := range judged {
				if admission.PreviewFlipMatchesEntry(candidate, legacyEntry(o)) {
					r.unclassified[candidate] = append(r.unclassified[candidate], o)
					ambiguous = true
				}
			}
			if ambiguous {
				continue
			}
		}
		if !slices.Contains(judged, flip) {
			flip = ""
		}
		r.legacy = append(r.legacy, compareBlock{o, i, flip})
	}
	slices.SortStableFunc(r.legacy, func(a, b compareBlock) int { return a.Timestamp.Compare(b.Timestamp) })
}

// report writes one run's comparison and gate, and says whether it is the
// status's run and passed.
func (r *compareRun) report(b *strings.Builder, checks map[string]string, epoch uint64, status *compareStatus) bool {
	var stepped, coalesced, other, entryBlocks int
	designed := map[string]int{}
	var unexplained []anonAction
	blocked, matched := map[string]int{}, map[string]int{}
	flips := map[string]*flipTally{}
	for i, decision := range r.matches {
		block := r.legacy[i]
		if block.flip != "" {
			if flips[block.flip] == nil {
				flips[block.flip] = &flipTally{}
			}
			flips[block.flip].add(block.anonAction, decision)
			continue
		}
		entryBlocks++
		target := legacyEntry(block.anonAction)
		if target == "scan" {
			check := checks[block.FindingID]
			if check == "" {
				check = "unknown"
			}
			target += " " + check
		}
		blocked[target]++
		switch decision {
		case "step":
			stepped++
			matched[target]++
		case "coalesced":
			coalesced++
			matched[target]++
		case "":
			unexplained = append(unexplained, block.anonAction)
		case otherRun:
			other++
		default:
			designed[decision]++
		}
	}
	verdict := func(ok bool) string {
		if ok {
			return "pass"
		}
		return "FAIL"
	}
	span := r.last.Sub(r.first)
	fmt.Fprintf(b, "window: %s to %s, %s: %s", r.first.UTC().Format(time.RFC3339), r.last.UTC().Format(time.RFC3339), span, verdict(span >= compareMinWindow))
	if span < compareMinWindow {
		fmt.Fprintf(b, " (needs %s)", compareMinWindow)
	}
	b.WriteString("\n")
	fmt.Fprintf(b, "legacy automatic actions: %d\n", entryBlocks)
	fmt.Fprintf(b, "  matched by an admission step: %d\n", stepped)
	fmt.Fprintf(b, "  matched by a coalesced admission: %d\n", coalesced)
	total, parts := 0, []string{}
	for _, reason := range explainedRefusals {
		if designed[reason] > 0 {
			total += designed[reason]
			parts = append(parts, fmt.Sprintf("%s %d", reason, designed[reason]))
		}
	}
	fmt.Fprintf(b, "  explained by a designed refusal: %d", total)
	if len(parts) > 0 {
		fmt.Fprintf(b, " (%s)", strings.Join(parts, ", "))
	}
	b.WriteString("\n")
	if other > 0 {
		fmt.Fprintf(b, "  explained by another run's summaries: %d\n", other)
	}
	fmt.Fprintf(b, "  unexplained: %d: %s\n", len(unexplained), verdict(len(unexplained) == 0))
	writeUnexplained(b, checks, unexplained)
	fmt.Fprintf(b, "invalid refusals: %d: %s\n", r.invalid, verdict(r.invalid == 0))
	fmt.Fprintf(b, "queue overflow refusals: %d: %s\n", r.overflow, verdict(r.overflow == 0))
	// Entry coverage is kept apart: a live host's entries stay short for
	// days while its flips can already be judged.
	var reasons []string
	if span < compareMinWindow {
		reasons = append(reasons, "needs "+compareMinWindow.String())
	}
	if len(unexplained) > 0 || r.invalid > 0 || r.overflow > 0 {
		reasons = append(reasons, "unexplained, invalid or queue overflow decisions")
	}
	// A lost row may have been the one that explained a block.
	namedRun := status != nil && epoch == status.run
	if namedRun {
		complete := status.incomplete != nil && !*status.incomplete
		fmt.Fprintf(b, "comparison complete: %s\n", verdict(complete))
		switch {
		case status.incomplete == nil:
			reasons = append(reasons, "status does not say whether comparison rows were lost")
		case *status.incomplete:
			reasons = append(reasons, "the run lost comparison rows")
		}
	}
	failedFlips := r.reportFlips(b, checks, status, flips, span, !namedRun || len(reasons) > 0)
	switch {
	case epoch == 0:
		b.WriteString("gate: FAIL: summaries name no run\n")
		return false
	case status == nil:
		b.WriteString("gate: FAIL: no status file\n")
		return false
	case epoch != status.run:
		fmt.Fprintf(b, "gate: not judged: the status is of run %d\n", status.run)
		return false
	}
	expected := status.entries
	// The floor covers each expected entry; a scan check counts apart once
	// it blocked, and an expected scan entry that never blocked is short.
	targets := map[string]bool{}
	for _, e := range expected {
		if e != "scan" {
			targets[e] = true
		}
	}
	scanBlocked := false
	for target := range blocked {
		if strings.HasPrefix(target, "scan ") {
			targets[target], scanBlocked = true, true
		}
	}
	if slices.Contains(expected, "scan") && !scanBlocked {
		targets["scan"] = true
	}
	fmt.Fprintf(b, "coverage floor: %d matched blocks for each expected entry and each scan check that blocked\n", compareFloor)
	var short []string
	for _, target := range slices.Sorted(maps.Keys(targets)) {
		state := "pass"
		if matched[target] < compareFloor {
			state = "short"
			short = append(short, target)
		}
		fmt.Fprintf(b, "  %s: %d legacy, %d matched: %s\n", target, blocked[target], matched[target], state)
	}
	if len(failedFlips) > 0 {
		reasons = append(reasons, "preview flips FAIL: "+strings.Join(failedFlips, ", "))
	}
	if len(short) > 0 && span < compareMaxWindow {
		reasons = append(reasons, "coverage short until "+compareMaxWindow.String())
	}
	switch {
	case len(reasons) > 0:
		fmt.Fprintf(b, "gate: FAIL: %s\n", strings.Join(reasons, "; "))
		return false
	case len(short) > 0:
		fmt.Fprintf(b, "gate: pass; unproven: %s\n", strings.Join(short, ", "))
	default:
		b.WriteString("gate: pass\n")
	}
	return true
}

func writeUnexplained(b *strings.Builder, checks map[string]string, unexplained []anonAction) {
	for _, o := range unexplained[:min(len(unexplained), compareShown)] {
		id, check := o.FindingID, checks[o.FindingID]
		if id == "" {
			id, check = "no finding id", ""
		}
		line := strings.Join(slices.DeleteFunc([]string{id, check, o.ReasonKind, o.Timestamp.UTC().Format(time.RFC3339)}, func(s string) bool { return s == "" }), " ")
		fmt.Fprintf(b, "    %s\n", line)
	}
}

// flipTally is one preview flip's legacy blocks in a run and what
// explained them.
type flipTally struct {
	legacy, matched, withheld int
	refused                   map[string]int
	unexplained               []anonAction
}

func (t *flipTally) add(o anonAction, decision string) {
	t.legacy++
	switch decision {
	case "step":
		t.matched++
	case withheldDecision:
		t.withheld++
	case "":
		t.unexplained = append(t.unexplained, o)
	default:
		if t.refused == nil {
			t.refused = map[string]int{}
		}
		t.refused[decision]++
	}
}

// reportFlips writes the judgment of each flip the status names, records
// each one's state on r and returns those that failed. A flip passes only
// in a run with no other failure: runFailed holds every flip at short.
// Flips are judged apart, so one flip's failure leaves the others alone.
func (r *compareRun) reportFlips(b *strings.Builder, checks map[string]string, status *compareStatus, flips map[string]*flipTally, span time.Duration, runFailed bool) []string {
	r.flips = nil
	if status == nil || len(status.flips) == 0 {
		return nil
	}
	long := span >= compareFlipMinWindow
	windowState := "pass"
	if !long {
		windowState = "short"
	}
	fmt.Fprintf(b, "preview flips: window %s, needs %s: %s; floor %d matched blocks of each\n", span, compareFlipMinWindow, windowState, compareFloor)
	var failed []string
	for _, flip := range status.flips {
		t := flips[flip]
		if t == nil {
			t = &flipTally{}
		}
		refused, parts := 0, []string{}
		for _, reason := range slices.Sorted(maps.Keys(t.refused)) {
			refused += t.refused[reason]
			parts = append(parts, fmt.Sprintf("%s %d", reason, t.refused[reason]))
		}
		state := "pass"
		switch {
		case refused > 0 || len(t.unexplained) > 0 || len(r.unclassified[flip]) > 0:
			state = "FAIL"
			failed = append(failed, flip)
		case runFailed || !long || t.matched < compareFloor:
			state = "short"
		}
		fmt.Fprintf(b, "  %s: %d legacy, %d matched, %d refused", flip, t.legacy, t.matched, refused)
		if len(parts) > 0 {
			fmt.Fprintf(b, " (%s)", strings.Join(parts, ", "))
		}
		if n := len(r.unclassified[flip]); n > 0 {
			fmt.Fprintf(b, ", %d unclassified", n)
		}
		fmt.Fprintf(b, ", %d unexplained: %s\n", len(t.unexplained), state)
		if t.withheld > 0 {
			fmt.Fprintf(b, "    withheld for customer standing: %d\n", t.withheld)
		}
		writeUnexplained(b, checks, t.unexplained)
		writeUnexplained(b, checks, r.unclassified[flip])
		r.flips = append(r.flips, flip+" "+state)
	}
	return failed
}
