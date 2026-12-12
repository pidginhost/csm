package checks

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

type respondCall struct {
	kind   admission.Kind
	check  string
	target string
	cursor string
	via    admission.Entry
	// rooted is false for a derived response that had no root to answer.
	rooted bool
	// preview marks a response handed through RespondPreview.
	preview bool
	ttl     time.Duration
}

// fakeAdmission records what the funnels hand admission. Mint returns no
// evidence, so a response names the finding minted just before it by its
// check, target and observation cursor; one with no mint before it had no
// root.
type fakeAdmission struct {
	mu      sync.Mutex
	calls   []respondCall
	refused []string
	refuse  bool
	pending *respondCall
	// mint, when set, returns the evidence Mint hands back.
	mint func(f alert.Finding) admission.Evidence
	// executes, mintErr and respondErr set what ExecutesBlock, Mint and
	// Respond report. lease bounds the lifetimes executes covers.
	executes            bool
	lease               time.Duration
	mintErr, respondErr error
	// mintErrs refuses the mint of findings of the named checks only.
	mintErrs map[string]error
	// mintErrFor, when set, refuses the mint of the findings it names.
	mintErrFor func(f alert.Finding) error
	// entries, when set, are the only entries executes covers.
	entries []admission.Entry
}

func (a *fakeAdmission) ExecutesBlock(entry admission.Entry, lifetime time.Duration) (bool, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	listed := a.entries == nil || slices.Contains(a.entries, entry)
	return a.executes, a.executes && listed && (lifetime == 0 || lifetime <= a.lease)
}

func (a *fakeAdmission) Mint(f alert.Finding) (admission.Evidence, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.refuse {
		return admission.Evidence{}, &admission.Error{Reason: admission.ReasonInvalid, Detail: "refused"}
	}
	if a.mintErr != nil {
		return admission.Evidence{}, a.mintErr
	}
	if err := a.mintErrs[f.Check]; err != nil {
		return admission.Evidence{}, err
	}
	if a.mintErrFor != nil {
		if err := a.mintErrFor(f); err != nil {
			return admission.Evidence{}, err
		}
	}
	a.pending = &respondCall{check: f.Check, cursor: f.Observation.Cursor, rooted: true}
	if a.mint != nil {
		return a.mint(f), nil
	}
	return admission.Evidence{}, nil
}

func (a *fakeAdmission) Refuse(_ admission.Kind, f alert.Finding, _ admission.Entry, _ error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.refused = append(a.refused, f.Check)
}

// Respond names a response without a mint before it by the evidence it
// carries: a root minted earlier, or none. target is the address or prefix
// the funnel acts on.
func (a *fakeAdmission) Respond(kind admission.Kind, target string, e admission.Evidence, via admission.Entry, ttl ...time.Duration) error {
	return a.record(false, kind, target, e, via, ttl...)
}

func (a *fakeAdmission) RespondPreview(kind admission.Kind, target string, e admission.Evidence, via admission.Entry, ttl ...time.Duration) error {
	return a.record(true, kind, target, e, via, ttl...)
}

func (a *fakeAdmission) record(preview bool, kind admission.Kind, target string, e admission.Evidence, via admission.Entry, ttl ...time.Duration) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	var c respondCall
	switch {
	case a.pending != nil:
		c, a.pending = *a.pending, nil
	case !e.Equal(admission.Evidence{}):
		c = respondCall{check: e.Check(), cursor: e.Observation().Cursor, rooted: true}
	}
	c.kind, c.target, c.via, c.preview = kind, target, via, preview
	if len(ttl) != 0 {
		c.ttl = ttl[0]
	}
	a.calls = append(a.calls, c)
	return a.respondErr
}

// realRoot mints f's evidence as the owner would, with the production
// registry.
func realRoot(t *testing.T, f alert.Finding) admission.Evidence {
	t.Helper()
	reg, err := admission.NewRegistry(AdmissionPolicy)
	if err != nil {
		t.Fatal(err)
	}
	var producer *admission.Producer
	for _, p := range ProducerTable() {
		h, regErr := reg.Register(p.Spec)
		if regErr != nil {
			t.Fatal(regErr)
		}
		if string(h.ID()) == f.Observation.Producer {
			producer = h
		}
	}
	_, in, err := AdmissionEvidence(f)
	if err != nil {
		t.Fatal(err)
	}
	e, err := producer.Mint(in)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (a *fakeAdmission) responses() []respondCall {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]respondCall(nil), a.calls...)
}

func withAdmission(t *testing.T) *fakeAdmission {
	t.Helper()
	// The lease matches pendingTestConfig's block expiry.
	a := &fakeAdmission{lease: time.Hour}
	prev := getResponseAdmission()
	SetResponseAdmission(a)
	t.Cleanup(func() { SetResponseAdmission(prev) })
	return a
}

func liveAutoBlockConfig(t *testing.T) *config.Config {
	cfg := &config.Config{}
	cfg.StatePath = t.TempDir()
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.BlockIPs = true
	setAutoResponseLive(cfg)
	return cfg
}

func withBlocker(t *testing.T) *recordingIPBlocker {
	t.Helper()
	b := &recordingIPBlocker{}
	prev := getIPBlocker()
	SetIPBlocker(b)
	t.Cleanup(func() { SetIPBlocker(prev) })
	return b
}

func withChallengeList(t *testing.T, list ChallengeIPList) {
	t.Helper()
	prev := GetChallengeIPList()
	SetChallengeIPList(list)
	t.Cleanup(func() { SetChallengeIPList(prev) })
}

// A block the legacy funnel selects is also handed to
// admission for the address the finding names, whatever the legacy state
// decides next (already blocked, out of hourly budget). Policy gates still
// apply: an ineligible check or an infra address asks for nothing.
func TestAutoBlockAsksAdmissionForTheBlockItSelects(t *testing.T) {
	a := withAdmission(t)
	withBlocker(t)
	withChallengeList(t, nil)
	cfg := liveAutoBlockConfig(t)
	cfg.InfraIPs = []string{"198.51.100.9"}
	cfg.AutoResponse.MaxBlocksPerHour = 1
	findings := []alert.Finding{
		{Check: "pam_bruteforce", Severity: alert.Critical, SourceIP: "203.0.113.30", Message: "PAM brute force"},
		{Check: "pam_bruteforce", Severity: alert.Critical, SourceIP: "203.0.113.31", Message: "PAM brute force"},
		{Check: "pam_bruteforce", Severity: alert.Critical, SourceIP: "198.51.100.9", Message: "PAM brute force"},
		{Check: "user_outbound_connection", Severity: alert.High, SourceIP: "203.0.113.40", Message: "outbound"},
	}
	AutoBlockIPs(cfg, findings)
	again := []alert.Finding{{Check: "pam_bruteforce", Severity: alert.Critical, SourceIP: "203.0.113.30", Message: "PAM brute force"}}
	AutoBlockIPs(cfg, again)
	want := []respondCall{
		{kind: admission.KindBlockIP, check: "pam_bruteforce", target: "203.0.113.30", rooted: true},
		{kind: admission.KindBlockIP, check: "pam_bruteforce", target: "203.0.113.31", rooted: true},
		{kind: admission.KindBlockIP, check: "pam_bruteforce", target: "203.0.113.30", rooted: true},
	}
	if got := a.responses(); !sameResponses(got, want) {
		t.Fatalf("responses = %+v, want %+v", got, want)
	}
}

// A finding the legacy funnel challenges asks admission for a challenge,
// not a block, even when the address is already on the challenge list.
func TestChallengeRouteAsksAdmissionForTheChallenge(t *testing.T) {
	a := withAdmission(t)
	withBlocker(t)
	list := &mockIPList{ips: map[string]bool{"203.0.113.51": true}}
	withChallengeList(t, list)
	cfg := liveAutoBlockConfig(t)
	cfg.Challenge.Enabled = true
	findings := []alert.Finding{
		{Check: "wp_login_bruteforce", Severity: alert.Critical, SourceIP: "203.0.113.50", Message: "brute force"},
		{Check: "wp_login_bruteforce", Severity: alert.Critical, SourceIP: "203.0.113.51", Message: "brute force"},
	}
	ChallengeThenBlock(cfg, findings)
	want := []respondCall{
		{kind: admission.KindChallenge, check: "wp_login_bruteforce", target: "203.0.113.50", rooted: true},
		{kind: admission.KindChallenge, check: "wp_login_bruteforce", target: "203.0.113.51", rooted: true},
	}
	if got := a.responses(); !sameResponses(got, want) {
		t.Fatalf("responses = %+v, want %+v", got, want)
	}
}

// A challenge-first finding blocks when no challenge list is serving, and
// admission is asked for that block.
func TestAutoBlockAsksForTheBlockWhenNoChallengeServes(t *testing.T) {
	a := withAdmission(t)
	withBlocker(t)
	withChallengeList(t, nil)
	cfg := liveAutoBlockConfig(t)
	cfg.Challenge.Enabled = true
	ChallengeThenBlock(cfg, []alert.Finding{{Check: "wp_login_bruteforce", Severity: alert.Critical, SourceIP: "203.0.113.60", Message: "brute force"}})
	want := []respondCall{{kind: admission.KindBlockIP, check: "wp_login_bruteforce", target: "203.0.113.60", rooted: true}}
	if got := a.responses(); !sameResponses(got, want) {
		t.Fatalf("responses = %+v, want %+v", got, want)
	}
}

// One observation reaches IP response once (carried triage): a scan's
// findings are evaluated by the runner, and the dispatcher's later pass
// over the same findings neither blocks again nor asks admission again.
func TestIPResponseRunsOncePerFinding(t *testing.T) {
	a := withAdmission(t)
	b := withBlocker(t)
	withChallengeList(t, nil)
	cfg := liveAutoBlockConfig(t)
	findings := []alert.Finding{{Check: "pam_bruteforce", Severity: alert.Critical, SourceIP: "203.0.113.70", Message: "PAM brute force"}}
	ChallengeThenBlock(cfg, findings)
	if !findings[0].AutoIPResponseEvaluated {
		t.Fatal("the evaluated finding is not marked")
	}
	ChallengeThenBlock(cfg, findings)
	AutoBlockIPs(cfg, findings)
	ChallengeRouteIPs(cfg, findings)
	if len(b.calls) != 1 || len(a.responses()) != 1 {
		t.Fatalf("blocks %d, admission responses %d", len(b.calls), len(a.responses()))
	}
}

// A finding admission cannot mint is refused there and counted; the legacy
// block still happens.
func TestLegacyBlockDoesNotWaitForAdmission(t *testing.T) {
	a := withAdmission(t)
	a.refuse = true
	b := withBlocker(t)
	withChallengeList(t, nil)
	AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{{Check: "pam_bruteforce", Severity: alert.Critical, SourceIP: "203.0.113.80", Message: "PAM brute force"}})
	if len(b.calls) != 1 || len(a.responses()) != 0 || len(a.refused) != 1 || a.refused[0] != "pam_bruteforce" {
		t.Fatalf("blocks %d, admission responses %d, refused %v", len(b.calls), len(a.responses()), a.refused)
	}
}

func sameResponses(got, want []respondCall) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// The challenge stage, too, leaves a finding an earlier pass evaluated:
// the address is not handed to admission a second time.
func TestChallengeRouteRunsOncePerFinding(t *testing.T) {
	a := withAdmission(t)
	withBlocker(t)
	withChallengeList(t, &mockIPList{ips: map[string]bool{}})
	cfg := liveAutoBlockConfig(t)
	cfg.Challenge.Enabled = true
	findings := []alert.Finding{{Check: "wp_login_bruteforce", Severity: alert.Critical, SourceIP: "203.0.113.71", Message: "brute force"}}
	ChallengeThenBlock(cfg, findings)
	ChallengeRouteIPs(cfg, findings)
	if got := a.responses(); len(got) != 1 || got[0].kind != admission.KindChallenge {
		t.Fatalf("responses = %+v", got)
	}
}

// Distinct observations in one batch reach admission even when legacy
// routing adds their common address only once.
func TestChallengeBatchAsksAdmissionForEveryObservation(t *testing.T) {
	a := withAdmission(t)
	b := withBlocker(t)
	withChallengeList(t, &mockIPList{ips: map[string]bool{}})
	cfg := liveAutoBlockConfig(t)
	cfg.Challenge.Enabled = true
	findings := []alert.Finding{
		{Check: "wp_login_bruteforce", Severity: alert.Critical, SourceIP: "203.0.113.72", Observation: alert.Observation{Cursor: "offset=1"}},
		{Check: "wp_login_bruteforce", Severity: alert.Critical, SourceIP: "203.0.113.72", Observation: alert.Observation{Cursor: "offset=2"}},
	}
	challenges, blocks := ChallengeThenBlock(cfg, findings)
	want := []respondCall{
		{kind: admission.KindChallenge, check: "wp_login_bruteforce", target: "203.0.113.72", cursor: "offset=1", rooted: true},
		{kind: admission.KindChallenge, check: "wp_login_bruteforce", target: "203.0.113.72", cursor: "offset=2", rooted: true},
	}
	if got := a.responses(); !sameResponses(got, want) || len(challenges) != 1 || len(blocks) != 0 || len(b.calls) != 0 {
		t.Fatalf("responses=%+v challenges=%+v blocks=%+v legacy=%+v", got, challenges, blocks, b.calls)
	}
}

func TestAdmissionUsesTheLegacySelectedAddress(t *testing.T) {
	for _, challenged := range []bool{false, true} {
		for _, tc := range []struct {
			name, source, message, want string
		}{
			{"message address", "", "WordPress login brute force from 192.0.2.20: 100 attempts", ""},
			{"message IPv6", "", "WordPress login brute force from [2001:db8::20]: 100 attempts", ""},
			{"structured port", "[2001:db8::20]:443", "WordPress login brute force from 192.0.2.21", "2001:db8::20"},
			{"structured precedence", "192.0.2.20", "WordPress login brute force from 192.0.2.21", "192.0.2.20"},
		} {
			t.Run(map[bool]string{false: "block/", true: "challenge/"}[challenged]+tc.name, func(t *testing.T) {
				a := withAdmission(t)
				b := withBlocker(t)
				list := &mockIPList{ips: map[string]bool{}}
				withChallengeList(t, list)
				cfg := liveAutoBlockConfig(t)
				cfg.Challenge.Enabled = challenged
				f := wpBruteForce(tc.source)
				f.Message = tc.message
				challenges, blocks := ChallengeThenBlock(cfg, []alert.Finding{f})
				if tc.want == "" {
					if len(challenges) != 0 || len(blocks) != 0 || len(b.calls) != 0 || len(list.ips) != 0 || len(a.responses()) != 0 {
						t.Fatalf("a message address was acted on: challenges=%+v blocks=%+v calls=%+v responses=%+v", challenges, blocks, b.calls, a.responses())
					}
					return
				}
				kind := admission.KindBlockIP
				if challenged {
					kind = admission.KindChallenge
					if len(challenges) != 1 || len(blocks) != 0 || len(b.calls) != 0 || !list.Contains(tc.want) {
						t.Fatalf("legacy challenges=%+v blocks=%+v calls=%+v", challenges, blocks, b.calls)
					}
				} else if len(challenges) != 0 || len(blocks) != 1 || len(b.calls) != 1 || b.calls[0].ip != tc.want {
					t.Fatalf("legacy challenges=%+v blocks=%+v calls=%+v", challenges, blocks, b.calls)
				}
				want := []respondCall{{kind: kind, check: "wp_login_bruteforce", target: tc.want, cursor: "offset=7", rooted: true}}
				if got := a.responses(); !sameResponses(got, want) {
					t.Fatalf("responses=%+v, want %+v", got, want)
				}
			})
		}
	}
}

type failingRecordingBlocker struct{ recordingIPBlocker }

func (b *failingRecordingBlocker) BlockIP(ip, reason string, ttl time.Duration) error {
	_ = b.recordingIPBlocker.BlockIP(ip, reason, ttl)
	return errors.New("firewall unavailable")
}

func TestEvaluatedFindingDoesNotRetryItsPendingBlock(t *testing.T) {
	a := withAdmission(t)
	withChallengeList(t, nil)
	b := &failingRecordingBlocker{}
	prev := getIPBlocker()
	SetIPBlocker(b)
	t.Cleanup(func() { SetIPBlocker(prev) })
	cfg := liveAutoBlockConfig(t)
	findings := []alert.Finding{wpBruteForce("192.0.2.20")}
	ChallengeThenBlock(cfg, findings)
	state := loadBlockState(cfg.StatePath)
	if len(state.Pending) != 1 || len(b.calls) != 1 {
		t.Fatalf("pending=%+v calls=%+v", state.Pending, b.calls)
	}
	queued := state.Pending[0]
	// Audit identity does not include SourceIP, so a different address can
	// share it when all the finding's text and timestamp fields match.
	state.Pending = append(state.Pending, pendingIP{IP: "192.0.2.21", Check: queued.Check, Severity: alert.Critical, FindingID: queued.FindingID, QueuedAt: queued.QueuedAt})
	saveBlockState(cfg.StatePath, state)
	findings = append(findings, alert.Finding{Check: "auto_response", Message: "scan response"})
	ChallengeThenBlock(cfg, findings)
	if len(b.calls) != 2 || b.calls[1].ip != "192.0.2.21" || len(a.responses()) != 1 {
		t.Fatalf("dispatch retried evaluated work: calls=%+v responses=%+v", b.calls, a.responses())
	}
	state = loadBlockState(cfg.StatePath)
	if len(state.Pending) != 2 {
		t.Fatalf("pending work was lost: %+v", state.Pending)
	}
	for _, p := range state.Pending {
		if p.IP == queued.IP && (p.FindingID != queued.FindingID || !p.QueuedAt.Equal(queued.QueuedAt)) {
			t.Fatalf("pending identity changed: %+v, want %+v", p, queued)
		}
	}
	AutoBlockIPs(cfg, nil)
	if len(b.calls) != 4 {
		t.Fatalf("later retry cycle did not attempt both pending blocks: %+v", b.calls)
	}
}

func TestFreshFindingCanRetryAnEvaluatedAddress(t *testing.T) {
	withAdmission(t)
	withChallengeList(t, nil)
	b := &failingRecordingBlocker{}
	prev := getIPBlocker()
	SetIPBlocker(b)
	t.Cleanup(func() { SetIPBlocker(prev) })
	cfg := liveAutoBlockConfig(t)
	findings := []alert.Finding{wpBruteForce("192.0.2.20")}
	ChallengeThenBlock(cfg, findings)
	state := loadBlockState(cfg.StatePath)
	if len(state.Pending) != 1 {
		t.Fatalf("pending=%+v", state.Pending)
	}
	queued := state.Pending[0]
	fresh := wpBruteForce("192.0.2.20")
	fresh.Timestamp = fresh.Timestamp.Add(time.Second)
	fresh.Observation.Cursor = "offset=8"
	findings = append(findings, fresh)
	ChallengeThenBlock(cfg, findings)
	state = loadBlockState(cfg.StatePath)
	if len(b.calls) != 2 || len(state.Pending) != 1 || state.Pending[0].ActionID != queued.ActionID || !state.Pending[0].QueuedAt.Equal(queued.QueuedAt) {
		t.Fatalf("fresh evidence changed retry identity or duplicated it: calls=%+v pending=%+v", b.calls, state.Pending)
	}
}

// An executing admission's answer is final when it accepts a block, before
// its ledger decides anything: a block it later withholds for customer
// standing stays taken, and legacy never applies it.
func TestRespondWithheldBlockIsLeftToAdmission(t *testing.T) {
	a := withAdmission(t)
	a.executes = true
	b := withBlocker(t)
	withChallengeList(t, nil)
	f := alert.Finding{Check: "pam_bruteforce", Severity: alert.Critical, SourceIP: "203.0.113.83", Message: "PAM brute force"}
	if taken, accepted := respond(admission.KindBlockIP, f, f.SourceIP, 0); !taken || !accepted {
		t.Fatalf("respond = taken %v, accepted %v; want the block left to admission", taken, accepted)
	}
	AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
	if len(b.calls) != 0 || len(a.responses()) != 2 {
		t.Fatalf("legacy blocks %+v, admission responses %d; want no legacy block", b.calls, len(a.responses()))
	}
}

// While admission runs blocks, a spray range is its own to apply only
// through an executable entry: the funnel hands it over and writes
// nothing, and a final refusal is applied by neither path. Through an
// entry that is not executable admission previews it, stamped, and legacy
// writes the subnet, as it does when admission cannot answer. A crawl
// finding names no observed address, so its evidence is refused as the
// real evidence path refuses it, and legacy always writes its range.
func TestRespondRangeTakenOnlyWhenExecutable(t *testing.T) {
	crawl := alert.Finding{Check: "http_asn_crawl", Severity: alert.Critical, Message: "crawl", CIDRs: []string{"192.0.2.0/24"}}
	_, _, crawlErr := AdmissionEvidence(crawl)
	if crawlErr == nil {
		t.Fatal("a crawl finding minted evidence; this test assumes it cannot")
	}
	for _, tc := range []struct {
		name       string
		executable bool
		respondErr error
		legacy     []string
	}{
		{"executable", true, nil, []string{"192.0.2.0/24"}},
		{"refused", true, &admission.Error{Reason: admission.ReasonCollateral}, []string{"192.0.2.0/24"}},
		{"unanswered", true, &admission.Error{Reason: admission.ReasonEngineUnavailable}, []string{"198.51.100.0/24", "192.0.2.0/24"}},
		{"preview", false, nil, []string{"198.51.100.0/24", "192.0.2.0/24"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := withAdmission(t)
			a.executes, a.respondErr = true, tc.respondErr
			a.mintErrs = map[string]error{crawl.Check: crawlErr}
			if !tc.executable {
				a.entries = []admission.Entry{admission.EntryScan}
			}
			blocker := withBlocker(t)
			withChallengeList(t, nil)
			AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{sprayFinding(3), crawl})
			got := a.responses()
			if len(got) != 3 {
				t.Fatalf("responses = %+v, want the three spray roots", got)
			}
			for _, c := range got {
				if c.kind != admission.KindBlockSubnet || c.preview == tc.executable {
					t.Fatalf("response %+v, want a range previewed only through an entry that is not executable", c)
				}
			}
			a.mu.Lock()
			refused := slices.Clone(a.refused)
			a.mu.Unlock()
			if !slices.Equal(refused, []string{crawl.Check}) {
				t.Fatalf("refused %v, want the crawl's evidence", refused)
			}
			if !slices.Equal(blocker.blockedSubnet, tc.legacy) {
				t.Fatalf("legacy subnets %v, want %v", blocker.blockedSubnet, tc.legacy)
			}
		})
	}
}

func TestRangeLeftToLegacyWithoutEngineStaysPreview(t *testing.T) {
	a := withAdmission(t)
	taken, accepted := respond(admission.KindBlockSubnet, sprayFinding(1), "198.51.100.0/24", admission.EntryMailSubnet)
	calls := a.responses()
	if taken || accepted || len(calls) != 1 || !calls[0].preview {
		t.Fatalf("taken %v, accepted %v, submissions %+v", taken, accepted, calls)
	}
}
