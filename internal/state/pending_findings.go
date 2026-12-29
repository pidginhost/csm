package state

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/atomicio"
)

const pendingFindingsFile = "pending_findings.json"

var removePendingFindingsFile = os.Remove

// pendingFinding is the parked form of a finding. The public Finding JSON
// leaves out the spray targets, claims and observation, which the incident
// correlator and admission read; a replayed finding needs them to act the way
// the original would have. The subnets are public, and the storage-only copy
// stays so an older daemon replays them too. Delivery provenance stays
// process-local.
type pendingFinding struct {
	alert.Finding
	LogReplayAt          time.Time          `json:"log_replay_at,omitzero"`
	ResponseCIDRs        []string           `json:"response_cidrs,omitempty"`
	ResponseSprayTargets []string           `json:"response_spray_targets,omitempty"`
	ResponseClaims       []admission.Claim  `json:"response_claims,omitempty"`
	ResponseObservation  *alert.Observation `json:"response_observation,omitempty"`
	// ResponseAttribution keeps how the parser read the address.
	ResponseAttribution admission.Attribution `json:"response_attribution,omitempty"`
	// ResponseSprayConstituents keeps the addresses a spray counted.
	ResponseSprayConstituents []alert.SprayConstituent `json:"response_spray_constituents,omitempty"`
	// ResponseIntel keeps the intel a reputation finding rests on.
	ResponseIntel *admission.IntelRef `json:"response_intel,omitempty"`
	// ResponseCause distinguishes database-session responses from retired scores.
	ResponseCause *alert.Cause `json:"response_cause,omitempty"`
	// ResponseMailLoginFailure keeps mail reputation hits in mail incidents.
	ResponseMailLoginFailure bool `json:"response_mail_login_failure,omitempty"`
	// ResponseBlockTTL keeps a spray block's own length.
	ResponseBlockTTL         time.Duration `json:"response_block_ttl,omitempty"`
	ResponseSprayBreadthOnly bool          `json:"response_spray_breadth_only,omitempty"`
	// ResponseLoginAccount keeps the authenticated login name that customer
	// history reads.
	ResponseLoginAccount string `json:"response_login_account,omitempty"`
	// A restart must not turn an unexamined snapshot into fresh content evidence.
	ScanCarryForward    bool      `json:"scan_carry_forward,omitempty"`
	FileRewriteAt       time.Time `json:"file_rewrite_at,omitzero"`
	RewriteHistorySaved bool      `json:"rewrite_history_saved,omitempty"`
	// Delayed file response must retain its identity guard across a restart.
	ResponseFileIdentity string `json:"response_file_identity,omitempty"`
	// SiteBinding lets a file quarantined after the replay be restored.
	SiteBinding *alert.SiteBinding `json:"site_binding,omitempty"`
}

// A producer can rule out a response even when the log's timestamp cannot
// be saved. Keep its name without claiming a usable record position.
func pendingObservation(o alert.Observation) alert.Observation {
	if _, err := o.ObservedAt.MarshalJSON(); err != nil {
		return alert.Observation{Producer: o.Producer}
	}
	return o
}

func pendingConstituents(in []alert.SprayConstituent) []alert.SprayConstituent {
	var out []alert.SprayConstituent
	for i, c := range in {
		c.Observation = pendingObservation(c.Observation)
		if _, err := c.LastSeen.MarshalJSON(); err != nil {
			c.LastSeen = time.Time{}
		}
		if c == in[i] {
			continue
		}
		if out == nil {
			out = slices.Clone(in)
		}
		out[i] = c
	}
	if out == nil {
		return in
	}
	return out
}

func toPendingRecords(findings []alert.Finding) []pendingFinding {
	records := make([]pendingFinding, len(findings))
	for i, f := range findings {
		records[i] = pendingFinding{Finding: f, LogReplayAt: f.LogReplayAt, ResponseCIDRs: f.CIDRs, ResponseSprayTargets: f.SprayTargets, ResponseClaims: f.Claims,
			ResponseSprayConstituents: pendingConstituents(f.SprayConstituents), ResponseCause: f.Cause, ResponseMailLoginFailure: f.MailLoginFailure,
			ResponseBlockTTL: f.BlockTTL, ResponseSprayBreadthOnly: f.SprayBreadthOnly,
			ResponseLoginAccount: f.LoginAccount, ResponseAttribution: f.Attribution,
			ScanCarryForward: f.ScanCarryForward, FileRewriteAt: f.FileRewriteAt, RewriteHistorySaved: f.RewriteHistorySaved,
			ResponseFileIdentity: f.FileResponseIdentity, SiteBinding: f.Site}
		// An unencodable expiry costs only its intel, not the whole batch.
		if f.Intel != nil {
			if _, err := f.Intel.Expires.MarshalJSON(); err == nil {
				records[i].ResponseIntel = f.Intel
			}
		}
		observation := pendingObservation(f.Observation)
		if observation != (alert.Observation{}) {
			records[i].ResponseObservation = &observation
		}
	}
	return records
}

func fromPendingRecords(records []pendingFinding) []alert.Finding {
	if records == nil {
		return nil
	}
	findings := make([]alert.Finding, len(records))
	for i, r := range records {
		findings[i] = r.Finding
		findings[i].LogReplayAt = r.LogReplayAt
		if r.ResponseCIDRs != nil {
			findings[i].CIDRs = r.ResponseCIDRs
		}
		findings[i].SprayTargets = r.ResponseSprayTargets
		findings[i].Claims = r.ResponseClaims
		findings[i].SprayConstituents = r.ResponseSprayConstituents
		findings[i].Intel = r.ResponseIntel
		findings[i].Cause = r.ResponseCause
		findings[i].MailLoginFailure = r.ResponseMailLoginFailure
		findings[i].BlockTTL = r.ResponseBlockTTL
		findings[i].SprayBreadthOnly = r.ResponseSprayBreadthOnly
		findings[i].LoginAccount = r.ResponseLoginAccount
		findings[i].Attribution = r.ResponseAttribution
		findings[i].ScanCarryForward = r.ScanCarryForward
		findings[i].FileRewriteAt = r.FileRewriteAt
		findings[i].RewriteHistorySaved = r.RewriteHistorySaved
		findings[i].FileResponseIdentity = r.ResponseFileIdentity
		findings[i].Site = r.SiteBinding
		if r.ResponseObservation != nil {
			findings[i].Observation = *r.ResponseObservation
		}
	}
	return findings
}

// pendingFindingsMax bounds the parked batch; a stop during a flood keeps the
// newest findings rather than growing the file without limit.
const pendingFindingsMax = 10000

// AppendPendingFindings parks findings that were still queued for dispatch
// when the daemon stopped. The next start takes them back and runs them
// through the full dispatch pipeline, so a realtime-only finding raised in the
// last seconds before a restart still triggers its auto-response instead of
// surviving only as a history line nothing re-detects. Shutdown drains the
// channel twice, so this appends rather than replaces.
func (s *Store) AppendPendingFindings(findings []alert.Finding) error {
	if len(findings) == 0 {
		return nil
	}
	call := s.pendingHealth().begin(len(findings))
	defer call.finish()
	s.mu.Lock()
	defer s.mu.Unlock()
	defer call.settleIO()
	call.start()
	pending, err := s.readPendingLocked(call)
	if err != nil {
		return err
	}
	old := pendingIdentity(pending)
	call.observe(old)
	total := len(pending) + len(findings)
	pending = append(pending, findings...)
	if len(pending) > pendingFindingsMax {
		pending = pending[len(pending)-pendingFindingsMax:]
	}
	next := pendingIdentity(pending)
	ages := call.appendedAges(old.count, len(pending))
	write := s.writePendingFile
	if write == nil {
		write = atomicio.AtomicWriteJSON
	}
	knownLoss := max(0, len(findings)-pendingFindingsMax)
	if !next.valid {
		knownLoss = len(findings)
	}
	call.offer(knownLoss)
	err = write(filepath.Join(s.path, pendingFindingsFile), 0o600, toPendingRecords(pending))
	if err == nil {
		call.complete(next, total-len(pending), false, ages)
		return nil
	}
	call.ioFailed()
	actual, readErr := s.readPendingLocked(call)
	if readErr != nil {
		return err
	}
	image := pendingIdentity(actual)
	switch {
	case image.valid && image == old:
		call.complete(image, len(findings), true, nil)
	case image.valid && next.valid && image == next:
		call.complete(image, total-len(pending), true, ages)
	default:
		call.unreadable(call.lost)
		call.observe(image)
	}
	return err
}

// TakePendingFindings returns the parked findings and clears them, so a
// replay that itself gets interrupted cannot double-dispatch on the next start.
func (s *Store) TakePendingFindings() ([]alert.Finding, error) {
	call := s.pendingHealth().begin(0)
	defer call.finish()
	findings, err := s.takePendingFindings(call)
	if err == nil {
		call.finishReplay()
	}
	return findings, err
}

// ReplayPendingFindings keeps the cleared batch owned through dispatch. The
// callback runs without the state lock; later shutdown appends stay independent.
func (s *Store) ReplayPendingFindings(consume func([]alert.Finding)) error {
	call := s.pendingHealth().begin(0)
	defer call.finish()
	pending, err := s.takePendingFindings(call)
	if err != nil {
		return err
	}
	if len(pending) > 0 {
		consume(pending)
	}
	call.finishReplay()
	return nil
}

func (s *Store) takePendingFindings(call *pendingCall) ([]alert.Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer call.settleIO()
	call.start()
	pending, err := s.readPendingLocked(call)
	if err != nil {
		return nil, err
	}
	old := pendingIdentity(pending)
	call.observe(old)
	call.offer(0)
	if err := removePendingFindingsFile(filepath.Join(s.path, pendingFindingsFile)); err != nil {
		if os.IsNotExist(err) && len(pending) == 0 {
			call.complete(pendingImage{valid: true}, 0, false, nil)
			return nil, nil
		}
		call.ioFailed()
		actual, readErr := s.readPendingLocked(call)
		if readErr == nil {
			image := pendingIdentity(actual)
			switch {
			case image.valid && image == old:
				call.complete(image, 0, true, nil)
			case len(actual) == 0:
				call.complete(image, len(pending), true, nil)
			default:
				call.unreadable(0)
				call.observe(image)
			}
		}
		return nil, fmt.Errorf("clear pending findings: %w", err)
	}
	call.detach(len(pending))
	return pending, nil
}

func (s *Store) readPendingLocked(call *pendingCall) ([]alert.Finding, error) {
	read := s.readPendingFile
	if read == nil {
		read = os.ReadFile
	}
	data, err := read(filepath.Join(s.path, pendingFindingsFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		call.failedRead()
		return nil, fmt.Errorf("read pending findings: %w", err)
	}
	var records []pendingFinding
	if err := json.Unmarshal(data, &records); err != nil {
		call.failedRead()
		return nil, fmt.Errorf("decode pending findings: %w", err)
	}
	return fromPendingRecords(records), nil
}
