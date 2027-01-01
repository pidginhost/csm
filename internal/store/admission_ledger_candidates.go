package store

import (
	"errors"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// errCandidateMissing is the refusal for a candidate the ledger does not
// hold. It is one value, so callers can tell it from other refusals.
var errCandidateMissing error = &admission.Error{Reason: admission.ReasonInvalid, Detail: "candidate is not queued"}

func loadCandidate(tx *bolt.Tx, id admission.CandidateID) (admission.Candidate, error) {
	if _, err := admission.ParseCandidateID(string(id)); err != nil {
		return admission.Candidate{}, err
	}
	raw, err := admissionRow(tx.Bucket([]byte(admissionCandidatesBucket)), []byte(id))
	if err != nil {
		return admission.Candidate{}, err
	}
	if raw == nil {
		return admission.Candidate{}, errCandidateMissing
	}
	c, err := admission.UnmarshalCandidate(raw)
	if err != nil {
		return admission.Candidate{}, err
	}
	if got, _ := c.ID(); got != id {
		return admission.Candidate{}, admission.ErrCorruptRecord
	}
	return c, nil
}

// candidateFeatures returns the feature bits c's shape needs. A stamped
// range needs both the preview format and support for prefix targets. A
// range withheld on its last attempt is a shape older builds read as
// corrupt.
func candidateFeatures(c admission.Candidate) uint64 {
	var bits uint64
	if c.Preview {
		bits |= featurePreview
	}
	if c.Key.Kind == admission.KindBlockSubnet && (c.Preview || (c.State == admission.StateWithheld && c.Attempts == admission.MaxAttempts)) {
		bits |= featureRanges
	}
	if c.PreviewClaimed {
		bits |= featurePreviewClaim
	}
	if c.CustomerLimits != [admission.MaxAttempts]time.Duration{} {
		bits |= featureCustomerExpiry
	}
	if !c.RequestLease.IsZero() || c.RequestDelay != 0 {
		bits |= featureBlockRequest
	}
	return bits
}

func putCandidate(tx *bolt.Tx, c admission.Candidate) error {
	id, err := c.ID()
	if err != nil {
		return err
	}
	data, err := c.MarshalBinary()
	if err != nil {
		return err
	}
	// A dry-run ending or a panel allow is unknown to schema 8 readers of
	// the candidate and of the counts and notices written with it, and a
	// disabled refusal to schema 9 readers.
	switch {
	case c.Reason == admission.ReasonDisabled:
		err = raiseSchema(tx, admissionSchemaDisabled)
	case c.State == admission.StateDryRun || c.Reason == admission.ReasonVerdictAllow:
		err = raiseSchema(tx, admissionSchemaShadow)
	}
	if bits := candidateFeatures(c); err == nil && bits != 0 {
		err = addFeature(tx, bits)
	}
	if err == nil && c.Central != 0 {
		err = addFeature(tx, featureCentral)
	}
	if err == nil && c.Reason == admission.ReasonCustomerStanding {
		err = addFeature(tx, featureCustomerStanding)
	}
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(admissionCandidatesBucket)).Put([]byte(id), data)
}

// rootSet returns the request's roots sorted and unique, bounded by MaxRoots.
func rootSet(req admission.CandidateRequest) ([]admission.EvidenceID, error) {
	if req.Preview && req.Kind != admission.KindBlockIP && req.Kind != admission.KindBlockSubnet {
		return nil, refusal(admission.ReasonInvalid, "only a block can be preview-only")
	}
	if err := req.ValidateLifetime(); err != nil {
		return nil, err
	}
	if len(req.Support) >= admission.MaxRoots {
		return nil, refusal(admission.ReasonInvalid, "candidate has too many roots")
	}
	ids := append([]admission.EvidenceID{req.Primary}, req.Support...)
	for _, id := range ids {
		if _, err := admission.ParseEvidenceID(string(id)); err != nil {
			return nil, err
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	return ids, nil
}

// mergeRoots adds new roots to the existing ones while room remains; the
// candidate keeps its original roots and never grows past MaxRoots.
func mergeRoots(have, add []admission.EvidenceID) []admission.EvidenceID {
	out := slices.Clone(have)
	for _, id := range add {
		if len(out) >= admission.MaxRoots {
			break
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// scopeOwner assigns an account only when every root names the same current
// account generation. Any host or mixed-account root keeps the host scope.
func scopeOwner(inv *admission.Inventory, roots []admission.Evidence) (admission.Owner, error) {
	owner, several, unknown := admission.HostOwner(), false, false
	for _, e := range roots {
		o := e.Owner()
		if o.IsHost() {
			unknown = true
			continue
		}
		if !inv.Current(o) {
			return admission.HostOwner(), refusal(admission.ReasonStaleIdentity, "root evidence names an account that is no longer current")
		}
		if !owner.IsHost() && owner != o {
			several = true
		}
		owner = o
	}
	if several || unknown {
		return admission.HostOwner(), nil
	}
	return owner, nil
}

// Enqueue queues a candidate built from published evidence. A request for a
// queued candidate coalesces its new roots without extending queue age,
// freshness or history. A reserved or executing candidate only acknowledges
// roots it already holds: its attempt's evidence is frozen until the attempt
// ends. A terminal candidate is never revived. Enqueue takes the request's
// episode as given and keeps no episode row: production queues only
// through EnqueueGroup, where the ledger assigns episodes.
func (l *AdmissionLedger) Enqueue(req admission.CandidateRequest) (admission.Candidate, bool, error) {
	ids, err := rootSet(req)
	if err != nil {
		return admission.Candidate{}, false, err
	}
	key := admission.CandidateKey{Kind: req.Kind, Target: req.Target, Episode: req.Episode, Generation: req.Generation}
	id, err := key.ID()
	if err != nil {
		return admission.Candidate{}, false, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now, err := l.clock()
	if err != nil {
		return admission.Candidate{}, false, err
	}
	var out admission.Candidate
	var created bool
	if err := l.update("enqueue", func(tx *bolt.Tx) error {
		q, txErr := l.openQueue(tx, now)
		if txErr != nil {
			return txErr
		}
		if out, created, txErr = l.enqueueTx(q, req, key, id, ids); txErr != nil {
			return txErr
		}
		return q.flush()
	}); err != nil {
		return admission.Candidate{}, false, err
	}
	return out, created, nil
}

// enqueueTx queues or coalesces one request within q's transaction. The
// caller flushes q once its transaction's work is done.
func (l *AdmissionLedger) enqueueTx(q *queueTx, req admission.CandidateRequest, key admission.CandidateKey, id admission.CandidateID, ids []admission.EvidenceID) (admission.Candidate, bool, error) {
	tx, now := q.tx, q.now
	primary, err := loadEvidence(tx, l.reg, req.Primary)
	if err != nil {
		return admission.Candidate{}, false, err
	}
	if err = admission.BindTarget(req.Target, req.Entry, primary); err != nil {
		return admission.Candidate{}, false, err
	}
	if req.Entry == 0 {
		req.Entry = primary.Entry()
	} else if err = l.reg.ValidateVia(req.Entry, primary); err != nil {
		return admission.Candidate{}, false, err
	}
	cur, err := loadCandidate(tx, id)
	// Direct Enqueue has no group sweep. Release expired positions before
	// an upgrade competes for one, then reload in case the sweep ended it.
	if err == nil && cur.Preview && !req.Preview && q.started && key.Kind == admission.KindBlockIP && q.sweepDue() {
		if err = q.sweep(); err != nil {
			return admission.Candidate{}, false, err
		}
		cur, err = loadCandidate(tx, id)
	}
	switch {
	case err == nil:
		return l.coalesceTx(q, cur, ids, req, primary)
	case !errors.Is(err, errCandidateMissing):
		return admission.Candidate{}, false, err
	}
	// Candidates whose deadlines passed give up their positions before a
	// new one is placed.
	if err = q.sweep(); err != nil {
		return admission.Candidate{}, false, err
	}
	roots, err := loadRoots(tx, l.reg, ids)
	if err != nil {
		return admission.Candidate{}, false, err
	}
	assessment, err := admission.Assess(key.Target, roots, now)
	if err != nil {
		return admission.Candidate{}, false, err
	}
	owner, err := scopeOwner(l.Inventory(), roots)
	if err != nil {
		return admission.Candidate{}, false, err
	}
	c := admission.Candidate{
		Key:         key,
		Scope:       admission.Scope{Owner: owner, Effect: key.Kind.Effect()},
		Entry:       req.Entry,
		PreviewTTL:  req.PreviewTTL,
		Preview:     req.Preview,
		Central:     centralMark(key.Kind, req.Entry),
		Check:       primary.Check(),
		FindingID:   primary.FindingID(),
		Roots:       ids,
		FirstQueued: now,
		AgeOut:      minTime(now.Add(admission.QueueAgeLimit), assessment.EvidenceExpiry),
		State:       admission.StateQueued,
		Transitions: 1,
	}
	dateBlockRequest(&c, now, req.LeaseNow)
	if err = q.insert(id, c, entryFor(assessment)); err != nil {
		return admission.Candidate{}, false, err
	}
	for _, root := range ids {
		if err = q.name(root); err != nil {
			return admission.Candidate{}, false, err
		}
	}
	return c, true, putCandidate(tx, c)
}

// centralMark marks a block central intelligence alone asked for.
func centralMark(kind admission.Kind, entry admission.Entry) admission.CentralMark {
	if kind == admission.KindBlockIP && entry == admission.EntryCentral {
		return admission.CentralOnly
	}
	return 0
}

// coalesceTx revalidates a repeated request against current policy and
// inventory, then adds its new roots to a queued candidate, rescopes it and
// records its new assessment. The request alone and the merged set must
// both assess for the target; queue age and age-out never move. An
// in-flight candidate's roots are frozen, so it only acknowledges roots it
// already holds. A queued candidate stays a preview only while every
// arrival is one, and an executable one takes the policy of the request
// asking for the longest block.
func (l *AdmissionLedger) coalesceTx(q *queueTx, cur admission.Candidate, ids []admission.EvidenceID, req admission.CandidateRequest, primary admission.Evidence) (admission.Candidate, bool, error) {
	tx, now := q.tx, q.now
	if cur.State.Terminal() {
		return admission.Candidate{}, false, admission.ErrCandidateTerminal
	}
	if cur.Attempts > 0 {
		if _, err := currentAttempt(tx, cur); err != nil {
			return admission.Candidate{}, false, err
		}
	}
	if cur.State != admission.StateQueued {
		for _, id := range ids {
			if !slices.Contains(cur.Roots, id) {
				return admission.Candidate{}, false, admission.ErrTransitionConflict
			}
		}
	}
	// Validate the bounded request even when no extra roots will fit.
	supplied, err := loadRoots(tx, l.reg, ids)
	if err != nil {
		return admission.Candidate{}, false, err
	}
	if _, err = admission.Assess(cur.Key.Target, supplied, now); err != nil {
		return admission.Candidate{}, false, err
	}
	if _, err = scopeOwner(l.Inventory(), supplied); err != nil {
		return admission.Candidate{}, false, err
	}
	// Keep the executable request's roots even when previews filled the candidate.
	upgrade := cur.State == admission.StateQueued && cur.Preview && !req.Preview
	// The first attempt fixes the expiry. A preview must not lengthen a block
	// legacy still applies, nor central intelligence a local block.
	longer := cur.State == admission.StateQueued && cur.Attempts == 0 && !cur.Preview && !req.Preview &&
		cur.Key.Kind.Block() && !centralArrival(req, primary) && l.outlasts(req, primary, cur)
	var merged []admission.EvidenceID
	if upgrade || longer {
		cur.Preview, cur.PreviewTTL = false, req.PreviewTTL
		cur.Entry, cur.Check, cur.FindingID = req.Entry, primary.Check(), primary.FindingID()
		merged = mergeRoots(ids, cur.Roots)
	} else {
		merged = mergeRoots(cur.Roots, ids)
	}
	roots, err := loadRoots(tx, l.reg, merged)
	if err != nil {
		return admission.Candidate{}, false, err
	}
	if err = validateCandidateEntry(l.reg, cur, roots); err != nil {
		return admission.Candidate{}, false, err
	}
	assessed, err := admission.Assess(cur.Key.Target, roots, now)
	if err != nil {
		return admission.Candidate{}, false, err
	}
	owner, err := scopeOwner(l.Inventory(), roots)
	if err != nil {
		return admission.Candidate{}, false, err
	}
	// A local request makes a central-only block local, even when it adds
	// nothing else.
	local := !centralArrival(req, primary)
	if cur.State != admission.StateQueued {
		if local {
			if _, err = q.claimLocal(&cur, req, primary); err != nil {
				return admission.Candidate{}, false, err
			}
		}
		return cur, false, nil
	}
	if !now.Before(cur.AgeOut) {
		return admission.Candidate{}, false, refusal(admission.ReasonStale, "candidate aged out of the queue")
	}
	if upgrade {
		if err = q.rangeRoom(cur, assessed); err != nil {
			return admission.Candidate{}, false, err
		}
	}
	claimed := previewClaimed(cur, req, local, upgrade)
	if local {
		if _, err = q.claimLocal(&cur, req, primary); err != nil {
			return admission.Candidate{}, false, err
		}
	}
	if claimed != cur.PreviewClaimed {
		cur.PreviewClaimed = claimed
		if err = putCandidate(tx, cur); err != nil {
			return admission.Candidate{}, false, err
		}
	}
	if !upgrade && !longer && slices.Equal(merged, cur.Roots) && owner == cur.Scope.Owner {
		return cur, false, nil
	}
	id, _ := cur.ID()
	entry, err := loadQueueEntry(tx, id)
	if err != nil {
		return admission.Candidate{}, false, err
	}
	if err = q.remapHistoryRoots(cur, merged); err != nil {
		return admission.Candidate{}, false, err
	}
	for _, root := range cur.Roots {
		if !slices.Contains(merged, root) {
			if err = q.unname(root); err != nil {
				return admission.Candidate{}, false, err
			}
		}
	}
	for _, root := range merged {
		if !slices.Contains(cur.Roots, root) {
			if err = q.name(root); err != nil {
				return admission.Candidate{}, false, err
			}
		}
	}
	cur.Roots, cur.Scope.Owner = merged, owner
	cur.Transitions++
	if upgrade || longer {
		dateBlockRequest(&cur, now, req.LeaseNow)
	}
	if err = putCandidate(tx, cur); err != nil {
		return admission.Candidate{}, false, err
	}
	// Mark the old assessment due inside this transaction. The sweep must
	// see merged support before any candidate chooses a displacement victim.
	if entry.Assessed() {
		entry.NextChange = now
	}
	if err = putQueueEntry(tx, id, entry); err != nil {
		return admission.Candidate{}, false, err
	}
	q.noteDeadlines(cur, entry)
	if err = q.sweep(); err != nil {
		return admission.Candidate{}, false, err
	}
	stored, err := loadCandidate(tx, id)
	return stored, false, err
}

// Only the request that chose the lifetime sets its start. A duplicate
// keeps that time and a replacement keeps the original queue position.
func dateBlockRequest(c *admission.Candidate, now, lease time.Time) {
	if c.Key.Kind != admission.KindBlockIP && c.Key.Kind != admission.KindBlockSubnet {
		return
	}
	c.RequestLease, c.RequestDelay = lease, 0
	if lease.IsZero() {
		c.RequestDelay = now.Sub(c.FirstQueued)
	}
}

// previewClaimed reports whether only local previews claim queued block cur
// from central intelligence once req joins it. cur already has req's policy
// but not yet its claim. The first attempt fixes the lifetime, so the answer
// stays as it is after one.
func previewClaimed(cur admission.Candidate, req admission.CandidateRequest, local, upgrade bool) bool {
	switch {
	case cur.Attempts != 0:
		return cur.PreviewClaimed
	case local && !req.Preview:
		return false
	case local:
		return cur.PreviewClaimed || (!cur.Preview && cur.Central == admission.CentralOnly)
	case upgrade:
		// Every request before an upgrade was a preview.
		return cur.Key.Kind == admission.KindBlockIP && cur.Central == 0
	}
	return cur.PreviewClaimed
}

// outlasts reports that req asks for a longer lifetime than queued
// candidate c has. The caller holds mu.
func (l *AdmissionLedger) outlasts(req admission.CandidateRequest, primary admission.Evidence, c admission.Candidate) bool {
	if l.lifetime == nil {
		return false
	}
	last := func(c admission.Candidate) time.Duration {
		if c.PreviewTTL > 0 {
			return c.PreviewTTL
		}
		return l.lifetime(c)
	}
	asked := c
	asked.Entry, asked.PreviewTTL = req.Entry, req.PreviewTTL
	asked.Check, asked.FindingID = primary.Check(), primary.FindingID()
	return last(asked) > last(c)
}

// SetLifetime installs the configured lifetime of a candidate that selects
// none, so merged requests can be compared. The lookup runs under mu.
// It must use immutable policy and never call back into the ledger.
func (l *AdmissionLedger) SetLifetime(lifetime func(admission.Candidate) time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lifetime = lifetime
}

func loadRoots(tx *bolt.Tx, reg *admission.Registry, ids []admission.EvidenceID) ([]admission.Evidence, error) {
	roots := make([]admission.Evidence, 0, len(ids))
	for _, id := range ids {
		e, err := loadEvidence(tx, reg, id)
		if err != nil {
			return nil, err
		}
		roots = append(roots, e)
	}
	return roots, nil
}

// validateCandidateEntry binds the retained entry and target to a root of
// the primary check, not whichever supporting root sorts first.
func validateCandidateEntry(reg *admission.Registry, c admission.Candidate, roots []admission.Evidence) error {
	for _, e := range roots {
		if e.Check() == c.Check {
			if err := admission.BindTarget(c.Key.Target, c.Entry, e); err != nil {
				return err
			}
			return reg.ValidateVia(c.Entry, e)
		}
	}
	return admission.ErrCorruptRecord
}

// Candidate loads a candidate record.
func (l *AdmissionLedger) Candidate(id admission.CandidateID) (admission.Candidate, error) {
	var c admission.Candidate
	err := l.db.bolt.View(func(tx *bolt.Tx) error {
		var err error
		c, err = loadCandidate(tx, id)
		return err
	})
	return c, err
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// PreviewLegacyRanges restores the routing of queued ranges from a writer
// that did not stamp its previews: an unattempted range outside the
// executable entries belongs to legacy.
func (l *AdmissionLedger) PreviewLegacyRanges(entries []admission.Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.update("range previews", func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(admissionQueueBucket)).ForEach(func(key, _ []byte) error {
			c, err := loadCandidate(tx, admission.CandidateID(key))
			if err != nil {
				return err
			}
			if c.Key.Kind == admission.KindBlockSubnet && !c.Preview && c.Attempts == 0 && !slices.Contains(entries, c.Entry) {
				c.Preview = true
				return putCandidate(tx, c)
			}
			return nil
		})
	})
}
