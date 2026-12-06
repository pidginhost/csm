package learn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Publication limits, provisional pending benchmark measurements.
const (
	PublishTurnAttempts = 3
	VerifyPollEvery     = 100 * time.Millisecond
	VerifyDeadline      = 5 * time.Second
)

// Publication errors. A failed inspection or phase commit prevents a send.
// Ledger failures after a send leave its recorded phase unresolved.
var (
	ErrReadFailed = errors.New("cannot read the anchor's stored value")
	ErrStateIO    = errors.New("cannot record learning state")
)

// nativeClient is the subset of Client publication uses.
type nativeClient interface {
	Inspect(ctx context.Context, body []byte) (Inspection, error)
	InspectDigests(ctx context.Context, ds []Digest) (Inspection, error)
	Add(ctx context.Context, body []byte, w int32) error
	DeleteHash(ctx context.Context, d Digest) error
	Sync(ctx context.Context) error
}

// Publisher drives one target at a time toward its value through native
// calls, persisting the phase before every send. Only the engine goroutine
// uses it.
type Publisher struct {
	client   nativeClient
	ledger   *Ledger
	bodies   *Bodies
	now      func() time.Time
	poll     time.Duration
	deadline time.Duration
	attempts int
	audit    auditState
	// onUnstable observes a cluster retired because its stored body no
	// longer hashes to its anchor.
	onUnstable func(detail string)
}

// NewPublisher returns a publisher with the default verify and retry limits.
func NewPublisher(c nativeClient, l *Ledger, b *Bodies) *Publisher {
	return &Publisher{client: c, ledger: l, bodies: b, now: time.Now, poll: VerifyPollEvery, deadline: VerifyDeadline, attempts: PublishTurnAttempts}
}

// TurnResult reports where a target stands after one turn. Done: an exact
// check showed T (or absence for T=0) and the target is idle. Uncertain: a
// mutation's outcome is unknown; the next turn starts by reading.
type TurnResult struct {
	Done      bool
	Value     int64
	Phase     Phase
	Uncertain bool
}

// Turn runs at most the publisher's attempts of native mutations for d.
// It never computes an add from a value read before an unresolved send.
func (p *Publisher) Turn(ctx context.Context, d Digest) (TurnResult, error) {
	sends := 0
	for step := 0; step < 4*p.attempts; step++ {
		t, err := p.target(d)
		if err != nil {
			return TurnResult{}, err
		}
		res := TurnResult{Phase: t.Phase}
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		v, present, err := p.read(ctx, d)
		if err != nil {
			return res, err
		}
		res.Value = v
		reset := t.ResetPending || present && v <= 0
		switch {
		case t.T == 0 && !present:
			return p.complete(t, 0)
		case t.T > 0 && present && v == int64(t.T) && t.Phase != PhaseAddPending &&
			(!reset || t.Phase == PhaseAddSent && t.ResetPending):
			// A recorded reset add followed by exact T finishes the reset;
			// merely entering the reset phase does not. AddPending must
			// still delete a digest that reappeared before its reset add.
			return p.complete(t, v)
		}
		switch t.Phase {
		case PhaseDeletePending, PhaseDeleteSent:
			if !present {
				if err = p.setPhase(t, PhaseAddPending, nil); err != nil {
					return res, err
				}
				continue
			}
		case PhaseAddPending:
			if present {
				// A late write arrived before the re-add: delete it first.
				if err = p.setPhase(t, PhaseDeletePending, func(t *Target) {
					t.ResetPending, t.RestoreT = true, t.T
				}); err != nil {
					return res, err
				}
				continue
			}
		default:
			if t.T == 0 || reset || v > int64(t.T) {
				if err = p.setPhase(t, PhaseDeletePending, func(t *Target) {
					t.ResetPending = t.ResetPending || present && v <= 0
					t.RestoreT = t.T
				}); err != nil {
					return res, err
				}
				continue
			}
		}
		if sends == p.attempts {
			return res, nil
		}
		sends++
		var verified bool
		if t.Phase == PhaseDeletePending || t.Phase == PhaseDeleteSent {
			verified, err = p.sendDelete(ctx, t)
		} else {
			// Idle, Read and AddSent with 0 <= V < T add T-V; AddPending
			// re-adds the whole target after verified absence.
			verified, err = p.sendAdd(ctx, t, v)
		}
		if errors.Is(err, errAnchorRetired) {
			continue
		}
		if err != nil || !verified {
			var stateErr error
			res, stateErr = p.result(d, res)
			res.Uncertain = err == nil || errors.Is(err, ErrUncertain) && !errors.Is(err, ErrReadFailed)
			if res.Uncertain {
				err = nil
			}
			return res, errors.Join(err, stateErr)
		}
	}
	t, err := p.target(d)
	return TurnResult{Phase: t.Phase}, err
}

func (p *Publisher) result(d Digest, res TurnResult) (TurnResult, error) {
	t, err := p.target(d)
	if err == nil {
		res.Phase = t.Phase
	}
	return res, err
}

func (p *Publisher) target(d Digest) (Target, error) {
	var t Target
	var ok bool
	err := p.ledger.View(func(v LedgerView) error {
		var err error
		t, ok, err = v.Target(d)
		return err
	})
	if err != nil {
		return Target{}, fmt.Errorf("%w: %w", ErrStateIO, err)
	}
	if !ok {
		return Target{}, fmt.Errorf("%w: no target for digest", ErrStateMismatch)
	}
	return t, nil
}

// read returns d's exact stored value; a verified miss is absence.
func (p *Publisher) read(ctx context.Context, d Digest) (int64, bool, error) {
	if err := ctx.Err(); err != nil {
		return 0, false, err
	}
	insp, err := p.client.InspectDigests(ctx, []Digest{d})
	if err != nil {
		return 0, false, fmt.Errorf("%w: %w", ErrReadFailed, err)
	}
	v, present, err := insp.ExactValue(d)
	if err != nil {
		return 0, false, fmt.Errorf("%w: %w", ErrReadFailed, err)
	}
	return v, present, nil
}

// setPhase records a phase change, refusing if the target moved since it
// was read (a new revision or target supersedes this turn's plan).
func (p *Publisher) setPhase(seen Target, phase Phase, edit func(*Target)) error {
	err := p.ledger.Update(func(tx LedgerTx) error {
		cur, ok, err := tx.Target(seen.Digest)
		if err != nil {
			return err
		}
		if !ok || cur.Revision != seen.Revision || cur.T != seen.T || cur.Phase != seen.Phase {
			return errTargetMoved
		}
		cur.Phase, cur.Updated = phase, p.now().UTC()
		if edit != nil {
			edit(&cur)
		}
		return tx.PutTarget(cur)
	})
	if err != nil && !errors.Is(err, errTargetMoved) {
		return fmt.Errorf("%w: %w", ErrStateIO, err)
	}
	return err
}

var errTargetMoved = errors.New("target changed during the turn")

// errAnchorUnreproducible: the stored body now inspects to other digests
// than its anchor. rspamd hashes stemmed words and stems by the detected
// language, which can differ between inspections of the same bytes.
var errAnchorUnreproducible = errors.New("the anchor body no longer hashes to its digest")

// errAnchorRetired ends a send whose cluster was retired instead; the turn
// reads the new zero target and continues.
var errAnchorRetired = errors.New("the anchor's cluster was retired")

// markSent journals that the target's current revision has a native write.
func markSent(t *Target) { t.SentRevision = t.Revision }

func (p *Publisher) complete(t Target, v int64) (TurnResult, error) {
	err := p.setPhase(t, PhaseIdle, func(t *Target) {
		t.ResetPending, t.RestoreT = false, 0
	})
	if err != nil {
		return TurnResult{Phase: t.Phase, Value: v}, err
	}
	return TurnResult{Done: true, Value: v, Phase: PhaseIdle}, nil
}

// sendDelete journals delete_sent, deletes by full digest, flushes and
// waits for exact absence.
func (p *Publisher) sendDelete(ctx context.Context, t Target) (bool, error) {
	if err := p.setPhase(t, PhaseDeleteSent, markSent); err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := p.client.DeleteHash(ctx, t.Digest); err != nil {
		if errors.Is(err, ErrRejected) {
			sent := t
			sent.Phase = PhaseDeleteSent
			if perr := p.setPhase(sent, PhaseDeletePending, func(t *Target) {
				t.ResetPending, t.RestoreT = true, t.T
			}); perr != nil {
				return false, errors.Join(err, perr)
			}
		}
		return false, err
	}
	return p.verify(ctx, t.Digest, func(_ int64, present bool) bool { return !present })
}

// sendAdd checks the anchor body, journals add_sent and sends one add: T-V
// on the plain path, the whole T after a verified deletion.
func (p *Publisher) sendAdd(ctx context.Context, t Target, v int64) (bool, error) {
	resetAdd := t.Phase == PhaseAddPending
	weight := t.T
	if !resetAdd {
		// The caller sends T-V only for 0 <= V < T; anything else is never
		// a weight.
		if v < 0 || v >= int64(t.T) {
			return false, fmt.Errorf("%w: stored value outside the add range", ErrStateMismatch)
		}
		weight = t.T - int32(v) // #nosec G115 -- 0 <= v < t.T, so v fits in int32
	}
	body, err := p.anchorBody(ctx, t)
	if errors.Is(err, errAnchorUnreproducible) {
		return false, p.retireUnstable(t, err)
	}
	if err != nil {
		return false, err
	}
	if err := p.setPhase(t, PhaseAddSent, markSent); err != nil {
		return false, err
	}
	sent := t
	sent.Phase = PhaseAddSent
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := p.client.Add(ctx, body, weight); err != nil {
		if errors.Is(err, ErrRejected) {
			// An observed backend write failure: rebuild the anchor rather
			// than trust whatever part of it storage kept.
			next := PhaseDeletePending
			if resetAdd {
				next = PhaseAddPending
			}
			if perr := p.setPhase(sent, next, func(t *Target) {
				t.ResetPending, t.RestoreT = true, t.T
			}); perr != nil {
				return false, errors.Join(err, perr)
			}
		}
		return false, err
	}
	return p.verify(ctx, t.Digest, func(v int64, present bool) bool { return present && v >= int64(t.T) })
}

// anchorBody verifies the stored bytes and returns the text-only message
// only if the current hash generation still yields the recorded anchor.
func (p *Publisher) anchorBody(ctx context.Context, t Target) ([]byte, error) {
	var c Cluster
	var ok bool
	if err := p.ledger.View(func(v LedgerView) error {
		var err error
		c, ok, err = v.Cluster(t.ClusterID)
		return err
	}); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStateIO, err)
	}
	if !ok || c.Anchor != t.Digest {
		return nil, fmt.Errorf("%w: target has no cluster for its anchor", ErrStateMismatch)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	body, err := p.bodies.Read(c.ID, c.BodyLen, c.BodySHA)
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	// A clean inspection proves the stored bytes publish only the anchor.
	// Bodies kept before text-only learning may carry an attachment that
	// rspamd now hashes on its own; their text-only form, verified the same
	// way, is published instead. The stored body and its ledger record stay.
	// Bodies rspamd cannot inspect as-is (a PDF with scripts) also fall
	// back to their text-only form.
	err = p.yieldsAnchor(ctx, body, t.Digest)
	if err == nil {
		return body, nil
	}
	text := textOnlyMessage(body)
	if text == nil || bytes.Equal(text, body) {
		return nil, err
	}
	textErr := p.yieldsAnchor(ctx, text, t.Digest)
	if textErr == nil {
		return text, nil
	}
	// Only answered inspections prove the anchor is unreproducible: a failed
	// inspection of the stored bytes says nothing about their digest.
	if errors.Is(textErr, errAnchorUnreproducible) && !errors.Is(err, errAnchorUnreproducible) {
		return nil, err
	}
	return nil, textErr
}

// yieldsAnchor inspects body and checks it hashes to exactly d.
func (p *Publisher) yieldsAnchor(ctx context.Context, body []byte, d Digest) error {
	insp, err := p.client.Inspect(ctx, body)
	if errors.Is(err, errTooManyDigests) {
		return fmt.Errorf("%w: more than %d distinct digests", errAnchorUnreproducible, MaxExplicitDigests)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrReadFailed, err)
	}
	if insp.Distinct != 1 || insp.Results[0].Queried != d {
		got := make([]string, 0, len(insp.Results))
		for _, r := range insp.Results {
			got = append(got, shortDigest(r.Queried))
		}
		return fmt.Errorf("%w: now %s", errAnchorUnreproducible, strings.Join(got, " "))
	}
	return nil
}

// retireUnstable retires the cluster of a target whose stored body no
// longer reproduces its anchor: the body can never publish or rebuild it.
// Only that cluster stops; its reports end without a vote. It returns
// errAnchorRetired when the turn should read the target again.
func (p *Publisher) retireUnstable(seen Target, cause error) error {
	retired := false
	err := p.ledger.Update(func(tx LedgerTx) error {
		cur, ok, err := tx.Target(seen.Digest)
		if err != nil || !ok || cur.Revision != seen.Revision || cur.T != seen.T || cur.Phase != seen.Phase {
			return err
		}
		c, ok, err := tx.Cluster(cur.ClusterID)
		if err != nil || !ok || c.Retired || c.Anchor != cur.Digest {
			return err
		}
		retired = true
		return supersede(tx, c, p.now().UTC())
	})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrStateIO, err)
	}
	if retired && p.onUnstable != nil {
		p.onUnstable(fmt.Sprintf("cluster %d retired: anchor %s, %v", seen.ClusterID, shortDigest(seen.Digest), cause))
	}
	return errAnchorRetired
}

// verify flushes and polls exact checks until done reports true or the
// deadline passes. A failed flush or read leaves the outcome open.
func (p *Publisher) verify(ctx context.Context, d Digest, done func(v int64, present bool) bool) (bool, error) {
	if ctx.Err() != nil {
		return false, nil
	}
	if err := p.client.Sync(ctx); err != nil {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, p.deadline)
	defer cancel()
	for {
		if v, present, err := p.read(ctx, d); err == nil && done(v, present) {
			return true, nil
		}
		select {
		case <-ctx.Done():
			return false, nil
		case <-time.After(p.poll):
		}
	}
}
