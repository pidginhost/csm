package store

import (
	"errors"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// errNothingDisabled rolls back a pass that changed nothing.
var errNothingDisabled = errors.New("no queued response is disabled")

// QueuedBlockIPs returns the addresses a policy may need to resolve before
// RefuseDisabled. No transaction or ledger lock spans the lookup.
func (l *AdmissionLedger) QueuedBlockIPs() ([]string, error) {
	var ips []string
	err := l.db.bolt.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(admissionQueueBucket)).ForEach(func(k, _ []byte) error {
			c, err := loadCandidate(tx, admission.CandidateID(k))
			if err != nil {
				return err
			}
			if c.State == admission.StateQueued && c.Key.Kind == admission.KindBlockIP {
				if addr, ok := c.Key.Target.Addr(); ok {
					ips = append(ips, addr.String())
				}
			}
			return nil
		})
	})
	return ips, err
}

// RefuseDisabled ends queued responses the current policy forbids before
// capacity scheduling. Like queue revalidation, it visits at most the
// durable queue bound. It cannot touch in-flight attempts or let disabled
// work consume the turns or capacity of allowed work. A netblock range
// returned to legacy becomes a preview before its first attempt. A retry
// already paid for an unstamped record and cannot grow a preview field,
// so it ends disabled. All changes commit together.
// allows may load a candidate's roots through its second argument, which
// returns nil if they cannot be read. Both callbacks run synchronously
// under the ledger lock and write transaction; neither may reenter the
// ledger or retain the loader after allows returns.
func (l *AdmissionLedger) RefuseDisabled(allows func(admission.Candidate, func() []admission.Evidence) bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, err := l.clock()
	if err != nil {
		return err
	}
	updateErr := l.update("disabled", func(tx *bolt.Tx) error {
		q, err := l.openQueue(tx, now)
		if err != nil {
			return err
		}
		live, err := q.live()
		if err != nil {
			return err
		}
		changed := false
		for _, lc := range live {
			if lc.c.State != admission.StateQueued {
				continue
			}
			roots := func() []admission.Evidence {
				e, loadErr := loadRoots(tx, l.reg, lc.c.Roots)
				if loadErr != nil {
					return nil
				}
				return e
			}
			preview := lc.c.Entry == admission.EntryNetblock && !q.netblock.Execute && !lc.c.Preview
			switch {
			case !allows(lc.c, roots) || !q.netblockSupported(lc.c) || (preview && lc.c.Attempts > 0):
				if err = q.refuse(lc, admission.ReasonDisabled, 0); err != nil {
					return err
				}
			case preview:
				lc.c.Preview = true
				if err = putCandidate(tx, lc.c); err != nil {
					return err
				}
			default:
				continue
			}
			changed = true
		}
		if !changed {
			return errNothingDisabled
		}
		return q.flush()
	})
	if errors.Is(updateErr, errNothingDisabled) {
		return nil
	}
	return updateErr
}
