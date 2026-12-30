package admissionowner

import (
	"errors"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
)

func (o *Owner) observeBlock(entry admission.Entry, outcome firewall.BlockOutcome, err error) {
	if o.opts.ObserveBlock != nil {
		o.opts.ObserveBlock(entry, outcome, err)
	}
}

// observeBlockBatch counts the engine call once, before outcome persistence
// can retry. A short reply cannot prove which members applied; unknown
// outcomes must never advertise a healthy block path.
func (o *Owner) observeBlockBatch(picks []execPick, run []int, results []firewall.BlockResult, err error) {
	if err == nil && len(results) != len(run) {
		err = errors.New("incomplete block batch reply")
	}
	for i, index := range run {
		entry := picks[index].c.Entry
		if err != nil {
			o.observeBlock(entry, firewall.BlockOutcomeNoop, err)
			continue
		}
		r := results[i]
		switch {
		case r.Err != nil:
			o.observeBlock(entry, firewall.BlockOutcomeNoop, r.Err)
		case r.Effect == firewall.BlockApplied:
			o.observeBlock(entry, firewall.BlockOutcomeLive, nil)
		case r.Effect == firewall.BlockFailed && r.Refusal != "":
			o.observeBlockRefusal(entry, r.Refusal)
		default:
			o.observeBlock(entry, firewall.BlockOutcomeNoop, errors.New("block outcome is unproven"))
		}
	}
}

// observeBlockRefusal counts a refusal that ends live work. Work it defers
// is counted once it ends, so a retried pick is not counted twice.
func (o *Owner) observeBlockRefusal(entry admission.Entry, refusal firewall.BlockRefusal) {
	if reason, known := refusalReasons[refusal]; known && reason.Disposition() == admission.DispositionDeferred {
		return
	}
	outcome := firewall.BlockOutcomeNoop
	var err error
	switch refusal {
	case firewall.BlockRefusedProtected:
		err = firewall.ErrIPProtected
	case firewall.BlockRefusedAllowed:
		outcome = firewall.BlockOutcomeAllowlisted
	}
	o.observeBlock(entry, outcome, err)
}
