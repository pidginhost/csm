package admissionowner

import (
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/health"
)

// readSet reads the temporary set for the turn's schedule and reservations
// when queued work may take a slot: the firewall's entries
// outside admission's records go to the ledger, which adds its own.
// Without an engine the ledger has no set and block work has no slot
// budget, as before; a failed read leaves it so and shows in status. The
// batch check that follows reads the same firewall state and holds
// execution when it fails too. One read-only snapshot names no member and
// changes nothing, so a preview owner reads the set as well.
func (o *Owner) readSet() error {
	o.clearSet()
	var engine BlockEngine
	if o.executable() {
		engine = o.opts.Blocks()
	}
	if engine == nil {
		return nil
	}
	if charged, err := o.ledger.HasChargedWork(); err != nil || !charged {
		return err
	}
	adm, err := engine.BlockAdmissionSnapshot(nil, nil)
	if err == nil && adm.Admission > 0 {
		countPendingRows(&adm, o.replaced)
		countPendingRows(&adm, o.lifted)
		// Admission rows beyond the ledger's own records, as after a lost
		// ledger, hold slots no record can give up.
		var holds admission.EffectTally
		if holds, err = o.ledger.EffectTally(); err != nil {
			return err
		}
		if unknown := adm.Admission - holds.General - holds.Reserved; unknown > 0 {
			adm.Unclaimed += unknown
			// The engine's drain excludes admission rows, so it cannot
			// bound the remaining time of these additional occupants.
			adm.Drain = -time.Second
		}
	}
	if o.setErr = err; err == nil {
		o.set = &adm
		// An engine that cannot prove admission outcomes removes no block
		// for a batch, so the ledger plans none.
		o.ledger.SetOccupants(&admission.SetOccupancy{Limit: adm.Limit, Unclaimed: adm.Unclaimed, General: adm.Imported, NoEviction: adm.Unproven})
		o.ledger.SetImports(importVictims(adm.Imports))
	}
	return nil
}

// A pending reservation or a missing range still holds ledger slots
// without corresponding elements. Subtracting totals alone would hide
// released addresses behind those slots. Count only the same action still
// occupying its address, once, before comparing the remaining totals.
func countPendingRows(adm *firewall.BlockAdmission, rows []firewall.BlockAction) {
	for _, row := range rows {
		if adm.AdmissionIPs[row.IP] == row.Action {
			delete(adm.AdmissionIPs, row.IP)
			adm.Admission--
			adm.Unclaimed++
			adm.Drain = -time.Second
		}
	}
}

// importVictims is the engine's import list as the ledger takes it: known
// automatic imports, (C2, High) victims of the general partition named by
// their effect.
func importVictims(imports []firewall.BlockImport) []admission.EvictionVictim {
	out := make([]admission.EvictionVictim, 0, len(imports))
	for _, imp := range imports {
		target, err := admission.CanonicalAddress(imp.IP, admission.Caps{IPv6: true})
		if err != nil {
			continue
		}
		out = append(out, admission.EvictionVictim{Action: admission.ActionID(imp.ID), Target: target, Tier: admission.ImportTier,
			Partition: admission.PartitionGeneral, ExpiresAt: imp.ExpiresAt})
	}
	return out
}

// clearSet forgets the set: a forecast turn models its own.
func (o *Owner) clearSet() {
	o.set, o.setErr = nil, nil
	o.ledger.SetOccupants(nil)
	o.ledger.SetImports(nil)
}

// setStatus combines the last scheduling turn's non-admission occupants
// with the current ledger holds. Engine admission rows are already counted
// by effects and must not be added again.
func setStatus(adm firewall.BlockAdmission, effects admission.EffectsStatus) *health.AdmissionSet {
	occ := admission.SetOccupancy{Limit: adm.Limit, Unclaimed: adm.Unclaimed, General: adm.Imported + effects.General, Reserved: effects.Reserved}
	slots := occ.Slots()
	return &health.AdmissionSet{
		Limit: adm.Limit, Unlimited: adm.Limit <= 0, Capacity: slots.Capacity,
		Unclaimed: adm.Unclaimed, Imported: adm.Imported, DrainSeconds: int64(adm.Drain / time.Second),
		General:  health.AdmissionDryRunPartition{Size: slots.General, Used: occ.General, Free: slots.FreeGeneral},
		Reserved: health.AdmissionDryRunPartition{Size: slots.Reserved, Used: occ.Reserved, Free: slots.FreeReserved},
	}
}
