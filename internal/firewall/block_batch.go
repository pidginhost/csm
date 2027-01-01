package firewall

import (
	"errors"
	"net/netip"
	"time"
)

// The block batch API compiles on every platform, so portable code can
// compose it; only Linux runs it.

// RangeReplacementReason identifies a released member at runtime and startup.
const RangeReplacementReason = "replaced by a range block"

// MaxBlockBatchMembers bounds one block batch, as the admission ledger
// bounds an execution batch.
const MaxBlockBatchMembers = 64

// MaxBlockReasonBytes bounds the reason a batch member writes on its row.
const MaxBlockReasonBytes = 256

// BlockMember is one timed block an admission attempt may apply: the
// attempt's ID, the canonical address or masked prefix (exactly one of IP
// and Net), the reason written on its row and the absolute expiry its
// element never outlives. Victim is the admission block whose slot an
// address member takes, as the ledger claimed it; zero when it takes a
// free slot. A prefix member takes no slot and names no victim. Needed is
// the end the request asked for when it was made; an existing block that
// lasts about that long answers it. Zero means ExpiresAt, judged exactly.
type BlockMember struct {
	Action    string
	IP        string
	Net       netip.Prefix
	Reason    string
	ExpiresAt time.Time
	Needed    time.Time
	Victim    BlockVictim
}

// CoveredBy reports whether an effect ending at held already answers m. A
// wait moves ExpiresAt later each time the member is built, so the end is
// judged by Needed, unless a cap ends the member before that.
func (m BlockMember) CoveredBy(held time.Time) bool {
	if m.Needed.IsZero() {
		return CoversExpiry(held, m.ExpiresAt)
	}
	needed := m.Needed
	if m.ExpiresAt.Before(needed) {
		needed = m.ExpiresAt
	}
	return held.IsZero() || !held.Before(needed.Add(-blockRepeatSlack))
}

// BlockVictim is an admission block a member removes to take its slot:
// its action, its canonical address and the absolute expiry
// it was applied with.
type BlockVictim struct {
	Action    string
	IP        string
	ExpiresAt time.Time
}

// BlockRefusal says why a batch member cannot run; empty means it can.
type BlockRefusal string

const (
	// BlockRefusedInvalid: a malformed action ID, address, reason or
	// expiry, or an address not in canonical form.
	BlockRefusedInvalid BlockRefusal = "invalid"
	// BlockRefusedExpired: less than a millisecond of the block is left.
	BlockRefusedExpired BlockRefusal = "expired"
	// BlockRefusedUnsupported: the address family is not enabled.
	BlockRefusedUnsupported BlockRefusal = "unsupported"
	// BlockRefusedProtected: infra, the host's own address or one that is
	// never a packet's source.
	BlockRefusedProtected BlockRefusal = "protected"
	// BlockRefusedAllowed: an operator allow or a verified crawler.
	BlockRefusedAllowed BlockRefusal = "allowlisted"
	// BlockRefusedDuplicate: an earlier member names the same address or
	// action.
	BlockRefusedDuplicate BlockRefusal = "duplicate"
	// BlockRefusedExisting: a verified row and its kernel element already
	// block the address for at least the member's lifetime: an untimed
	// element for a permanent row, or one with the time a timed row has
	// left when that row ends no earlier than the member.
	BlockRefusedExisting BlockRefusal = "existing_effect"
	// BlockRefusedPending: a row or a kernel element names the address
	// without proving an enforced block that covers the member: the row is
	// unverified, has no element or one with another lifetime, an element
	// has no row, or the proven block ends before the member. Recovery or
	// that block's end has to settle it first.
	BlockRefusedPending BlockRefusal = "pending_recovery"
	// BlockRefusedFull: no temporary deny slot is left.
	BlockRefusedFull BlockRefusal = "set_full"
)

// BlockEffect is what a batch did to one member.
type BlockEffect string

const (
	// BlockApplied: the kernel holds the member's element as encoded.
	BlockApplied BlockEffect = "applied"
	// BlockFailed: proven not applied; nothing of it is in the kernel.
	BlockFailed BlockEffect = "failed"
	// BlockUnknown: the element may or may not be in the kernel. Its row
	// stays, marked unverified.
	BlockUnknown BlockEffect = "unknown"
)

// BlockVictimEffect is what a batch did to a member's victim.
type BlockVictimEffect string

const (
	// VictimRemoved: deleted in the member's transaction, and the readback
	// proved it gone.
	VictimRemoved BlockVictimEffect = "removed"
	// VictimSpared: never deleted, because the member did not run, the
	// kernel rejected the transaction or the victim no longer qualified.
	VictimSpared BlockVictimEffect = "spared"
	// VictimUnproven: the deletion was sent, but neither an uncertain
	// reply nor the readback proves it.
	VictimUnproven BlockVictimEffect = "unproven"
)

// BlockResult is one member's outcome: its effect, the check that refused
// it before the kernel batch, or the error behind a failed or unknown one.
// Existing names the block behind an existing-effect refusal. Victim is
// what the batch did to the member's victim; empty when it named none.
type BlockResult struct {
	Effect   BlockEffect
	Refusal  BlockRefusal
	Existing ExistingBlock
	Err      error
	Victim   BlockVictimEffect
}

// ExistingBlock names the block that already holds an address, so a member
// refused as an existing effect can link to it: the admission
// action that wrote its row, or "eff_" and a digest of an operator or
// earlier row's identity, and when it ends (zero: permanent). The same row
// gets the same ID on every check and after a restart.
type ExistingBlock struct {
	ID        string
	ExpiresAt time.Time
}

// BlockAction names the row an admission attempt wrote: its action ID and
// its address or prefix (exactly one of IP and Net).
type BlockAction struct {
	Action, IP string
	Net        netip.Prefix
}

// BlockCheck is the batch check's answer for one member: its refusal and,
// for an existing effect, the block that holds the address.
type BlockCheck struct {
	Refusal  BlockRefusal
	Existing ExistingBlock
}

// ErrBlockBatchRejected marks a member that failed because the kernel
// rejected the whole transaction; a failure before the send does not carry
// it. A failed state restore carries ErrBlockBatchState instead. The owner
// retries rejected members one at a time.
var ErrBlockBatchRejected = errors.New("kernel rejected the block batch")

// ErrBlockBatchState requires the owner to hold automatic execution while
// the engine's state safety changes lack a durable acknowledgement.
var ErrBlockBatchState = errors.New("firewall batch state is unproven")

// blockBatchMinLifetime is the shortest time an element must have left to
// be named in a batch. It covers the kernel's timeout granularity and the
// readback that runs before verification.
const blockBatchMinLifetime = blockReadbackSlack + 2*time.Second

// blockReadbackSlack covers the kernel's timeout granularity and the
// clock reads around the batch.
const blockReadbackSlack = time.Second

// blockRepeatSlack is how much earlier than needed an existing block may
// end and still answer a request. Two paths answer one attack seconds
// apart, and a request left waiting for such a block adds nothing.
const blockRepeatSlack = 30 * time.Second

// CoversExpiry reports whether an effect ending at held lasts as long as
// one asked to end at wanted: a permanent effect, zero held, or one ending
// no earlier than wanted within the readback slack. A dry-run forecast
// judges its own blocks by it, so they cover exactly as real ones do.
func CoversExpiry(held, wanted time.Time) bool {
	return held.IsZero() || !held.Before(wanted.Add(-blockReadbackSlack))
}

// MaxShadowBlocks bounds the forecast addresses one admission snapshot
// counts: a dry-run forecast models at most this many active blocks.
const MaxShadowBlocks = 20000

// MaxHeldBlockActions bounds the blocks one held check names: as many as
// a forecast's shadow list. Larger ledgers rotate through bounded batches.
const MaxHeldBlockActions = MaxShadowBlocks

// BlockAnswer is an admission snapshot's answer for one member, naming
// the member it answers by its action and its address or prefix.
type BlockAnswer struct {
	Action, IP string
	Net        netip.Prefix
	BlockCheck
}

// BlockAdmission is a read-only answer for one admission turn, from one
// snapshot of the state file and the kernel: each member's local checks
// and the temporary occupancy. No member takes a temporary slot and no
// repeated member is refused: the caller decides which members are ready
// and checks them with ReadyCapacity.
type BlockAdmission struct {
	// Answers holds one answer per member, in member order.
	Answers []BlockAnswer
	// Temporary is how many timed elements the blocked sets hold, both
	// address families together; Limit is the configured temporary limit,
	// zero for none.
	Temporary, Limit int
	// The timed occupants by recorded ownership: Admission
	// counts the elements of rows admission actions wrote, two per subnet
	// row, Imported those of rows legacy automatic blocks marked, and
	// Unclaimed every other timed element plus two elements per other
	// timed subnet row, which admission never evicts.
	Admission, Imported, Unclaimed int
	// AdmissionIPs names the action owning each timed address counted
	// in Admission. A released row may still occupy its element.
	AdmissionIPs map[string]string
	// Drain bounds how long the last unclaimed or imported occupant has left
	// after collection and member checks; zero when no time remains,
	// -time.Second when a kernel expiry is missing.
	Drain time.Duration
	// ShadowHeld names the forecast targets the sets already hold: an
	// address as a timed or an untimed element, a range, keyed by its
	// prefix, as an unexpired row of that prefix.
	ShadowHeld map[string]bool
	// Unproven says startup could not prove admission outcomes: no batch
	// removes a block for a member until a restart proves them.
	Unproven bool
	// Imports lists the imports a member may evict, soonest expiry first,
	// at most MaxBlockImports; none while startup could not prove
	// admission outcomes.
	Imports []BlockImport
}

// MaxBlockImports bounds the imports one snapshot lists: the soonest to
// expire, which admission evicts first among imports.
const MaxBlockImports = 256

// BlockImport is a known automatic block admission may evict: a
// timed, verified row a legacy automatic block stamped, alone at its
// canonical address, whose element the snapshot proves live. ID is its
// effect name, which stays the same while the row does.
type BlockImport struct {
	ID        string
	IP        string
	ExpiresAt time.Time
}

// Full reports whether the temporary set has no slot left for any member.
func (a BlockAdmission) Full() bool { return a.Limit > 0 && a.Temporary >= a.Limit }

// ReadyCapacity answers the members a turn is ready to run, in order, as a
// batch check answers its capacity: a member repeating an earlier one's
// address or action is a duplicate, and once the occupancy reaches the
// limit, later addresses find the set full. A prefix never takes a slot.
func (a BlockAdmission) ReadyCapacity(ready []BlockMember) []BlockRefusal {
	out := make([]BlockRefusal, len(ready))
	seenTargets := make(map[string]bool)
	seenActions := make(map[string]bool)
	temp := a.Temporary
	for i, m := range ready {
		target := m.IP
		if m.Net.IsValid() {
			target = m.Net.String()
		}
		switch {
		case seenTargets[target] || seenActions[m.Action]:
			out[i] = BlockRefusedDuplicate
		case !m.Net.IsValid() && a.Limit > 0 && temp >= a.Limit:
			out[i] = BlockRefusedFull
		default:
			if !m.Net.IsValid() {
				temp++
			}
			seenTargets[target], seenActions[m.Action] = true, true
		}
	}
	return out
}
