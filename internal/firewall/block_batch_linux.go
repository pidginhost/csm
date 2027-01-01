//go:build linux

package firewall

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"github.com/pidginhost/csm/internal/admission"
	"golang.org/x/sys/unix"
)

func validBlockAction(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if c != '_' && c != '-' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func validBlockReason(reason string) bool {
	if len(reason) > MaxBlockReasonBytes || !utf8.ValidString(reason) {
		return false
	}
	for _, r := range reason {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// blockSnapshot is the one view a batch is checked against: the state
// file and the kernel's blocked sets. blocked and allowed key the checked
// rows by canonical address once, and live the kernel's elements, so each
// member check is a lookup.
type blockSnapshot struct {
	at      time.Time
	prior   FirewallState
	state   FirewallState
	blocked map[string]BlockedEntry
	allowed map[string]bool
	live    map[string]blockObservation
	elapsed time.Time
	temp    int
	// rules are the rule prefixes a batch checks again before writing.
	rules []blockRuleHandle
	// nets are the ranges the subnet sets hold, both families.
	nets []addrRange
	// Only families with proven subnet rules can replace an address.
	coverage blockFamilies
}

// proves reports whether row is an enforced block the kernel shows: a
// verified row whose element is untimed when the row is permanent, or has
// the time the row has left, within the readback slack, when it is timed.
type blockObservation struct {
	el            nftables.SetElement
	before, after time.Time
	// temporary classifies the element as the temporary count does.
	temporary bool
}

func (snap blockSnapshot) proves(row BlockedEntry, observed blockObservation, present bool) bool {
	el := observed.el
	switch {
	case row.Unverified || !present:
		return false
	case row.ExpiresAt.IsZero():
		return el.Timeout == 0 && el.Expires == 0
	}
	left := row.ExpiresAt.Sub(snap.at)
	if left <= 0 || el.Timeout <= 0 || el.Expires <= 0 {
		return false
	}
	// Netlink reports time left, not when in the dump it was sampled.
	// Bound that instant and age both bounds through the last set read.
	earliest := el.Expires - snap.elapsed.Sub(observed.before)
	latest := el.Expires - snap.elapsed.Sub(observed.after)
	return earliest > 0 && earliest-left <= blockReadbackSlack && latest-left >= -blockReadbackSlack
}

// HoldBlockBatches holds admission's member checks, batches, probes and
// retirements while an apply-confirmed window is open: its rollback
// restores the firewall from a snapshot and would erase the rows they
// write. The read-only admission snapshot of a forecast still
// answers. It waits for a call in flight.
func (e *Engine) HoldBlockBatches(held bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.blockBatchesHeld = held
}

// blockBatchSnapshotLocked is the snapshot of a call that leads to or makes
// a firewall change, refused while batches are held or while the rules
// that drop blocked addresses are missing.
func (e *Engine) blockBatchSnapshotLocked(members []BlockMember) (blockSnapshot, error) {
	if e.blockBatchesHeld {
		return blockSnapshot{}, ErrConfirmPending
	}
	if !e.held.now.IsZero() {
		return blockSnapshot{}, ErrClockHeld
	}
	// Preserve readiness refusals before opening the rule dump socket.
	if e.blockBatchStateErr != nil {
		return blockSnapshot{}, e.blockBatchStateErr
	}
	if e.setBlocked == nil || (e.liveBlockedDump == nil && e.conn == nil) {
		return blockSnapshot{}, errors.New("blocked sets unavailable")
	}
	var prefix netip.Prefix
	if len(members) != 0 {
		prefix = members[0].Net
	}
	rules, err := e.blockRuleHandlesLocked(prefix)
	if err != nil {
		return blockSnapshot{}, err
	}
	var families blockFamilies
	families.includePrefix(prefix)
	snap, err := e.readMemberSnapshotLocked(e.loadStateFileRawLocked, families, members, &rules)
	if err != nil {
		return blockSnapshot{}, err
	}
	snap.rules = rules.handles
	return snap, nil
}

// Replacing a rule can preserve its handle. Remember which set each
// handle proved even when a later match still ends the same prefix.
type blockRuleHandle struct {
	handle uint64
	set    string
}

type blockRuleProof struct {
	handles []blockRuleHandle
	subnets blockFamilies
}

func (e *Engine) recheckBlockRulesLocked(snap blockSnapshot, prefix netip.Prefix) error {
	rules, err := e.blockRuleHandlesLocked(prefix)
	if err != nil {
		return err
	}
	if !slices.Equal(rules.handles, snap.rules) {
		return fmt.Errorf("%w: the block rules changed during the batch", ErrBlockRules)
	}
	return nil
}

// blockRuleHandlesLocked returns the handles of the input chain's rules in
// order, up to and including the last drop of a filtered blocked set, then,
// when the last apply built the gate, the preblock handles up to the last
// jump on such a set and every blockgate handle.
// Set readback proves membership, not enforcement: a ruleset reloaded, a
// drop removed or a rule inserted ahead of the drops outside CSM changes
// these handles. CSM's own rule changes run under e.mu.
func (e *Engine) blockRuleHandlesLocked(prefix netip.Prefix) (blockRuleProof, error) {
	if e.setBlocked == nil {
		return blockRuleProof{}, fmt.Errorf("%w: blocked sets unavailable", ErrBlockRules)
	}
	rules, err := e.blockRulesLocked()
	if err != nil {
		return blockRuleProof{}, fmt.Errorf("%w: listing the input rules: %v", ErrBlockRules, err)
	}
	handles, drops, missing := e.blockRulePrefix(rules, prefix, blockDropSet)
	if missing != "" {
		return blockRuleProof{}, fmt.Errorf("%w: no rule drops %s", ErrBlockRules, missing)
	}
	if !e.blockGateRequiredLocked() {
		return blockRuleProof{handles: handles, subnets: drops}, nil
	}
	if rules, err = e.gateRulesLocked(preblockChain); err != nil {
		return blockRuleProof{}, fmt.Errorf("%w: listing the %s rules: %v", ErrBlockRules, preblockChain, err)
	}
	pre, jumps, missing := e.blockRulePrefix(rules, prefix, blockJumpSet)
	if missing != "" {
		return blockRuleProof{}, fmt.Errorf("%w: no %s rule jumps on %s", ErrBlockRules, preblockChain, missing)
	}
	drops = drops.intersect(jumps)
	handles = append(handles, pre...)
	if rules, err = e.gateRulesLocked(blockgateChain); err != nil {
		return blockRuleProof{}, fmt.Errorf("%w: listing the %s rules: %v", ErrBlockRules, blockgateChain, err)
	}
	if len(rules) == 0 || !loneDrop(rules[len(rules)-1]) {
		return blockRuleProof{}, fmt.Errorf("%w: %s does not end in a drop", ErrBlockRules, blockgateChain)
	}
	for _, rule := range rules {
		handles = append(handles, blockRuleHandle{handle: rule.Handle})
	}
	return blockRuleProof{handles: handles, subnets: drops}, nil
}

// blockRulePrefix returns the handles of rules up to the last one match
// finds for a filtered blocked set, the optional subnet rules it found
// and the required sets it found no rule for.
func (e *Engine) blockRulePrefix(rules []*nftables.Rule, prefix netip.Prefix, match func(*nftables.Rule, byte) (string, bool)) ([]blockRuleHandle, blockFamilies, string) {
	want := map[string]byte{e.setBlocked.Name: 2}
	if e.setBlocked6 != nil && e.cfg.IPv6 {
		want[e.setBlocked6.Name] = 10
	}
	// An address batch can rely on either subnet set. Track those
	// handles through the final rule check, but leave a missing family's
	// addresses eligible for their own blocks.
	var subnets blockFamilies
	if !prefix.IsValid() {
		subnets.v4 = e.setBlockedNet != nil
		subnets.v6 = e.setBlockedNet6 != nil && e.cfg.IPv6
		if subnets.v4 {
			want[e.setBlockedNet.Name] = 2
		}
		if subnets.v6 {
			want[e.setBlockedNet6.Name] = 10
		}
	} else if set := e.subnetSetFor(prefix); set != nil {
		family := byte(2)
		if prefix.Addr().Is6() {
			family = 10
		}
		want[set.Name] = family
	}
	last := -1
	handles := make([]blockRuleHandle, 0, len(rules))
	for i, rule := range rules {
		handles = append(handles, blockRuleHandle{handle: rule.Handle})
		for name, family := range want {
			if set, ok := match(rule, family); ok && set == name {
				handles[i].set = name
				delete(want, name)
				last = i
				break
			}
		}
		if len(want) == 0 {
			break
		}
	}
	if subnets.v4 && want[e.setBlockedNet.Name] != 0 {
		subnets.v4 = false
		delete(want, e.setBlockedNet.Name)
	}
	if subnets.v6 && want[e.setBlockedNet6.Name] != 0 {
		subnets.v6 = false
		delete(want, e.setBlockedNet6.Name)
	}
	return handles[:last+1], subnets, strings.Join(slices.Sorted(maps.Keys(want)), ", ")
}

// blockDropSet recognizes the source-address drop emitted by Apply.
func blockDropSet(rule *nftables.Rule, family byte) (string, bool) {
	set, verdict, ok := blockSetMatch(rule, family)
	return set, ok && verdict.Kind == expr.VerdictDrop
}

// blockJumpSet recognizes the gate's jump on a blocked set emitted by Apply.
func blockJumpSet(rule *nftables.Rule, family byte) (string, bool) {
	set, verdict, ok := blockSetMatch(rule, family)
	return set, ok && verdict.Kind == expr.VerdictJump && verdict.Chain == blockgateChain
}

func loneDrop(rule *nftables.Rule) bool {
	if len(rule.Exprs) != 1 {
		return false
	}
	verdict, ok := rule.Exprs[0].(*expr.Verdict)
	return ok && verdict.Kind == expr.VerdictDrop
}

// blockSetMatch recognizes a source-address set match ending in a verdict.
// Lookup transaction IDs are not stable dump fields. The register aliases
// below name the same bytes; every other semantic field must match.
func blockSetMatch(rule *nftables.Rule, family byte) (string, *expr.Verdict, bool) {
	if len(rule.Exprs) != 5 {
		return "", nil, false
	}
	meta, ok := rule.Exprs[0].(*expr.Meta)
	if !ok || meta.SourceRegister || meta.Key != expr.MetaKeyNFPROTO || !blockSourceRegister(meta.Register) {
		return "", nil, false
	}
	cmp, ok := rule.Exprs[1].(*expr.Cmp)
	if !ok || cmp.Op != expr.CmpOpEq || !blockSourceRegister(cmp.Register) || !slices.Equal(cmp.Data, []byte{family}) {
		return "", nil, false
	}
	offset, length := uint32(12), uint32(4)
	if family == 10 {
		offset, length = 8, 16
	}
	payload, ok := rule.Exprs[2].(*expr.Payload)
	if !ok || payload.OperationType != expr.PayloadLoad || !blockSourceRegister(payload.DestRegister) ||
		payload.Base != expr.PayloadBaseNetworkHeader || payload.Offset != offset || payload.Len != length {
		return "", nil, false
	}
	lookup, ok := rule.Exprs[3].(*expr.Lookup)
	if !ok || lookup.Invert || lookup.IsDestRegSet || !blockSourceRegister(lookup.SourceRegister) || lookup.SetName == "" {
		return "", nil, false
	}
	verdict, ok := rule.Exprs[4].(*expr.Verdict)
	return lookup.SetName, verdict, ok
}

func blockSourceRegister(register uint32) bool {
	return register == unix.NFT_REG_1 || register == unix.NFT_REG32_00
}

func (e *Engine) readBlockSnapshotLocked(loadState func() (FirewallState, bool), subnets blockFamilies) (blockSnapshot, error) {
	return e.readMemberSnapshotLocked(loadState, subnets, nil, nil)
}

func (e *Engine) readMemberSnapshotLocked(loadState func() (FirewallState, bool), subnets blockFamilies, members []BlockMember, proof *blockRuleProof) (blockSnapshot, error) {
	if e.blockBatchStateErr != nil {
		return blockSnapshot{}, e.blockBatchStateErr
	}
	if e.setBlocked == nil || (e.liveBlockedDump == nil && e.conn == nil) {
		return blockSnapshot{}, errors.New("blocked sets unavailable")
	}
	prior, ok := loadState()
	if !ok {
		return blockSnapshot{}, fmt.Errorf("%w: firewall state unavailable", ErrBlockBatchState)
	}
	e.overlayUnverifiedBlockActionsLocked(&prior)
	var conn *nftables.Conn
	if e.liveBlockedDump == nil {
		var err error
		conn, err = newLifecycleConn(e)
		if err != nil {
			return blockSnapshot{}, err
		}
	}
	now := e.expiryNow()
	at := e.leaseAtLocked(now)
	// Expired rows still own kernel cleanup, notably untimed subnet elements.
	// Only the check view is pruned; intent and restore retain the full image.
	state := copyFirewallState(prior)
	// Recovery needs every action's row, including rows sharing an address.
	// Only the admission check view may merge those rows.
	normalizeFirewallStateIPs(&state)
	state.Blocked, _ = pruneBlocked(state.Blocked, at)
	state.Allowed, _ = pruneAllowed(state.Allowed, now)
	snap := blockSnapshot{at: at, prior: prior, state: state, blocked: map[string]BlockedEntry{}, allowed: map[string]bool{}, live: map[string]blockObservation{}}
	for _, row := range state.Blocked {
		snap.blocked[stateIPKey(row.IP)] = row
	}
	for _, row := range state.Allowed {
		snap.allowed[stateIPKey(row.IP)] = true
	}
	for _, row := range state.PortAllowed {
		snap.allowed[stateIPKey(row.IP)] = true
	}
	tempByIP := blockedStateTempByIP(snap.state)
	for _, set := range []*nftables.Set{e.setBlocked, e.setBlocked6} {
		if set == nil || (set == e.setBlocked6 && !e.cfg.IPv6) {
			continue
		}
		e.leaseNowLocked()
		before := e.lease.at
		elements, err := e.blockSnapshotElementsLocked(conn, set)
		e.leaseNowLocked()
		after := e.lease.at
		if err != nil {
			return blockSnapshot{}, fmt.Errorf("listing blocked set %s: %w", set.Name, err)
		}
		var valid []nftables.SetElement
		for _, el := range elements {
			if ip, ok := blockSetIP(set, el.Key); ok {
				snap.live[ip] = blockObservation{el: el, before: before, after: after, temporary: liveBlockTemporary(el, ip, tempByIP)}
				valid = append(valid, el)
			}
		}
		_, temp := countLiveBlockElements(valid, tempByIP)
		snap.temp += temp
	}
	// A prefix requires its dump. An address can use the same dump, but
	// a failed optional read must leave it eligible for its own block.
	var addresses blockFamilies
	if len(state.BlockedNet) != 0 {
		addresses = addressFamilies(members)
		addresses.v6 = addresses.v6 && e.cfg.IPv6
		if proof != nil {
			addresses = addresses.intersect(proof.subnets)
		}
	}
	reads := blockFamilies{v4: subnets.v4 || addresses.v4, v6: subnets.v6 || addresses.v6}
	required := e.subnetSets(subnets)
	for i, set := range e.subnetSets(reads) {
		if set == nil {
			continue
		}
		elements, err := e.blockSnapshotElementsLocked(conn, set)
		if err != nil {
			if required[i] != nil {
				return blockSnapshot{}, fmt.Errorf("listing subnet set %s: %w", set.Name, err)
			}
			continue
		}
		snap.nets = append(snap.nets, intervalRanges(elements)...)
		if i == 0 {
			snap.coverage.v4 = addresses.v4
		} else {
			snap.coverage.v6 = addresses.v6
		}
	}
	// A forecast has no prior rule proof. Check enforcement after the
	// dumps so a drop lost during a read cannot end an address pick.
	if proof == nil && snap.coverage != (blockFamilies{}) && len(snap.nets) != 0 {
		if rules, err := e.blockRuleHandlesLocked(netip.Prefix{}); err == nil {
			snap.coverage = snap.coverage.intersect(rules.subnets)
		} else {
			snap.coverage = blockFamilies{}
		}
	}
	now = e.expiryNow()
	snap.at = e.leaseAtLocked(now)
	snap.elapsed = e.lease.at
	snap.state.BlockedNet = slices.DeleteFunc(snap.state.BlockedNet, func(row SubnetEntry) bool {
		return !row.Unverified && row.expired(now, snap.at)
	})
	snap.state.Blocked, _ = pruneBlocked(snap.state.Blocked, snap.at)
	clear(snap.blocked)
	for _, row := range snap.state.Blocked {
		snap.blocked[stateIPKey(row.IP)] = row
	}
	return snap, nil
}

// Snapshot dumps use transient deadline sockets; the legacy connection
// may be lasting and has no bound on a reply.
func (e *Engine) blockSnapshotElementsLocked(conn *nftables.Conn, set *nftables.Set) ([]nftables.SetElement, error) {
	if e.liveBlockedDump != nil {
		return e.liveBlockedDump(set)
	}
	return conn.GetSetElements(set)
}

// verifiedRanges asks the verified-crawler callback outside the engine
// lock, as the automatic block path does.
func (e *Engine) verifiedRanges(members []BlockMember) []bool {
	out := make([]bool, len(members))
	for i, m := range members {
		if net.ParseIP(m.IP) != nil {
			out[i] = e.autoBlockVerifiedRange(m.IP)
		}
	}
	return out
}

func addressFamilies(members []BlockMember) blockFamilies {
	var families blockFamilies
	for _, m := range members {
		if addr, err := netip.ParseAddr(m.IP); err == nil {
			families.v4 = families.v4 || addr.Is4()
			families.v6 = families.v6 || addr.Is6()
		}
	}
	return families
}

// checkBlockMembersLocked answers every member against one snapshot. An
// invalid member is refused alone: it takes no slot and names nothing a
// later member could collide with. With evicts the temporary set's
// capacity applies: a member whose victim qualifies (evicts[i]) takes that
// victim's slot, any other a free one, or it is refused set_full. The
// complete result must fit the current limit even for a replacement. Without
// it capacity is left to the apply, since the ledger claims victims only
// when it reserves.
func (e *Engine) checkBlockMembersLocked(members []BlockMember, verified []bool, snap blockSnapshot, now time.Time, evicts []bool) []BlockRefusal {
	out := make([]BlockRefusal, len(members))
	seenIP, seenAction := map[string]bool{}, map[string]bool{}
	temp := snap.temp
	for i, m := range members {
		out[i] = e.blockRefusalLocked(m, verified[i], snap, now, seenIP, seenAction)
		if out[i] != "" {
			continue
		}
		switch {
		case m.Net.IsValid() || evicts == nil || (evicts[i] && (e.cfg.DenyTempIPLimit <= 0 || temp <= e.cfg.DenyTempIPLimit)):
		case e.cfg.DenyTempIPLimit > 0 && temp >= e.cfg.DenyTempIPLimit:
			out[i] = BlockRefusedFull
			continue
		default:
			temp++
		}
		seenIP[m.IP], seenAction[m.Action] = true, true
	}
	e.ageExistingLocked(members, out, snap)
	return out
}

// victimsLocked reports, per member, whether its victim is still the
// block the ledger claimed, so the batch may remove it: a
// well-formed action at an address no member targets, named by no
// earlier member, whose row there carries that action and expiry and
// whose timed element snap proves live at that canonical address, or an
// import whose row there still has that name and expiry. Retained rows
// there must agree; normalization alone cannot prove ownership.
func (e *Engine) victimsLocked(members []BlockMember, snap blockSnapshot) []bool {
	out := make([]bool, len(members))
	if e.blockActionsUnproven != nil {
		return out
	}
	imports := snap.importRows()
	conflicted := map[string]bool{}
	rows, _ := pruneBlocked(snap.prior.Blocked, snap.at)
	for _, row := range rows {
		key := stateIPKey(row.IP)
		selected := snap.blocked[key]
		if row.Unverified || row.ActionID != selected.ActionID || !row.ExpiresAt.Equal(selected.ExpiresAt) {
			conflicted[key] = true
		}
	}
	targets, taken := map[string]bool{}, map[string]bool{}
	for _, m := range members {
		targets[stateIPKey(m.IP)] = true
	}
	for i, m := range members {
		v := m.Victim
		if v.ExpiresAt.IsZero() {
			continue
		}
		key := stateIPKey(v.IP)
		var row BlockedEntry
		var held bool
		switch {
		case admissionAction(v.Action):
			row, held = snap.blocked[key]
			held = held && row.ActionID == v.Action
		case importName(v.Action):
			row, held = imports[key]
			held = held && blockEffectID(row) == v.Action
		}
		observed, live := snap.live[v.IP]
		if targets[key] || taken[key] || conflicted[key] || !held || !row.ExpiresAt.Equal(v.ExpiresAt) || !snap.proves(row, observed, live) {
			continue
		}
		out[i], taken[key] = true, true
	}
	return out
}

// importRows maps each canonical address to its candidate import row: a
// row a legacy automatic block stamped, with no action and no other
// retained row at the kernel address, including a zoned alias retirement
// would treat as the same address. Callers still prove its timed element,
// which also requires the row verified.
func (snap blockSnapshot) importRows() map[string]BlockedEntry {
	rows, _ := pruneBlocked(snap.prior.Blocked, snap.at)
	count := make(map[string]int, len(rows))
	for _, row := range rows {
		count[retirementIPKey(row.IP)]++
	}
	out := make(map[string]BlockedEntry)
	for _, row := range rows {
		key := stateIPKey(row.IP)
		if count[retirementIPKey(row.IP)] == 1 && row.Automatic && row.ActionID == "" {
			out[key] = row
		}
	}
	return out
}

// imports lists the import rows whose temporary element snap proves live,
// soonest expiry first, then name, at most MaxBlockImports.
func (snap blockSnapshot) imports(at, elapsed time.Time) []BlockImport {
	rows := snap.importRows()
	// Age proof without reclassifying occupants: an alias expiring during
	// member checks must not promote an unclaimed occupant into the list.
	snap.at, snap.elapsed = at, elapsed
	var out []BlockImport
	for key, row := range rows {
		observed, live := snap.live[key]
		if !live || !observed.temporary || !snap.proves(row, observed, live) {
			continue
		}
		out = append(out, BlockImport{ID: blockEffectID(row), IP: key, ExpiresAt: row.ExpiresAt})
	}
	slices.SortFunc(out, func(a, b BlockImport) int {
		if c := a.ExpiresAt.Compare(b.ExpiresAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out[:min(len(out), MaxBlockImports)]
}

// ageExistingLocked proves each existing effect again at a fresh lease
// reading: protection checks can wait for interface lookups after the set
// dumps, so every proof ages through all members before the caller can
// end a pick.
func (e *Engine) ageExistingLocked(members []BlockMember, out []BlockRefusal, snap blockSnapshot) {
	wall := e.expiryNow()
	snap.at = e.leaseAtLocked(wall)
	snap.elapsed = e.lease.at
	for i, refusal := range out {
		if refusal != BlockRefusedExisting {
			continue
		}
		m := members[i]
		if !m.Net.IsValid() {
			out[i] = snap.ageAddress(m)
			continue
		}
		// The range set has no timeout. The row answering a repeat can
		// end well before the fresh lease, even during the checks.
		if _, row := snap.subnetHolding(m); row.expired(wall, snap.at) {
			out[i] = BlockRefusedPending
		}
	}
}

// A subnet element has no kernel timeout, but its member can expire
// while another member is being checked or applied.
func (snap blockSnapshot) ageAddress(m BlockMember) BlockRefusal {
	if _, ranged := snap.coveringNet(m); ranged {
		if _, ok := blockTimeout(m.ExpiresAt, snap.at); !ok {
			return BlockRefusedExpired
		}
		return BlockRefusedExisting
	}
	row := snap.blocked[stateIPKey(m.IP)]
	observed, present := snap.live[m.IP]
	if !snap.proves(row, observed, present) {
		return BlockRefusedPending
	}
	return BlockRefusedExisting
}

func (e *Engine) blockRefusalLocked(m BlockMember, verified bool, snap blockSnapshot, now time.Time, seenIP, seenAction map[string]bool) BlockRefusal {
	canon, err := canonicalFirewallIP(m.IP)
	if m.Net.IsValid() {
		// A prefix member is masked, has no address and takes no victim's slot.
		canon, err = "", nil
		if m.IP != "" || m.Net != m.Net.Masked() || m.Net.Addr().Is4In6() || m.Victim != (BlockVictim{}) {
			err = errors.New("malformed prefix member")
		}
	}
	if err != nil || canon != m.IP || !validBlockAction(m.Action) || !validBlockReason(m.Reason) || m.ExpiresAt.IsZero() {
		return BlockRefusedInvalid
	}
	if left := m.ExpiresAt.Sub(now); !now.Add(left).Equal(m.ExpiresAt) || m.ExpiresAt.UTC().Year() < 0 || m.ExpiresAt.UTC().Year() > 9999 {
		return BlockRefusedInvalid
	}
	if _, ok := blockTimeout(m.ExpiresAt, now); !ok {
		return BlockRefusedExpired
	}
	if m.Net.IsValid() {
		return e.prefixRefusalLocked(m, snap, seenAction)
	}
	parsed := net.ParseIP(m.IP)
	if parsed.To4() == nil && (!e.cfg.IPv6 || e.setBlocked6 == nil) {
		return BlockRefusedUnsupported
	}
	if e.blockProtectionLocked(parsed, m.IP) != nil {
		return BlockRefusedProtected
	}
	key := stateIPKey(m.IP)
	if verified || snap.allowed[key] {
		return BlockRefusedAllowed
	}
	if seenIP[m.IP] || seenAction[m.Action] {
		return BlockRefusedDuplicate
	}
	if _, ranged := snap.coveringNet(m); ranged {
		return BlockRefusedExisting
	}
	el, live := snap.live[m.IP]
	row, held := snap.blocked[key]
	switch {
	case held && snap.proves(row, el, live) && covers(row, m):
		return BlockRefusedExisting
	case held || live:
		return BlockRefusedPending
	}
	return ""
}

// prefixRefusalLocked checks a range member past its shape and expiry. The
// subnet guard refuses a range covering an address the host must reach,
// as the protection check refuses such an address.
func (e *Engine) prefixRefusalLocked(m BlockMember, snap blockSnapshot, seenAction map[string]bool) BlockRefusal {
	if e.subnetSetFor(m.Net) == nil {
		return BlockRefusedUnsupported
	}
	_, network, _ := net.ParseCIDR(m.Net.String())
	if e.subnetSafetyGuardStateLocked(network, snap.state) != nil {
		return BlockRefusedProtected
	}
	if seenAction[m.Action] {
		return BlockRefusedDuplicate
	}
	refusal, _ := snap.subnetHolding(m)
	return refusal
}

// subnetSetFor is the subnet set that enforces p, nil when its family is
// not enabled.
func (e *Engine) subnetSetFor(p netip.Prefix) *nftables.Set {
	if p.Addr().Is4() {
		return e.setBlockedNet
	}
	if e.cfg.IPv6 {
		return e.setBlockedNet6
	}
	return nil
}

// subnetHolding finds the row that already holds a range member's prefix.
// An equal or covering verified row that lasts the member's lifetime,
// while the subnet sets hold the whole prefix, is its existing effect. An
// equal row that proves less holds the prefix pending, so a member never
// adds a second row for its prefix. The legacy writer can: it skips an
// unverified row and writes its own beside it. A covering row that proves
// less leaves room for the member's own.
func (snap blockSnapshot) subnetHolding(m BlockMember) (BlockRefusal, SubnetEntry) {
	var refusal BlockRefusal
	for _, row := range snap.state.BlockedNet {
		p, ok := subnetPrefix(row.CIDR)
		if !ok || p.Bits() > m.Net.Bits() || !p.Contains(m.Net.Addr()) {
			continue
		}
		if !row.Unverified && m.CoveredBy(row.ExpiresAt) && rangesCover(snap.nets, p) {
			return BlockRefusedExisting, row
		}
		if p == m.Net {
			refusal = BlockRefusedPending
		}
	}
	return refusal, SubnetEntry{}
}

// coveringNet is the subnet row that holds address member m's address for
// the member's lifetime, found as subnetHolding finds one for a range: m
// needs no element of its own.
func (snap blockSnapshot) coveringNet(m BlockMember) (SubnetEntry, bool) {
	addr, err := netip.ParseAddr(m.IP)
	if err != nil || (addr.Is4() && !snap.coverage.v4) || (addr.Is6() && !snap.coverage.v6) {
		return SubnetEntry{}, false
	}
	// Subnet sets are untimed. Both expiries come from saved intent,
	// so there is no kernel timeout rounding to allow for here.
	for _, row := range snap.state.BlockedNet {
		if row.Unverified || !row.ExpiresAt.IsZero() && row.ExpiresAt.Before(m.ExpiresAt) {
			continue
		}
		if p, ok := subnetPrefix(row.CIDR); ok && p.Contains(addr) && rangesCover(snap.nets, p) {
			return row, true
		}
	}
	return SubnetEntry{}, false
}

func (snap blockSnapshot) usesSubnet(members []BlockMember, refusals []BlockRefusal) bool {
	for i, r := range refusals {
		if r == BlockRefusedExisting && !members[i].Net.IsValid() {
			if _, covered := snap.coveringNet(members[i]); covered {
				return true
			}
		}
	}
	return false
}

// covers reports whether row lasts as long as member m needs (only
// the exact effect is already enforced). A shorter block holds the address
// until it ends.
func covers(row BlockedEntry, m BlockMember) bool { return m.CoveredBy(row.ExpiresAt) }

// CheckBlockBatch answers, before anything is reserved, which members of a
// batch can run: each is checked on its own against one snapshot of the
// saved rows and the kernel, and only the members that fail are refused.
// An error refuses the whole call: an empty or oversized batch, a prefix
// member with others, or no snapshot.
func (e *Engine) CheckBlockBatch(members []BlockMember) ([]BlockRefusal, error) {
	checks, err := e.CheckBlockBatchEffects(members)
	if err != nil {
		return nil, err
	}
	out := make([]BlockRefusal, len(checks))
	for i, c := range checks {
		out[i] = c.Refusal
	}
	return out, nil
}

// CheckBlockBatchEffects is CheckBlockBatch with the block that holds the
// address of each member refused as an existing effect.
func (e *Engine) CheckBlockBatchEffects(members []BlockMember) ([]BlockCheck, error) {
	if err := checkBlockBatchShape(members); err != nil {
		return nil, err
	}
	verified := e.verifiedRanges(members)
	e.mu.Lock()
	defer e.mu.Unlock()
	snap, err := e.blockBatchSnapshotLocked(members)
	if err != nil {
		return nil, err
	}
	refusals := e.checkBlockMembersLocked(members, verified, snap, snap.at, nil)
	if snap.usesSubnet(members, refusals) {
		if err = e.recheckBlockRulesLocked(snap, netip.Prefix{}); err != nil {
			return nil, err
		}
		e.ageExistingLocked(members, refusals, snap)
	}
	out := make([]BlockCheck, len(members))
	for i, refusal := range refusals {
		out[i] = BlockCheck{Refusal: refusal, Existing: snap.existing(members[i], refusal)}
	}
	return out, nil
}

// BlockAdmissionSnapshot answers an admission turn without changing
// anything: each member's local checks against one snapshot of the state
// file and the kernel, as a batch check makes them, and the temporary
// occupancy from the same snapshot. No member takes a slot and no repeat
// is a duplicate (BlockAdmission.ReadyCapacity checks the members the
// caller is ready to run). shadow names the targets a forecast holds, at
// most MaxShadowBlocks: canonical addresses and masked range prefixes;
// the answer counts those the sets already hold. An error refuses the
// whole call: too many members or targets, a malformed or repeated
// target, or no snapshot. Remote checks run outside the engine lock.
func (e *Engine) BlockAdmissionSnapshot(members []BlockMember, shadow []string) (BlockAdmission, error) {
	if len(members) > MaxBlockBatchMembers || len(shadow) > MaxShadowBlocks {
		return BlockAdmission{}, fmt.Errorf("an admission snapshot has at most %d members and %d forecast targets", MaxBlockBatchMembers, MaxShadowBlocks)
	}
	addresses := make(map[string]bool, len(shadow))
	ranges := make(map[netip.Prefix]string)
	for _, target := range shadow {
		if strings.Contains(target, "/") {
			p, err := netip.ParsePrefix(target)
			if err != nil || p != p.Masked() || p.String() != target || p.IsSingleIP() || p.Addr().Is4In6() || ranges[p] != "" {
				return BlockAdmission{}, errors.New("a forecast prefix is malformed or repeated")
			}
			ranges[p] = target
			continue
		}
		if canon, err := canonicalFirewallIP(target); err != nil || canon != target || addresses[target] {
			return BlockAdmission{}, errors.New("a forecast address is malformed or repeated")
		}
		addresses[target] = true
	}
	verified := e.verifiedRanges(members)
	e.mu.Lock()
	defer e.mu.Unlock()
	var families blockFamilies
	for _, m := range members {
		families.includePrefix(m.Net)
	}
	snap, err := e.readMemberSnapshotLocked(e.loadStateFileRawLocked, families, members, nil)
	if err != nil {
		return BlockAdmission{}, err
	}
	refusals := make([]BlockRefusal, len(members))
	for i, m := range members {
		// Without seen members nothing is a duplicate.
		refusals[i] = e.blockRefusalLocked(m, verified[i], snap, snap.at, nil, nil)
	}
	e.ageExistingLocked(members, refusals, snap)
	snap.elapsed = e.lease.at
	out := BlockAdmission{Answers: make([]BlockAnswer, len(members)), Temporary: snap.temp, Limit: e.cfg.DenyTempIPLimit, ShadowHeld: map[string]bool{}}
	for i, m := range members {
		out.Answers[i] = BlockAnswer{Action: m.Action, IP: m.IP, Net: m.Net, BlockCheck: BlockCheck{Refusal: refusals[i], Existing: snap.existing(m, refusals[i])}}
	}
	now := e.expiryNow()
	snap.occupants(&out, now, e.leaseAtLocked(now), ranges)
	out.Unproven = e.blockActionsUnproven != nil
	if !out.Unproven {
		// Import proof must age the row and the kernel sample to the same
		// instant, including time spent checking members and any wall step.
		at := e.leaseNowLocked()
		out.Imports = snap.imports(at, e.lease.at)
	}
	for ip := range addresses {
		if _, present := snap.live[ip]; present {
			out.ShadowHeld[ip] = true
		}
	}
	return out, nil
}

// occupants classes the snapshot's timed elements and timed subnet rows
// into out. Range ownership uses the same expiry check as its slot count.
func (snap blockSnapshot) occupants(out *BlockAdmission, wall, lease time.Time, ranges map[netip.Prefix]string) {
	owners := occupantOwners(snap.prior.Blocked, snap.at)
	for ip, observed := range snap.live {
		if !observed.temporary {
			continue
		}
		row, held := owners[stateIPKey(ip)]
		switch {
		case held && row.ActionID != "":
			out.Admission++
			if out.AdmissionIPs == nil {
				out.AdmissionIPs = make(map[string]string)
			}
			out.AdmissionIPs[ip] = row.ActionID
			continue
		case held && row.Automatic && !row.Unverified:
			out.Imported++
		default:
			out.Unclaimed++
		}
		if observed.el.Expires <= 0 {
			out.Drain = -time.Second
		} else if out.Drain >= 0 {
			// The sample can be as late as the end of its dump. Age that
			// upper bound through later dumps and member checks without
			// letting a wall-clock step change a kernel timeout.
			out.Drain = max(out.Drain, observed.el.Expires-snap.elapsed.Sub(observed.after))
		}
	}
	for _, row := range snap.state.BlockedNet {
		if row.expired(wall, lease) {
			continue
		}
		if len(ranges) > 0 {
			p, _ := subnetPrefix(row.CIDR)
			if key, wanted := ranges[p]; wanted {
				out.ShadowHeld[key] = true
			}
		}
		if row.ExpiresAt.IsZero() {
			continue
		}
		cost := admission.SetCost(admission.KindBlockSubnet)
		if row.ActionID != "" {
			out.Admission += cost
			continue
		}
		out.Unclaimed += cost
		if out.Drain >= 0 {
			out.Drain = max(out.Drain, row.ExpiresAt.Sub(wall))
		}
	}
}

// occupantOwners requires retained raw rows at an address to agree on ownership.
// Address normalization may select a longer-lived row for protection checks;
// that selection must not turn an unknown occupant into an automatic import.
func occupantOwners(rows []BlockedEntry, at time.Time) map[string]BlockedEntry {
	rows, _ = pruneBlocked(rows, at)
	owners := make(map[string]BlockedEntry, len(rows))
	for _, row := range rows {
		ip := stateIPKey(row.IP)
		if old, found := owners[ip]; found && (!old.ExpiresAt.After(at) || old.ActionID != row.ActionID || (row.ActionID == "" && (old.Automatic != row.Automatic || old.Unverified != row.Unverified))) {
			row = BlockedEntry{}
		}
		if !row.ExpiresAt.After(at) {
			row = BlockedEntry{}
		}
		owners[ip] = row
	}
	return owners
}

// existing names the block that holds m's address when m is refused as an
// existing effect.
func (snap blockSnapshot) existing(m BlockMember, refusal BlockRefusal) ExistingBlock {
	if refusal != BlockRefusedExisting {
		return ExistingBlock{}
	}
	if m.Net.IsValid() {
		_, row := snap.subnetHolding(m)
		return ExistingBlock{ID: subnetEffectID(row), ExpiresAt: row.ExpiresAt}
	}
	if row, ranged := snap.coveringNet(m); ranged {
		return ExistingBlock{ID: subnetEffectID(row), ExpiresAt: row.ExpiresAt}
	}
	row := snap.blocked[stateIPKey(m.IP)]
	return ExistingBlock{ID: blockEffectID(row), ExpiresAt: row.ExpiresAt}
}

// blockEffectID names the block row holds: the admission action that wrote
// it, or for an operator or earlier row a digest of its identity, which
// stays the same while the row does.
func blockEffectID(row BlockedEntry) string {
	if admissionAction(row.ActionID) {
		return row.ActionID
	}
	identity := strings.Join([]string{stateIPKey(row.IP), row.Source, row.BlockedAt.UTC().Format(time.RFC3339Nano), row.ExpiresAt.UTC().Format(time.RFC3339Nano)}, "\x00")
	sum := sha256.Sum256([]byte(identity))
	return "eff_" + hex.EncodeToString(sum[:16])
}

// subnetEffectID names the block a subnet row holds, as blockEffectID
// names an address row's.
func subnetEffectID(row SubnetEntry) string {
	return blockEffectID(BlockedEntry{IP: row.CIDR, Source: row.Source, BlockedAt: row.BlockedAt, ExpiresAt: row.ExpiresAt, ActionID: row.ActionID})
}

// admissionAction reports whether id has the form of an admission action
// ID: "act_" and 32 lowercase hex digits.
func admissionAction(id string) bool { return effectName(id, "act_") }

// importName reports whether id has the form of an import's name, the
// effect name of a stamped legacy row: "eff_" and 32 lowercase hex digits.
func importName(id string) bool { return effectName(id, "eff_") }

// effectName reports whether id is prefix and 32 lowercase hex digits.
func effectName(id, prefix string) bool {
	rest, ok := strings.CutPrefix(id, prefix)
	if !ok || len(rest) != 32 {
		return false
	}
	for _, c := range rest {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// kernelRejected follows error provenance: a definitive reply proves the
// atomic transaction failed even if later acknowledgements were lost.
// A local receive error only says the reply could not be read.
func kernelRejected(err error) bool {
	if timed, ok := err.(interface{ Timeout() bool }); ok && timed.Timeout() {
		return false
	}
	switch cause := err.(type) {
	case *netlink.OpError:
		if cause.Op == "receive" {
			errno, ok := cause.Err.(syscall.Errno)
			return ok && kernelRejected(errno)
		}
		return cause.Op == "send-messages" && kernelRejected(cause.Err)
	case syscall.Errno:
		switch cause {
		case syscall.EINTR, syscall.EAGAIN, syscall.ENOBUFS, syscall.ETIMEDOUT:
			return false
		}
		return cause != 0
	case interface{ Unwrap() []error }:
		for _, child := range cause.Unwrap() {
			if kernelRejected(child) {
				return true
			}
		}
	case interface{ Unwrap() error }:
		return kernelRejected(cause.Unwrap())
	}
	return false
}

// A lasting connection dials before returning, so dial and socket-option
// errors are known before any send. The deadline covers send and readback.
func newBlockBatchConn(e *Engine, extra ...nftables.ConnOption) (*nftables.Conn, error) {
	if e.conn == nil {
		return nil, errors.New("firewall batch transport unavailable")
	}
	opts := []nftables.ConnOption{
		nftables.AsLasting(),
		nftables.WithNetNSFd(e.conn.NetNS),
		nftables.WithTestDial(e.conn.TestDial),
		nftables.WithSockOptions(applyNFTSocketBuffer),
	}
	if e.conn.TestDial == nil {
		opts = append(opts, nftables.WithSockOptions(applyLifecycleSocketDeadline))
	}
	opts = append(opts, extra...)
	return nftables.New(opts...)
}

// readbackMatches bounds time left between the encoded timeout and that
// timeout minus elapsed send/readback time and slack. The timeout itself
// must match independently of elapsed time, allowing kernel tick truncation.
// An older element with a longer timeout can have the same time left.
func readbackMatches(el nftables.SetElement, encoded, window time.Duration) bool {
	if el.Expires <= 0 || el.Expires > encoded || encoded-el.Expires > window {
		return false
	}
	return el.Timeout > 0 && el.Timeout <= encoded && encoded-el.Timeout <= blockReadbackSlack && el.Expires <= el.Timeout
}

func (e *Engine) readbackLocked(conn *nftables.Conn, set *nftables.Set) ([]nftables.SetElement, error) {
	if e.liveBlockedDump != nil {
		return e.liveBlockedDump(set)
	}
	return conn.GetSetElements(set)
}

// ApplyBlockBatch runs the members of one batch: it checks them again
// against the current state and kernel, writes every remaining row (with
// its action ID) in one state write, and in one netlink transaction on a
// fresh connection with a deadline deletes each qualifying victim and adds
// the members' elements; then it reads the sets back. A member is applied
// only when the readback shows its element as encoded, and its victim is
// removed only when the readback of the victim's set shows it gone; a
// member whose removal is unproven is unknown. A victim's row stays until
// the owner retires it after the ledger records the outcome, so a restart
// before that restores it. A victim that could expire before the kernel
// runs the transaction is spared and its member alone fails set_full. A
// kernel rejection, including the ENOENT of a victim removed before the
// send, fails every member and restores the state; the owner retries with
// new charged attempts. Any other uncertainty leaves the members unknown, their rows
// marked unverified. An error means nothing was written or sent.
func (e *Engine) ApplyBlockBatch(members []BlockMember) ([]BlockResult, error) {
	if err := checkBlockBatchShape(members); err != nil {
		return nil, err
	}
	verified := e.verifiedRanges(members)
	e.mu.Lock()
	defer e.mu.Unlock()
	snap, err := e.blockBatchSnapshotLocked(members)
	if err != nil {
		return nil, err
	}
	if members[0].Net.IsValid() {
		return e.applyPrefixLocked(members[0], snap)
	}
	now := snap.at
	results := make([]BlockResult, len(members))
	defer func() {
		// Other members can spend a proved block's remaining lifetime.
		snap.at = e.leaseNowLocked()
		snap.elapsed = e.lease.at
		for i, result := range results {
			if result.Refusal != BlockRefusedExisting {
				continue
			}
			if refusal := snap.ageAddress(members[i]); refusal != BlockRefusedExisting {
				results[i].Refusal, results[i].Existing = refusal, ExistingBlock{}
			}
		}
	}()
	next := copyFirewallState(snap.prior)
	encoded := make(map[int]time.Duration)
	evicts := e.victimsLocked(members, snap)
	var run []int
	var elems4, elems6 []nftables.SetElement
	refusals := e.checkBlockMembersLocked(members, verified, snap, now, evicts)
	for i, refusal := range refusals {
		if refusal != "" {
			results[i] = BlockResult{Effect: BlockFailed, Refusal: refusal, Existing: snap.existing(members[i], refusal), Victim: spared(members[i])}
			continue
		}
		m := members[i]
		upsertBlockedEntryInState(&next, BlockedEntry{IP: m.IP, Reason: m.Reason, Source: SourceAutoResponse, BlockedAt: now, ExpiresAt: m.ExpiresAt.UTC(), ActionID: m.Action})
		run = append(run, i)
	}
	if len(run) != 0 || snap.usesSubnet(members, refusals) {
		if err = e.recheckBlockRulesLocked(snap, netip.Prefix{}); err != nil {
			return nil, err
		}
	}
	if len(run) == 0 {
		return results, nil
	}
	if persistErr := e.persistFirewallIntent(snap.prior, next); persistErr != nil {
		e.suppressFailedBlockActionsLocked(blockActions(members, run))
		e.blockBatchStateErr = errors.Join(ErrBlockBatchState, persistErr)
		for _, i := range run {
			results[i] = BlockResult{Effect: BlockFailed, Err: e.blockBatchStateErr, Victim: spared(members[i])}
		}
		return results, nil
	}

	conn, err := newBlockBatchConn(e)
	var dels4, dels6 []nftables.SetElement
	if err == nil {
		defer func() { _ = conn.CloseLasting() }()
		// State persistence can consume a member's remaining lifetime.
		// Refresh at one instant immediately before queueing the send.
		sendAt := e.leaseNowLocked()
		var ready []int
		for _, i := range run {
			m := members[i]
			timeout, ok := blockTimeout(m.ExpiresAt, sendAt)
			if !ok {
				results[i] = BlockResult{Effect: BlockFailed, Refusal: BlockRefusedExpired, Victim: spared(m)}
				e.suppressFailedBlockActionsLocked([]string{m.Action})
				removeBlockedIPFromState(&next, m.IP)
				continue
			}
			// A victim that could expire before the kernel runs the
			// transaction would reject it whole with ENOENT and fail every
			// member: its member fails alone and the victim is spared.
			if evicts[i] && !m.Victim.ExpiresAt.After(sendAt.Add(blockBatchMinLifetime)) {
				results[i] = BlockResult{Effect: BlockFailed, Refusal: BlockRefusedFull, Victim: VictimSpared}
				e.suppressFailedBlockActionsLocked([]string{m.Action})
				removeBlockedIPFromState(&next, m.IP)
				continue
			}
			encoded[i] = timeout
			parsed := net.ParseIP(m.IP)
			if ip4 := parsed.To4(); ip4 != nil {
				elems4 = append(elems4, nftables.SetElement{Key: ip4, Timeout: timeout})
			} else {
				elems6 = append(elems6, nftables.SetElement{Key: parsed.To16(), Timeout: timeout})
			}
			// The victim leaves in the same transaction as its member's add.
			if evicts[i] {
				victim := net.ParseIP(m.Victim.IP)
				if ip4 := victim.To4(); ip4 != nil {
					dels4 = append(dels4, nftables.SetElement{Key: ip4})
				} else {
					dels6 = append(dels6, nftables.SetElement{Key: victim.To16()})
				}
			}
			ready = append(ready, i)
		}
		run = ready
		if len(run) == 0 {
			return results, nil
		}
	}
	if err == nil && len(dels4) > 0 {
		err = conn.SetDeleteElements(e.setBlocked, dels4)
	}
	if err == nil && len(dels6) > 0 {
		err = conn.SetDeleteElements(e.setBlocked6, dels6)
	}
	if err == nil && len(elems4) > 0 {
		err = conn.SetAddElements(e.setBlocked, elems4)
	}
	if err == nil && len(elems6) > 0 {
		err = conn.SetAddElements(e.setBlocked6, elems6)
	}
	sent := err == nil
	start := time.Now()
	if sent {
		err = conn.Flush()
	}
	if err != nil && (!sent || kernelRejected(err)) {
		if restoreErr := e.saveState(&snap.prior); restoreErr != nil {
			e.suppressFailedBlockActionsLocked(blockActions(members, run))
			e.blockBatchStateErr = errors.Join(ErrBlockBatchState, restoreErr)
			err = errors.Join(err, fmt.Errorf("state restore failed: %w", e.blockBatchStateErr))
		} else if sent {
			err = errors.Join(ErrBlockBatchRejected, err)
		}
		for _, i := range run {
			results[i] = BlockResult{Effect: BlockFailed, Err: err, Victim: spared(members[i])}
		}
		return results, nil
	}

	var found map[string]nftables.SetElement
	var read blockFamilies
	if err == nil {
		found, read, err = e.readbackBatchLocked(conn, len(elems4)+len(dels4) > 0, len(elems6)+len(dels6) > 0)
	}
	window := time.Since(start) + blockReadbackSlack
	var unknown []int
	for _, i := range run {
		m := members[i]
		victim := VictimUnproven
		switch {
		case m.Victim == (BlockVictim{}):
			victim = ""
		case !evicts[i]:
			victim = VictimSpared
		case read.has(m.Victim.IP):
			if _, live := found[m.Victim.IP]; !live {
				victim = VictimRemoved
				e.legacyFileAuditLocked(nil, "evict_temp", m.Victim.IP, evictTempReason, SourceSystem, 0)
			}
		}
		// An unproven removal leaves the member unknown even when its add is
		// proven: the victim may still hold the slot.
		if el, ok := found[m.IP]; ok && readbackMatches(el, encoded[i], window) && victim != VictimUnproven {
			results[i] = BlockResult{Effect: BlockApplied, Victim: victim}
			e.legacyFileAuditLocked(nil, "block", m.IP, m.Reason, SourceAutoResponse, encoded[i])
			continue
		}
		results[i] = BlockResult{Effect: BlockUnknown, Err: err, Victim: victim}
		unknown = append(unknown, i)
	}
	if len(unknown) > 0 {
		if markErr := e.flagUnknownRowsLocked(members, unknown, next); markErr != nil {
			for _, i := range unknown {
				results[i].Err = errors.Join(results[i].Err, markErr)
			}
		}
	}
	return results, nil
}

// checkBlockBatchShape bounds a batch, and runs a prefix member alone:
// it rebuilds a whole subnet set, and ranges are rare.
func checkBlockBatchShape(members []BlockMember) error {
	if len(members) == 0 || len(members) > MaxBlockBatchMembers {
		return fmt.Errorf("a block batch has 1 to %d members", MaxBlockBatchMembers)
	}
	if len(members) > 1 && slices.ContainsFunc(members, func(m BlockMember) bool { return m.Net.IsValid() }) {
		return errors.New("a prefix member runs alone in its block batch")
	}
	return nil
}

// applyPrefixLocked runs a lone prefix member as ApplyBlockBatch runs an
// address: its row, with its action ID, goes to the database before
// the subnet sets are rebuilt with it in one transaction, and the member
// is applied only when reading its set back shows the whole prefix. A
// kernel rejection fails it and restores the state; any other
// uncertainty leaves it unknown and its row unverified.
func (e *Engine) applyPrefixLocked(m BlockMember, snap blockSnapshot) ([]BlockResult, error) {
	now := snap.at
	if refusal := e.checkBlockMembersLocked([]BlockMember{m}, []bool{false}, snap, now, nil)[0]; refusal != "" {
		return []BlockResult{{Effect: BlockFailed, Refusal: refusal, Existing: snap.existing(m, refusal)}}, nil
	}
	next := copyFirewallState(snap.prior)
	next.BlockedNet = append(next.BlockedNet, SubnetEntry{CIDR: m.Net.String(), Reason: m.Reason, Source: SourceAutoResponse, BlockedAt: now, ExpiresAt: m.ExpiresAt.UTC(), ActionID: m.Action, Unverified: true})
	if err := e.recheckBlockRulesLocked(snap, m.Net); err != nil {
		return nil, err
	}
	// These writes change subnet ownership only. Keep the raw address rows
	// intact, including distinct actions at the same address.
	write := func(state *FirewallState) error { return e.writeStateLocked(*state) }
	if err := e.persistStateIntent(&snap.prior, &next, write); err != nil {
		e.suppressFailedBlockActionsLocked([]string{m.Action})
		e.blockBatchStateErr = errors.Join(ErrBlockBatchState, err)
		return []BlockResult{{Effect: BlockFailed, Err: e.blockBatchStateErr}}, nil
	}
	intent := next
	next.BlockedNet = slices.Clone(intent.BlockedNet)
	row := &next.BlockedNet[len(next.BlockedNet)-1]
	// Only the proposed kernel image includes the pending row. Its saved
	// intent stays unverified until we can prove and persist the result.
	row.Unverified = false
	conn, err := newBlockBatchConn(e)
	if err == nil {
		defer func() { _ = conn.CloseLasting() }()
		wall := e.expiryNow()
		if _, live := blockTimeout(m.ExpiresAt, e.leaseAtLocked(wall)); !live {
			if err = e.writeStateLocked(snap.prior); err != nil {
				e.suppressFailedBlockActionsLocked([]string{m.Action})
				e.blockBatchStateErr = errors.Join(ErrBlockBatchState, err)
				return []BlockResult{{Effect: BlockFailed, Refusal: BlockRefusedExpired, Err: e.blockBatchStateErr}}, nil
			}
			return []BlockResult{{Effect: BlockFailed, Refusal: BlockRefusedExpired}}, nil
		}
		var families blockFamilies
		families.includePrefix(m.Net)
		err = e.queueBlockedSubnetSets(conn, next.BlockedNet, wall, families)
	}
	sent := err == nil
	if sent {
		err = conn.Flush()
	}
	if err != nil && (!sent || kernelRejected(err)) {
		if restoreErr := e.writeStateLocked(snap.prior); restoreErr != nil {
			e.suppressFailedBlockActionsLocked([]string{m.Action})
			e.blockBatchStateErr = errors.Join(ErrBlockBatchState, restoreErr)
			err = errors.Join(err, fmt.Errorf("state restore failed: %w", e.blockBatchStateErr))
		} else if sent {
			err = errors.Join(ErrBlockBatchRejected, err)
		}
		return []BlockResult{{Effect: BlockFailed, Err: err}}, nil
	}
	var elements []nftables.SetElement
	if err == nil {
		elements, err = e.readbackLocked(conn, e.subnetSetFor(m.Net))
	}
	if err == nil && rangesCover(intervalRanges(elements), m.Net) {
		if err = e.persistStateIntent(&intent, &next, write); err != nil {
			e.rememberUnverifiedBlockActionsLocked(intent)
			e.blockBatchStateErr = errors.Join(ErrBlockBatchState, err)
			return []BlockResult{{Effect: BlockUnknown, Err: e.blockBatchStateErr}}, nil
		}
		e.legacyFileAuditLocked(nil, "block_subnet", m.Net.String(), m.Reason, SourceAutoResponse, m.ExpiresAt.Sub(now))
		return []BlockResult{{Effect: BlockApplied}}, nil
	}
	return []BlockResult{{Effect: BlockUnknown, Err: err}}, nil
}

// spared is the victim effect of a member that never ran: none without a
// victim.
func spared(m BlockMember) BlockVictimEffect {
	if m.Victim == (BlockVictim{}) {
		return ""
	}
	return VictimSpared
}

// blockFamilies says which address families a readback read.
type blockFamilies struct {
	v4, v6 bool
}

func (f blockFamilies) intersect(other blockFamilies) blockFamilies {
	return blockFamilies{v4: f.v4 && other.v4, v6: f.v6 && other.v6}
}

func (f *blockFamilies) includePrefix(p netip.Prefix) {
	f.v4 = f.v4 || p.Addr().Is4()
	f.v6 = f.v6 || p.Addr().Is6()
}

func actionSubnetFamilies(actions []BlockAction) blockFamilies {
	var families blockFamilies
	for _, action := range actions {
		families.includePrefix(action.Net)
	}
	return families
}

// has reports whether ip's family is set.
func (f blockFamilies) has(ip string) bool {
	if net.ParseIP(ip).To4() != nil {
		return f.v4
	}
	return f.v6
}

// readbackBatchLocked reads the sets of the families asked for and merges
// their elements; read says which reads succeeded, and the error joins the
// failures.
func (e *Engine) readbackBatchLocked(conn *nftables.Conn, v4, v6 bool) (map[string]nftables.SetElement, blockFamilies, error) {
	found := map[string]nftables.SetElement{}
	var read blockFamilies
	var readErr error
	for _, r := range []struct {
		set  *nftables.Set
		used bool
		ok   *bool
	}{{e.setBlocked, v4, &read.v4}, {e.setBlocked6, v6, &read.v6}} {
		if !r.used {
			continue
		}
		elements, err := e.readbackLocked(conn, r.set)
		if err != nil {
			readErr = errors.Join(readErr, fmt.Errorf("reading back blocked set %s: %w", r.set.Name, err))
			continue
		}
		*r.ok = true
		for _, el := range elements {
			if ip, ok := blockSetIP(r.set, el.Key); ok {
				found[ip] = el
			}
		}
	}
	return found, read, readErr
}

// flagUnknownRowsLocked persists unknown marks; failed persistence keeps
// live suppression and exposes the shared state-integrity hold.
func (e *Engine) flagUnknownRowsLocked(members []BlockMember, unknown []int, next FirewallState) error {
	flag := make(map[string]bool, len(unknown))
	for _, i := range unknown {
		flag[members[i].Action] = true
	}
	for i, row := range next.Blocked {
		if flag[row.ActionID] {
			next.Blocked[i].Unverified = true
		}
	}
	e.rememberUnverifiedBlockActionsLocked(next)
	if err := e.saveState(&next); err != nil {
		e.blockBatchStateErr = errors.Join(ErrBlockBatchState, err)
		return e.blockBatchStateErr
	}
	return nil
}

func blockActions(members []BlockMember, indices []int) []string {
	out := make([]string, 0, len(indices))
	for _, i := range indices {
		out = append(out, members[i].Action)
	}
	return out
}

// A mapped key in an IPv6 set cannot enforce an IPv4 packet.
func blockSetIP(set *nftables.Set, key []byte) (string, bool) {
	if len(key) != int(set.KeyType.Bytes) || (len(key) == net.IPv6len && net.IP(key).To4() != nil) {
		return "", false
	}
	return setElementIPString(key)
}

// ProbeBlockState proves the current snapshot without sending an action.
func (e *Engine) ProbeBlockState() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, err := e.blockBatchSnapshotLocked(nil)
	return err
}
