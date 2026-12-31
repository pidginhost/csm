//go:build !linux

package firewall

import (
	"context"
	"net"
	"time"
)

// Engine stub for non-Linux platforms.
type Engine struct{}

type BlockedEntry struct {
	IP         string    `json:"ip"`
	Reason     string    `json:"reason"`
	Source     string    `json:"source,omitempty"`
	BlockedAt  time.Time `json:"blocked_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	ActionID   string    `json:"action_id,omitempty"`
	Unverified bool      `json:"unverified,omitempty"`
	Automatic  bool      `json:"automatic,omitempty"`
	LoginSpray bool      `json:"login_spray,omitempty"`
	// Held is set on a row written while the clock was held, until the
	// release moves its times. Older builds ignore it.
	Held HeldStamp `json:"held,omitzero"`
}

type AllowedEntry struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	Source    string    `json:"source,omitempty"`
	Port      int       `json:"port,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

type SubnetEntry struct {
	CIDR       string    `json:"cidr"`
	Reason     string    `json:"reason"`
	Source     string    `json:"source,omitempty"`
	BlockedAt  time.Time `json:"blocked_at"`
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
	Automatic  bool      `json:"automatic,omitempty"`
	ActionID   string    `json:"action_id,omitempty"`
	Unverified bool      `json:"unverified,omitempty"`
	// Held is set on a row written while the clock was held, until the
	// release moves its times. Older builds ignore it.
	Held HeldStamp `json:"held,omitzero"`
}

type PortAllowEntry struct {
	IP     string `json:"ip"`
	Port   int    `json:"port"`
	Proto  string `json:"proto"`
	Reason string `json:"reason"`
	Source string `json:"source,omitempty"`
}

type FirewallState struct {
	Blocked     []BlockedEntry   `json:"blocked"`
	BlockedNet  []SubnetEntry    `json:"blocked_nets"`
	Allowed     []AllowedEntry   `json:"allowed"`
	PortAllowed []PortAllowEntry `json:"port_allowed"`
}

// TablePresent reports false: only Linux has nftables.
func TablePresent() (bool, error) { return false, nil }

func TablesPossible() (bool, error) { return false, nil }

func NewEngine(_ *FirewallConfig, _ string, _ StateStore) (*Engine, error) {
	return nil, ErrUnsupportedPlatform
}

// Mutating methods fail loudly (ErrUnsupportedPlatform) so a caller can
// never record a phantom block; read-only methods stay inert so status
// paths degrade gracefully.

func (e *Engine) Apply() error                                      { return ErrUnsupportedPlatform }
func (e *Engine) BlockIP(_ string, _ string, _ time.Duration) error { return ErrUnsupportedPlatform }
func (e *Engine) BlockedCount() int                                 { return 0 }
func (e *Engine) RuleCounts() RuleCounts                            { return RuleCounts{} }
func (e *Engine) LockedLocalPorts() []int                           { return nil }
func (e *Engine) UpdateInfraResolved(_ string, _ []string)          {}
func (e *Engine) DropInfraResolved(_ string)                        {}
func (e *Engine) BlockProtected(_ string) bool                      { return false }
func (e *Engine) AutoBlockSoftAllowed(_ string) bool                { return false }
func (e *Engine) ReportProtection(_ net.IP) (protected, known bool) { return false, false }
func (e *Engine) BlockIPOutcome(_ string, _ string, _ time.Duration) (BlockOutcome, error) {
	return BlockOutcomeNoop, ErrUnsupportedPlatform
}
func (e *Engine) BlockIPRequest(_ ActionRequest) (BlockOutcome, error) {
	return BlockOutcomeNoop, ErrUnsupportedPlatform
}
func (e *Engine) BlockIPForce(_, _, _ string, _ time.Duration) error {
	return ErrUnsupportedPlatform
}
func (e *Engine) BlockIPForcePreserveLifetime(_, _, _ string, _ time.Duration) error {
	return ErrUnsupportedPlatform
}
func (e *Engine) BlockIPForUndo(_ string, _ string, _ time.Duration) (*BlockedEntry, *BlockedEntry, error) {
	return nil, nil, ErrUnsupportedPlatform
}
func (e *Engine) UnblockIPForUndo(_ string) (*BlockedEntry, error) {
	return nil, ErrUnsupportedPlatform
}
func (e *Engine) RestoreBlockIfUnchanged(_ string, _, _ *BlockedEntry) error {
	return ErrUnsupportedPlatform
}
func (e *Engine) RestoreAllowIfUnchanged(_, _ string, _ []AllowedEntry, _ *AllowedEntry) error {
	return ErrUnsupportedPlatform
}
func (e *Engine) LiftBlockIfUnchanged(_ BlockedEntry, _ string) error {
	return ErrUnsupportedPlatform
}
func (e *Engine) LiftBlockActions(_ []BlockAction, _ string) ([]bool, error) {
	return nil, ErrUnsupportedPlatform
}
func (e *Engine) PromoteToPermanentBlock(_ string, _ string) error {
	return ErrUnsupportedPlatform
}
func (e *Engine) LengthenBlockWithFindingID(_, _, _ string, _ time.Duration) (BlockOutcome, error) {
	return BlockOutcomeNoop, ErrUnsupportedPlatform
}
func (e *Engine) SetDryRunRecorder(_ func(string, string, time.Duration)) {}
func (e *Engine) SetDryRunEnabledFunc(_ func() bool)                      {}
func (e *Engine) SetVerdictAsker(_ func(context.Context, string, string) (string, string, string, error)) {
}
func (e *Engine) SetShutdownContext(_ context.Context)                {}
func (e *Engine) SetSoftAllowChecker(_ func(string) bool)             {}
func (e *Engine) SetOperatorReleaseHook(_ func(string, ReleaseKind))  {}
func (e *Engine) UnblockIP(_ string) error                            { return ErrUnsupportedPlatform }
func (e *Engine) UnbanIP(_ string) error                              { return ErrUnsupportedPlatform }
func (e *Engine) IsBlocked(_ string) bool                             { return false }
func (e *Engine) AttachJournal(_ Journal)                             {}
func (e *Engine) JournalError() error                                 { return nil }
func (e *Engine) CompareOpenActions(bool) (*JournalSettlement, error) { return nil, nil }
func (e *Engine) FinishOpenActions(_ *JournalSettlement) error        { return nil }
func (e *Engine) UndoJournaled(string) (JournalRecord, error) {
	return JournalRecord{}, ErrUnsupportedPlatform
}
func (e *Engine) SettleOpenActions() error                    { return nil }
func (e *Engine) SetBlockActionsUnproven(_ error)             {}
func (e *Engine) BlockActionsUnproven() error                 { return nil }
func (e *Engine) HoldBlockBatches(_ bool)                     {}
func (e *Engine) BlockActionIDsForStartup() ([]string, error) { return nil, ErrUnsupportedPlatform }
func (e *Engine) MarkBlockActionsUnverified(_ []string) (int, error) {
	return 0, ErrUnsupportedPlatform
}
func (e *Engine) CheckBlockBatch(_ []BlockMember) ([]BlockRefusal, error) {
	return nil, ErrUnsupportedPlatform
}
func (e *Engine) CheckBlockBatchEffects(_ []BlockMember) ([]BlockCheck, error) {
	return nil, ErrUnsupportedPlatform
}
func (e *Engine) RemoveBlockActionRows(_ []string, _ ...string) (int, error) {
	return 0, ErrUnsupportedPlatform
}
func (e *Engine) RetireBlockActions(_ []BlockAction) ([]bool, error) {
	return nil, ErrUnsupportedPlatform
}
func (e *Engine) HeldBlockActions(_ []BlockAction) ([]bool, error) {
	return nil, ErrUnsupportedPlatform
}
func (e *Engine) ApplyBlockBatch(_ []BlockMember) ([]BlockResult, error) {
	return nil, ErrUnsupportedPlatform
}
func (e *Engine) BlockAdmissionSnapshot(_ []BlockMember, _ []string) (BlockAdmission, error) {
	return BlockAdmission{}, ErrUnsupportedPlatform
}
func (e *Engine) IsAllowed(_ string) bool              { return false }
func (e *Engine) IsBlockedLive(_ string) (bool, error) { return false, ErrUnsupportedPlatform }
func (e *Engine) LiveBlockedSet() (LiveBlockedSnapshot, error) {
	return LiveBlockedSnapshot{}, ErrUnsupportedPlatform
}

func (e *Engine) BlockedEntries() ([]BlockedEntry, error) {
	return nil, ErrUnsupportedPlatform
}
func (e *Engine) AllowIP(_, _, _ string) error { return ErrUnsupportedPlatform }
func (e *Engine) RemoveAllowIP(_ string) error { return ErrUnsupportedPlatform }
func (e *Engine) RemoveAllowIPBySource(_ string, _ string) error {
	return ErrUnsupportedPlatform
}
func (e *Engine) BlockSubnet(_ string, _ string, _ time.Duration) error {
	return ErrUnsupportedPlatform
}
func (e *Engine) BlockSubnetRequest(_ ActionRequest) error {
	return ErrUnsupportedPlatform
}
func (e *Engine) ValidateSubnetBlock(_ string) error            { return ErrUnsupportedPlatform }
func (e *Engine) IsSubnetBlocked(_ string) bool                 { return false }
func (e *Engine) BlockedSubnetCovering(_ string) (string, bool) { return "", false }

// SetConfig and Config mirror the Linux engine so re-apply wiring compiles
// everywhere; the stub applies nothing.
func (e *Engine) SetConfig(_ *FirewallConfig)                  {}
func (e *Engine) Config() *FirewallConfig                      { return nil }
func (e *Engine) UnblockSubnet(_ string) error                 { return ErrUnsupportedPlatform }
func (e *Engine) UnblockSubnetIfUnchanged(_ SubnetEntry) error { return ErrUnsupportedPlatform }
func (e *Engine) TempAllowIP(_, _, _ string, _ time.Duration) error {
	return ErrUnsupportedPlatform
}
func (e *Engine) AllowIPPort(_ string, _ int, _, _, _ string) error {
	return ErrUnsupportedPlatform
}
func (e *Engine) RemoveAllowIPPort(_ string, _ int, _ string) error {
	return ErrUnsupportedPlatform
}
func (e *Engine) CleanExpiredAllows() int        { return 0 }
func (e *Engine) CleanExpiredSubnets() int       { return 0 }
func (e *Engine) FlushBlocked() error            { return ErrUnsupportedPlatform }
func (e *Engine) RetimeBlocks() error            { return ErrUnsupportedPlatform }
func (e *Engine) BlockedSubnets() []SubnetEntry  { return nil }
func (e *Engine) Status() map[string]interface{} { return nil }

func (e *Engine) UpdateCloudflareSet(_, _ []string) error { return ErrUnsupportedPlatform }
func (e *Engine) SetCloudflareRanges(_, _ []string)       {}
func (e *Engine) CloudflareIPs() ([]string, []string)     { return nil, nil }
func (e *Engine) CloudflareCovers(_ string) bool          { return false }
func (e *Engine) SetDOSExemptProviderNets(_ []*net.IPNet) {}
func (e *Engine) RefreshDOSExemptSets(_ []*net.IPNet) error {
	return ErrUnsupportedPlatform
}

func (e *Engine) RefreshCountrySets() error        { return ErrUnsupportedPlatform }
func (e *Engine) RefreshChangedCountrySets() error { return ErrUnsupportedPlatform }

func (e *Engine) ProbeBlockState() error { return ErrUnsupportedPlatform }

func (e *Engine) ResyncBlockGate() error            { return nil }
func (e *Engine) AppliedRuleset() string            { return "" }
func (e *Engine) CaptureRuleset(func() error) error { return ErrUnsupportedPlatform }
func (e *Engine) RestoreRuleset(_ string, _ func() error) (error, error) {
	return ErrUnsupportedPlatform, nil
}

func (e *Engine) SetLeaseFloor(_ time.Time) {}

func (e *Engine) LeaseNow() time.Time { return time.Now() }

func (e *Engine) HoldClock(_ time.Time) {}
func (e *Engine) ClockHeld() bool       { return false }
func (e *Engine) ReleaseClock() error   { return nil }
func (e *Engine) SettleHeldRows() error { return nil }

func (e *Engine) SetBootClock(_ func() (string, time.Duration, error)) {}

func (e *Engine) LockedLocalPortUIDs() map[int][]uint32 { return nil }

func (e *Engine) SMTPRestriction() *SMTPRestriction { return nil }
