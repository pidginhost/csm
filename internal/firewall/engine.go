//go:build linux

package firewall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/atomicio"
)

// Engine manages the nftables firewall ruleset.
// Manages the nftables ruleset via netlink.
type Engine struct {
	lifecycle              *Lifecycle
	journal                Journal
	journalOn              bool               // AttachJournal was called, even with nil
	journalErr             error              // last write or audit failure
	journalReadErr         error              // a successful read cannot prove writes are back
	openActions            bool               // some action may have no outcome yet
	settlement             *JournalSettlement // after startup, verdicts still to be saved
	applying               *journalAction     // the ruleset change in progress
	unverifiedBlockActions map[string]bool
	failedBlockActions     map[string]bool
	blockActionsUnproven   error
	blockBatchStateErr     error
	blockBatchesHeld       bool
	blockRemovalPending    bool
	stateRevision          uint64
	stateReadErr           error
	stateSetAside          string
	stateAsideErr          error
	renameStateAside       func(string, string) error
	syncStateAside         func(string) error
	mu                     sync.Mutex
	conn                   *nftables.Conn
	// listTables, when set, replaces conn.ListTables (tests inject a
	// failing listing).
	listTables func() ([]*nftables.Table, error)
	cfg        *FirewallConfig

	// Captured only after our own successful ruleset transaction. Config-file
	// hashes cannot authenticate the rules currently installed in the kernel.
	appliedRuleset   string
	lockedLocalPorts []int
	lockedLocalUIDs  map[int][]uint32
	pendingLocalUIDs map[int][]uint32
	readRuleset      func() (string, error)

	// dryRunRecorder is called by BlockIP when auto_response.dry_run is
	// active. Set by SetDryRunRecorder after construction so the firewall
	// package does not import internal/store (which would be a cycle).
	dryRunRecorder func(ip, reason string, timeout time.Duration)
	// dryRunEnabled reports whether auto_response.dry_run is active.
	// Set by the daemon so this package does not import internal/config.
	dryRunEnabled func() bool
	// verdictAsker, when set, is consulted after local block validation and
	// before the dry-run gate. The callback returns (verdict, tenantID, note,
	// error). Verdict "allow" short-circuits the block; "block" or empty
	// proceeds with the default flow.
	// Errors are fail-open: the daemon proceeds with the default block and
	// logs the failure. Daemon owns the underlying verdict.Client; this
	// package stays free of the internal/verdict import.
	verdictAsker func(ctx context.Context, ip, reason string) (verdict, tenantID, note string, err error)

	// softAllowFn, when set, reports whether an IP belongs to a verified-bot
	// range (built-in/auto-updated crawler snapshots plus operator
	// reputation.verified_bots IP-range entries). The auto-block path consults
	// it so a published crawler the auto-blocker would otherwise re-add to
	// blocked_ips is left out. Operator `firewall deny` (BlockIPForce) bypasses
	// this gate. Set by the daemon so this package does not import
	// internal/threatintel.
	softAllowFn func(ip string) bool

	// operatorReleaseFn, when set, is told of each successful release of an
	// address (unblock, unban, allow, temporary allow, undo) and of a flush
	// ("", every address), with its kind, so the daemon can drop that
	// address's mail spray history. Set by the daemon so this package does
	// not import it.
	operatorReleaseFn func(ip string, kind ReleaseKind)

	// shutdownCtx, when set, scopes the lifetime of any in-flight verdict
	// callback to daemon shutdown. Without it, BlockIPOutcome used
	// context.Background() and a wedged panel callback kept the
	// auto-block caller waiting for the full http.Client.Timeout during
	// graceful restart. Nil falls back to context.Background() so unit
	// tests that build the Engine literal without a daemon keep working.
	shutdownCtx context.Context

	table    *nftables.Table
	chainIn  *nftables.Chain
	chainOut *nftables.Chain
	// chainPre and chainGate are the block gate's chains; both nil when the
	// last successful apply did not build the gate.
	chainPre  *nftables.Chain
	chainGate *nftables.Chain

	setBlocked    *nftables.Set
	setBlockedNet *nftables.Set
	setAllowed    *nftables.Set
	setInfra      *nftables.Set
	setCountry    *nftables.Set
	countryFiles  map[string]bool
	countryLoaded [sha256.Size]byte // digest of the lists known to be fully loaded

	// Cloudflare IP whitelist sets (interval for CIDR matching)
	setCFWhitelist  *nftables.Set // IPv4
	setCFWhitelist6 *nftables.Set // IPv6

	// cloudflare4 and cloudflare6 are the ranges createSets puts back when
	// Apply rebuilds the table. Guarded by mu.
	cloudflare4, cloudflare6 []string

	// DoS-exempt ranges (interval sets for CIDR matching).
	// Sources in these sets bypass per-IP rate-limit / conn-limit / port-flood
	// rules. setDOSExempt6 is nil when IPv6 is disabled.
	setDOSExempt  *nftables.Set
	setDOSExempt6 *nftables.Set

	// dosExemptProviderNets holds the mail-provider overlay pushed by the
	// daemon. Written by SetDOSExemptProviderNets and RefreshDOSExemptSets;
	// read by createSets() and RefreshDOSExemptSets. Always guarded by mu.
	dosExemptProviderNets []*net.IPNet

	// IPv6 sets (nil if IPv6 disabled)
	setBlocked6    *nftables.Set
	setBlockedNet6 *nftables.Set
	setAllowed6    *nftables.Set
	setInfra6      *nftables.Set
	setCountry6    *nftables.Set

	// Meters for per-IP rate limiting
	meterSYN     *nftables.Set
	meterConn    *nftables.Set
	meterUDP     *nftables.Set
	meterConnlim *nftables.Set
	// IPv6 siblings of the rate meters (keyed on the /64 prefix). There is
	// deliberately no v6 connlimit: per-source ct count uses nf_conncount,
	// whose GC has a kernel use-after-free on the el8 kernel, so concurrent
	// connection limiting stays IPv4-only.
	meterSYN6       *nftables.Set
	meterConn6      *nftables.Set
	meterUDP6       *nftables.Set
	meterPortFlood4 map[string]*nftables.Set
	meterPortFlood6 map[string]*nftables.Set

	statePath string

	// Cached parsed firewall state. Population is lazy: the first call
	// to loadStateFile under e.mu reads + parses state.json once, then
	// subsequent calls return a deep copy from the in-memory cache as
	// long as the on-disk metadata key is unchanged.
	//
	// Caching avoids repeated disk reads and linear scans on frequent
	// block and allow checks.
	//
	// All four fields are written only while e.mu is held. The index
	// maps are rebuilt every time stateCache is repopulated so
	// O(1) lookups stay coherent with the cached slices. blockedIPIndex
	// stores the slice position for each canonical IP.
	stateCache       *FirewallState
	stateCacheKey    stateFileCacheKey
	blockedIPIndex   map[string]int
	allowedIPIndex   map[string]struct{}
	portAllowedIndex map[string]struct{}
	blockedCIDRIndex map[string]time.Time

	// expiryDue is the earliest moment an entry of stateCache can expire.
	// Lookups skip the expiry scan until then: the netblock and auto-block
	// passes check thousands of addresses per cycle, and scanning thousands
	// of cached entries on every check made each pass quadratic.
	// expiryClock, when non-nil, replaces time.Now for cache expiry so
	// tests can pin expiry boundaries. expiryScans counts full scans.
	expiryDue   expiryDeadline
	expiryClock func() time.Time
	expiryScans uint64

	// expiredRows holds the allow and range rows expiry dropped from
	// stateCache. Their kernel elements have no timeout, so saveState keeps
	// the rows on disk until cleanup has removed the elements.
	expiredRows FirewallState

	// lease is the last reading of the clock that turns absolute expiries
	// into kernel timeouts (lease_clock_linux.go). leaseClock, when
	// non-nil, samples the wall and elapsed clocks so tests can step one
	// without the other.
	lease      leaseReading
	leaseClock func() (wall, elapsed time.Time)
	// held, when set, is the time the clock was held at and the elapsed
	// sample of that moment (HoldClock).
	held leaseReading
	// retimeDue is set when a release left the blocked sets to be retimed.
	retimeDue bool
	// Undo snapshots taken during a hold need the same adjustments as the
	// saved rows. A lease floor can make the two adjustments differ.
	addressJump, rangeJump time.Duration
	// leaseLeadReported is set once a lead over the wall clock is logged.
	leaseLeadReported bool
	// bootClock reads the boot ID and the time since boot for the lease
	// checkpoint (lease_checkpoint_linux.go); leaseResumed is set once the
	// first Apply has read it.
	bootClock    func() (bootID string, sinceBoot time.Duration, err error)
	leaseResumed bool

	liveBlockLookup func(set *nftables.Set, key []byte) (bool, error)

	// liveBlockedDump, when non-nil, replaces the netlink dump of one
	// blocked set. Tests inject it to avoid a real nft connection.
	liveBlockedDump func(set *nftables.Set) ([]nftables.SetElement, error)
	// blockRuleDump, when non-nil, replaces the netlink dump of the input
	// chain's rules that block batches check.
	blockRuleDump func() ([]*nftables.Rule, error)
	// gateRuleDump, when non-nil, replaces the netlink dump of one block
	// gate chain's rules.
	gateRuleDump func(chain string) ([]*nftables.Rule, error)

	// liveBlockCounts, when non-nil, returns the live (perm, temp)
	// element counts across blocked v4 + v6 sets. Tests inject this
	// to avoid spinning up a real nft connection. Nil falls back to
	// GetSetElements queries.
	liveBlockCounts func() (perm, temp int, err error)

	// infraResolved maps a hostname declared under cfg.InfraIPs to its
	// last successfully-resolved set of IPs. blockIPTarget refuses to
	// block any of these so a transient DNS pause cannot let an
	// attacker block CSM's own panel hostname into a lockout. Mutated
	// under e.mu by UpdateInfraResolved / DropInfraResolved from the
	// DynDNS resolver.
	infraResolved map[string]map[string]struct{}

	// localAddrs caches the host's own non-loopback interface addresses.
	// The block guard refuses to block any of these regardless of
	// cfg.InfraIPs so a misconfigured config or a stray scan that loops
	// back to the daemon cannot brick the host. Refreshed lazily under
	// e.mu when localAddrsExpiresAt has elapsed.
	localAddrs          map[string]struct{}
	localAddrsExpiresAt time.Time
	// localAddrsLookup, when non-nil, replaces net.InterfaceAddrs() for
	// tests. Returning an error leaves the cache untouched.
	localAddrsLookup func() ([]string, error)
}

type stateFileCacheKey struct {
	modTime    time.Time
	changeTime time.Time
	size       int64
	dev        uint64
	ino        uint64
	savedRows  int // before address deduplication and expiry
}

func (s FirewallState) rowCount() int {
	return len(s.Blocked) + len(s.BlockedNet) + len(s.Allowed) + len(s.PortAllowed)
}

func stateFileCacheKeyFromInfo(info os.FileInfo) stateFileCacheKey {
	key := stateFileCacheKey{
		modTime: info.ModTime(),
		size:    info.Size(),
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		key.changeTime = time.Unix(stat.Ctim.Sec, stat.Ctim.Nsec)
		key.dev = uint64(stat.Dev)
		key.ino = uint64(stat.Ino)
	}
	return key
}

func (k stateFileCacheKey) matches(info os.FileInfo) bool {
	other := stateFileCacheKeyFromInfo(info)
	return k.size == other.size &&
		k.dev == other.dev &&
		k.ino == other.ino &&
		k.modTime.Equal(other.modTime) &&
		k.changeTime.Equal(other.changeTime)
}

// BlockedEntry represents a blocked IP with metadata.
type BlockedEntry struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	Source    string    `json:"source,omitempty"`
	BlockedAt time.Time `json:"blocked_at"`
	ExpiresAt time.Time `json:"expires_at"` // zero = permanent
	// ActionID names the admission attempt that wrote the row; empty for
	// every other block. Older builds ignore it.
	ActionID string `json:"action_id,omitempty"`
	// Unverified marks a row whose kernel element is unproven: the attempt
	// ended unknown or has not been settled. It is not reported as a block
	// and not restored into the kernel.
	Unverified bool `json:"unverified,omitempty"`
	// Automatic marks a timed row a legacy automatic block wrote: explicit
	// provenance, where Source is read from the reason text.
	// Admission rows carry ActionID instead. Older builds ignore it.
	Automatic bool `json:"automatic,omitempty"`
	// LoginSpray marks an automatic row a mail spray block wrote. These rows
	// are evicted first at the temporary cap. Older builds ignore it.
	LoginSpray bool `json:"login_spray,omitempty"`
	// Held is set on a row written while the clock was held, until the
	// release moves its times. Older builds ignore it.
	Held HeldStamp `json:"held,omitzero"`
}

// AllowedEntry represents an allowed IP with metadata.
type AllowedEntry struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	Source    string    `json:"source,omitempty"`
	Port      int       `json:"port,omitempty"`       // 0 = all ports
	ExpiresAt time.Time `json:"expires_at,omitempty"` // zero = permanent
}

// SubnetEntry represents a blocked CIDR range.
type SubnetEntry struct {
	CIDR      string    `json:"cidr"`
	Reason    string    `json:"reason"`
	Source    string    `json:"source,omitempty"`
	BlockedAt time.Time `json:"blocked_at"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	// Automatic records request intent; older Source values came from reason text.
	Automatic bool `json:"automatic,omitempty"`
	// ActionID names the admission attempt that wrote the row; empty for
	// every other subnet block. Older builds drop it.
	ActionID string `json:"action_id,omitempty"`
	// Unverified marks a row whose kernel effect is unproven. It is not
	// restored into the kernel.
	Unverified bool `json:"unverified,omitempty"`
	// Held is set on a row written while the clock was held, until the
	// release moves its times. Older builds ignore it.
	Held HeldStamp `json:"held,omitzero"`
}

// PortAllowEntry represents a port-specific IP allow (e.g. tcp|in|d=PORT|s=IP).
type PortAllowEntry struct {
	IP     string `json:"ip"`
	Port   int    `json:"port"`
	Proto  string `json:"proto"` // "tcp" or "udp"
	Reason string `json:"reason"`
	Source string `json:"source,omitempty"`
}

// FirewallState is persisted to disk for restore on restart.
type FirewallState struct {
	Blocked     []BlockedEntry   `json:"blocked"`
	BlockedNet  []SubnetEntry    `json:"blocked_nets"`
	Allowed     []AllowedEntry   `json:"allowed"`
	PortAllowed []PortAllowEntry `json:"port_allowed"`
}

// portU16 converts an operator-configured int port to the uint16 nftables
// expects. Returns 0 for out-of-range values; 0 is an unroutable TCP/UDP port
// so a misconfigured rule fails closed (no traffic matches) rather than
// wrapping silently to a valid-but-wrong port.
func portU16(p int) uint16 {
	if p < 0 || p > 65535 {
		return 0
	}
	// #nosec G115 -- bounded above.
	return uint16(p)
}

// nftSocketBufferBytes is the netlink socket read/write buffer CSM requests for
// its nftables connections. The default OS netlink buffer
// (net.core.rmem_default, typically ~208 KiB) cannot hold the kernel ack stream
// for a full ruleset Apply on a host with a large blocklist; the apply then
// fails with ENOBUFS ("netlink receive: recvmsg: no buffer space available")
// and the firewall is left unmanaged. SetReadBuffer uses SO_RCVBUFFORCE under
// CAP_NET_ADMIN, so the larger size holds regardless of net.core.rmem_max.
const nftSocketBufferBytes = 8 << 20 // 8 MiB

// applyNFTSocketBuffer enlarges a netlink connection's receive and send
// buffers. It is best-effort: a resize failure is ignored so the connection
// still works with the default buffer (sufficient for small rulesets), and it
// returns nil so it never aborts the dial inside WithSockOptions.
func applyNFTSocketBuffer(nc *netlink.Conn) error {
	_ = nc.SetReadBuffer(nftSocketBufferBytes)
	_ = nc.SetWriteBuffer(nftSocketBufferBytes)
	return nil
}

// newNFTConn opens an nftables netlink connection with enlarged socket buffers.
// WithSockOptions runs on every (re)dial, including the transient per-Flush
// sockets of a non-lasting connection, so each Apply uses the larger buffer.
func newNFTConn() (*nftables.Conn, error) {
	return nftables.New(nftables.WithSockOptions(applyNFTSocketBuffer))
}

// NewEngine creates a new nftables firewall engine.
func NewEngine(cfg *FirewallConfig, statePath string) (*Engine, error) {
	conn, err := newNFTConn()
	if err != nil {
		return nil, fmt.Errorf("nftables connection: %w", err)
	}

	e := &Engine{
		conn:      conn,
		cfg:       cfg,
		statePath: filepath.Join(statePath, "firewall"),
	}
	_ = os.MkdirAll(e.statePath, 0700)

	return e, nil
}

// countryDBDir is where the country lists are read from. The engine roots its
// own state one level below the state path that holds them.
func (e *Engine) countryDBDir() string { return CountryDBDir(e.cfg, filepath.Dir(e.statePath)) }

// SetDryRunRecorder installs a callback that is invoked by BlockIP whenever
// auto_response.dry_run is active. The daemon calls this after construction
// to wire in store.RecordDryRunBlock without creating an import cycle between
// internal/firewall and internal/store.
// errTableListing marks an Apply aborted because the kernel table listing
// failed; nothing was changed.
var errTableListing = errors.New("listing nftables tables")

// listTablesFn returns the table lister: the injected seam when a test set
// one, else the live connection.
func (e *Engine) listTablesFn() func() ([]*nftables.Table, error) {
	if e.listTables != nil {
		return e.listTables
	}
	return e.conn.ListTables
}

// SetConfig replaces the ruleset input the next Apply builds from. The
// engine was constructed with a value copy of the firewall block taken at
// daemon start, so every re-apply path (`csm firewall restart`,
// `apply-confirmed`, SIGHUP) rebuilt the old rules while reporting success
// and the operator's csm.yaml edit landed unprotected at the next restart.
// A nil cfg is ignored.
func (e *Engine) SetConfig(cfg *FirewallConfig) {
	if cfg == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg = cfg
}

// Config returns the ruleset input the engine currently applies.
func (e *Engine) Config() *FirewallConfig {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg
}

func (e *Engine) SetDryRunRecorder(fn func(ip, reason string, timeout time.Duration)) {
	e.mu.Lock()
	e.dryRunRecorder = fn
	e.mu.Unlock()
}

// SetDryRunEnabledFunc installs the callback BlockIP uses to decide whether
// auto_response.dry_run should intercept an automatic block. Nil means live.
func (e *Engine) SetDryRunEnabledFunc(fn func() bool) {
	e.mu.Lock()
	e.dryRunEnabled = fn
	e.mu.Unlock()
}

// SetVerdictAsker installs the verdict callback the daemon constructs at
// startup. Nil disables the verdict callback (the gate skips entirely).
func (e *Engine) SetVerdictAsker(fn func(ctx context.Context, ip, reason string) (string, string, string, error)) {
	e.mu.Lock()
	e.verdictAsker = fn
	e.mu.Unlock()
}

func (e *Engine) verdictAskerFn() func(ctx context.Context, ip, reason string) (string, string, string, error) {
	e.mu.Lock()
	fn := e.verdictAsker
	e.mu.Unlock()
	return fn
}

// SetSoftAllowChecker installs the callback the auto-block path consults to
// decide whether an IP belongs to a verified-bot range. Nil disables the
// verified-bot side of the soft-allow gate (operator allowed_ips is still
// honoured). The daemon wires this to threatintel so the firewall package
// stays free of that import.
func (e *Engine) SetSoftAllowChecker(fn func(ip string) bool) {
	e.mu.Lock()
	e.softAllowFn = fn
	e.mu.Unlock()
}

// SetOperatorReleaseHook installs the callback told of each successful
// release with the canonical address, or "" after a flush, and its kind. It
// runs with the engine lock released, so it may call back into the engine.
func (e *Engine) SetOperatorReleaseHook(fn func(ip string, kind ReleaseKind)) {
	e.mu.Lock()
	e.operatorReleaseFn = fn
	e.mu.Unlock()
}

// A verified release must clear re-block markers even if audit delivery
// failed. Callers defer this before taking e.mu so the hook can re-enter.
func (e *Engine) released(ip string, kind ReleaseKind, err error, op *journalOp) {
	if op.done() && op.record.Phase != JournalApplied {
		return
	}
	if err != nil && !errors.Is(err, ErrActionAuditPending) {
		return
	}
	e.mu.Lock()
	fn := e.operatorReleaseFn
	e.mu.Unlock()
	if fn != nil {
		fn(ip, kind)
	}
}

// AutoBlockSoftAllowed reports whether an automatic block of ip must be
// skipped because ip is on a soft-allow list: an operator full-IP allow,
// an operator port-specific allow, or a verified-bot range.
func (e *Engine) AutoBlockSoftAllowed(ip string) bool {
	if e.operatorSoftAllowed(ip) {
		return true
	}
	return e.autoBlockVerifiedRange(ip)
}

func (e *Engine) autoBlockVerifiedRange(ip string) bool {
	e.mu.Lock()
	fn := e.softAllowFn
	e.mu.Unlock()
	return fn != nil && fn(ip)
}

func (e *Engine) logAutoBlockSoftAllowed(ip string) {
	fmt.Fprintf(os.Stderr, "[%s] auto-block: %s is allowlisted or a verified bot - not blocking\n",
		time.Now().Format("2006-01-02 15:04:05"), ip)
}

// SetShutdownContext installs a context whose cancellation aborts any
// in-flight verdict callback. The daemon ties this to its stopCh so a
// graceful shutdown does not have to wait for an unresponsive panel
// callback to return.
func (e *Engine) SetShutdownContext(ctx context.Context) {
	e.mu.Lock()
	e.shutdownCtx = ctx
	e.mu.Unlock()
}

func (e *Engine) verdictContext() context.Context {
	e.mu.Lock()
	ctx := e.shutdownCtx
	e.mu.Unlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// SetDOSExemptProviderNets stores the mail-provider IP ranges used by the
// dos_exempt_nets set. The daemon calls this before Apply() and on each
// provider refresh. Nil is valid when the daemon has no provider data yet;
// createSets() will produce an empty set in that case.
func (e *Engine) SetDOSExemptProviderNets(nets []*net.IPNet) {
	e.mu.Lock()
	e.dosExemptProviderNets = cloneIPNetSlice(nets)
	e.mu.Unlock()
}

func cloneIPNetSlice(nets []*net.IPNet) []*net.IPNet {
	if len(nets) == 0 {
		return nil
	}
	out := make([]*net.IPNet, len(nets))
	for i, n := range nets {
		if n == nil {
			continue
		}
		ip := make(net.IP, len(n.IP))
		copy(ip, n.IP)
		mask := make(net.IPMask, len(n.Mask))
		copy(mask, n.Mask)
		out[i] = &net.IPNet{IP: ip, Mask: mask}
	}
	return out
}

// dosExemptIntervalElems builds nftables interval set elements from nets.
// Callers must pass nets from a single IP family (all IPv4 or all IPv6).
func dosExemptIntervalElems(nets []*net.IPNet) []nftables.SetElement {
	if len(nets) == 0 {
		return nil
	}
	var elems []nftables.SetElement
	for _, n := range nets {
		if n == nil {
			continue
		}
		var start net.IP
		if n.IP.To4() != nil {
			start = n.IP.To4()
		} else {
			start = n.IP.To16()
		}
		end := lastIPInRange(n)
		if start == nil || end == nil {
			continue
		}
		elems = appendIntervalSetElements(elems, start, end)
	}
	return NormalizeIntervalElements(elems)
}

// RefreshDOSExemptSets repopulates the dos_exempt_nets[6] interval sets with
// a new provider overlay in a single batched kernel transaction. If the kernel
// batch fails the previous set contents remain active and dosExemptProviderNets
// is not updated, preserving the last-known good state.
func (e *Engine) RefreshDOSExemptSets(providerNets []*net.IPNet) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if err := e.lifecycleReadyLocked(); err != nil {
		return err
	}

	if e.setDOSExempt == nil {
		return fmt.Errorf("dos_exempt_nets set not initialized")
	}

	v4, v6 := EffectiveDOSExemptNets(e.cfg, providerNets)

	// Queue flush + repopulate for IPv4. Nothing is sent to the kernel yet.
	e.conn.FlushSet(e.setDOSExempt)
	if elems4 := dosExemptIntervalElems(v4); len(elems4) > 0 {
		if err := e.conn.SetAddElements(e.setDOSExempt, elems4); err != nil {
			return fmt.Errorf("queuing dos_exempt_nets elements: %w", err)
		}
	}

	// Queue flush + repopulate for IPv6 when the set exists.
	if e.setDOSExempt6 != nil {
		e.conn.FlushSet(e.setDOSExempt6)
		if elems6 := dosExemptIntervalElems(v6); len(elems6) > 0 {
			if err := e.conn.SetAddElements(e.setDOSExempt6, elems6); err != nil {
				return fmt.Errorf("queuing dos_exempt_nets6 elements: %w", err)
			}
		}
	}

	// Atomic commit. On failure the kernel keeps the previous elements.
	if err := e.conn.Flush(); err != nil {
		return fmt.Errorf("refreshing dos_exempt sets: %w", err)
	}

	// Update overlay only after the kernel confirmed the transaction.
	e.dosExemptProviderNets = cloneIPNetSlice(providerNets)
	return nil
}

// dosExemptV4Lookup returns a two-expression sequence that loads the IPv4
// source address (network-header offset 12, 4 bytes) into reg and performs an
// inverted set lookup against dos_exempt_nets. The caller must place the result
// after an IPv4 family guard and before the meter expressions. The Ct and
// Payload expressions that follow reload reg independently, so register reuse
// is safe.
func (e *Engine) dosExemptV4Lookup(reg uint32) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: reg, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
		&expr.Lookup{SourceRegister: reg, SetName: e.setDOSExempt.Name, SetID: e.setDOSExempt.ID, Invert: true},
	}
}

// dosExemptV6Lookup is the IPv6 analogue of dosExemptV4Lookup, loading the
// IPv6 source address (network-header offset 8, 16 bytes) against
// dos_exempt_nets6. Use only in rules that carry IPv6 traffic.
func (e *Engine) dosExemptV6Lookup(reg uint32) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: reg, Base: expr.PayloadBaseNetworkHeader, Offset: 8, Len: 16},
		&expr.Lookup{SourceRegister: reg, SetName: e.setDOSExempt6.Name, SetID: e.setDOSExempt6.ID, Invert: true},
	}
}

// Apply builds and atomically applies the complete nftables ruleset.
// All operations (delete old table + create new table/rules +
// populate persisted block/allow entries) are batched into a single
// netlink transaction. If the flush fails, the kernel keeps whatever
// ruleset was running before - the server is never left without a
// firewall. Equally important: the new ruleset never appears with
// EMPTY blocked sets between the table-swap and the persisted-state
// load; an attacker IP from state.json is blocked from the moment
// the new table becomes the live one.
func (e *Engine) Apply() (resultErr error) {
	op := e.newOp()
	defer func() {
		if e.legacyOutcome(op, resultErr) {
			recordFirewallResult("apply", "csm", "", "", 0, actionlog.Applied, resultErr)
		}
	}()

	e.mu.Lock()
	defer e.mu.Unlock()

	// Durable planning and verification need the same clock as installation.
	if err := e.resumeLeaseLocked(); err != nil {
		fmt.Fprintf(os.Stderr, "firewall: restoring timed blocks without the lease checkpoint: %v\n", err)
	}
	if err := e.lifecycleReadyLocked(); err != nil {
		return err
	}

	if e.lifecycle == nil {
		if !e.journalOn {
			return e.applyRulesetLocked("")
		}
		// Startup already captured its rows before the ledger gate. On
		// a running engine, keep the comparison and rebuild under one lock
		// so no change or maintenance pass can intervene.
		var restart *JournalSettlement
		if e.settlement != nil {
			restart, _ = e.compareOpenLocked()
		}
		state := e.loadStateFile()
		act, beginErr := e.beginActionLocked(ActionRequest{Operation: "apply", Target: "csm", Source: SourceSystem, op: op}, "", state, state)
		if beginErr != nil {
			return beginErr
		}
		e.applying = act
		defer func() { e.applying = nil }()
		if err := act.finish(e.applyRulesetLocked("")); err != nil {
			return err
		}
		if restart != nil {
			// A journal fault is reported in status. The new rules are live.
			_ = e.finishOpenLocked(restart)
		}
		return nil
	}
	// Durable verification expects exactly one generation change. Only
	// after it succeeds may country batches advance the generation again.
	resultErr = e.applyDurableLocked()
	if resultErr == nil || errors.Is(resultErr, ErrActionAuditPending) {
		e.loadInitialCountrySetsLocked()
	}
	return resultErr
}

func (e *Engine) applyRulesetLocked(marker string) (resultErr error) {
	// Compute the elements to seed each set from persisted state
	// BEFORE touching nft. Pure computation; if state.json is
	// missing or malformed the slices stay empty and the new table
	// still applies (no firewall regression on a fresh install).
	initial := e.computeInitialBlockStateLocked()
	// Even a failed base install must stop fresh-engine startup retries:
	// an unsynced rename can leave no file for the next engine to inspect.
	defer func() {
		if e.stateAsideErr != nil && !errors.Is(resultErr, ErrStateNotKeptAside) {
			resultErr = errors.Join(e.stateAsideErr, resultErr)
		}
	}()
	// A rejected table replacement leaves the previous gate, country set and
	// IPv6 sets live.
	priorPre, priorGate, country := e.chainPre, e.chainGate, e.setCountry
	blocked6, nets6, allowed6 := e.setBlocked6, e.setBlockedNet6, e.setAllowed6
	infra6, country6, exempt6 := e.setInfra6, e.setCountry6, e.setDOSExempt6
	syn6, conn6, udp6, ports6 := e.meterSYN6, e.meterConn6, e.meterUDP6, e.meterPortFlood6
	defer func() {
		if resultErr != nil {
			e.chainPre, e.chainGate, e.setCountry = priorPre, priorGate, country
			e.setBlocked6, e.setBlockedNet6, e.setAllowed6 = blocked6, nets6, allowed6
			e.setInfra6, e.setCountry6, e.setDOSExempt6 = infra6, country6, exempt6
			e.meterSYN6, e.meterConn6, e.meterUDP6, e.meterPortFlood6 = syn6, conn6, udp6, ports6
		}
	}()

	// Check if existing CSM table needs replacing.
	// If so, include the delete in the same atomic batch as the new table.
	// A listing that fails must abort: AddTable is create-only, so without
	// the delete every rule below would be appended a second time to the
	// live chains (doubled meters, halved rate limits).
	before := loadedModules()
	tables, err := e.listTablesFn()()
	moduleUse{}.record(e.statePath, before)
	if err != nil {
		return fmt.Errorf("%w: %v", errTableListing, err)
	}
	var running *nftables.Table
	for _, t := range tables {
		if t.Name == "csm" && t.Family == nftables.TableFamilyINet {
			running = t
			break
		}
	}
	// State the engine could neither read nor keep aside seeds nothing and
	// fails startup. A running ruleset keeps its blocks; after a reboot the
	// kernel has none, so the base rules still go in.
	if e.stateAsideErr != nil && running != nil {
		return e.stateAsideErr
	}
	if running != nil {
		e.conn.DelTable(running)
	}

	// Create table - all operations below are batched, nothing is sent until Flush()
	e.table = e.conn.AddTable(&nftables.Table{
		Name:   "csm",
		Family: nftables.TableFamilyINet,
	})

	// Create IP sets
	if err := e.createSets(); err != nil {
		return fmt.Errorf("creating sets: %w", err)
	}

	// Create chains and rules
	e.chainPre, e.chainGate = nil, nil
	e.createPreroutingChain()
	e.createInputChain()
	e.createBlockGate()
	e.createOutputChain()

	// Queue initial set elements from persisted state into the same
	// netlink batch as the table+set+chain creation above. Without
	// this, Apply previously Flushed an empty-set ruleset, then a
	// separate loadState() Flush populated the sets - leaving a
	// brief window where the new table existed without the
	// persisted blocks.
	if err := e.queueInitialBlockStateLocked(initial); err != nil {
		return fmt.Errorf("queueing initial firewall state: %w", err)
	}

	if marker != "" {
		e.conn.AddChain(&nftables.Chain{Name: marker, Table: e.table})
	}

	// Apply atomically - if this fails, nftables keeps whatever was running before
	use := moduleUse{
		rules: true, log: e.cfg.LogDropped, count: e.cfg.ConnLimit > 0, counter: e.cfg.DropIPv4Options,
		limit: e.cfg.LogDropped || e.cfg.SYNFloodProtection || e.cfg.ConnRateLimit > 0 ||
			e.cfg.UDPFlood && e.cfg.UDPFloodRate > 0 || portFloodNeedsMeter(e.cfg.PortFlood),
		reject: len(e.pendingLocalUIDs) > 0 || *e.chainOut.Policy == nftables.ChainPolicyDrop,
	}
	before = loadedModules()
	flushErr := e.applying.flushed(e.conn.Flush())
	use.record(e.statePath, before)
	if flushErr != nil {
		if !kernelRejected(flushErr) {
			// A lost reply can hide a table with different address families.
			e.countryFiles, e.countryLoaded = nil, [sha256.Size]byte{}
		}
		return fmt.Errorf("applying ruleset: %w", flushErr)
	}
	// The new sets are empty even if durable verification later fails.
	e.countryFiles, e.countryLoaded = make(map[string]bool), [sha256.Size]byte{}
	// Without a durable action the table is now live, even when unreadable
	// saved state requires us to report a startup error on return.
	if marker == "" {
		e.loadInitialCountrySetsLocked()
	}
	e.lockedLocalPorts = configuredLockPorts(e.cfg)
	e.lockedLocalUIDs = e.pendingLocalUIDs
	if err := e.saveLeaseLocked(); err != nil {
		fmt.Fprintf(os.Stderr, "firewall: lease checkpoint not saved: %v\n", err)
	}
	// A failed capture leaves monitoring visibly unbaselined; it must neither
	// undo an applied firewall nor bless a later, possibly external edit.
	snapshot, captureErr := e.readRulesetLocked()
	e.appliedRuleset = snapshot
	if captureErr != nil {
		e.appliedRuleset = ""
	}

	return nil
}

// Both Apply and rollback replace the whole table. A set absent from its
// replacement must not be used by a later rule or mutation.
func (e *Engine) clearIPv6SetsLocked() {
	e.setBlocked6, e.setBlockedNet6, e.setAllowed6 = nil, nil, nil
	e.setInfra6, e.setCountry6, e.setDOSExempt6 = nil, nil, nil
	e.meterSYN6, e.meterConn6, e.meterUDP6, e.meterPortFlood6 = nil, nil, nil, nil
}

// createSets creates the nftables named sets for IP management.
func (e *Engine) createSets() error {
	// Blocked IPs set. HasTimeout enables per-element timeouts for temporary
	// blocks; there must be NO set-level default timeout: the kernel assigns
	// the default to every element added without its own timeout (the netlink
	// library omits zero element timeouts), so a default would silently expire
	// permanent blocks (deny, promote) while state.json still says blocked.
	e.setBlocked = &nftables.Set{
		Table:      e.table,
		Name:       "blocked_ips",
		KeyType:    nftables.TypeIPAddr,
		HasTimeout: true,
	}
	if err := e.conn.AddSet(e.setBlocked, nil); err != nil {
		return fmt.Errorf("blocked set: %w", err)
	}

	// Blocked subnets set (interval for CIDR ranges, permanent)
	e.setBlockedNet = &nftables.Set{
		Table:    e.table,
		Name:     "blocked_nets",
		KeyType:  nftables.TypeIPAddr,
		Interval: true,
	}
	if err := e.conn.AddSet(e.setBlockedNet, nil); err != nil {
		return fmt.Errorf("blocked nets set: %w", err)
	}

	// Allowed IPs set
	e.setAllowed = &nftables.Set{
		Table:   e.table,
		Name:    "allowed_ips",
		KeyType: nftables.TypeIPAddr,
	}
	if err := e.conn.AddSet(e.setAllowed, nil); err != nil {
		return fmt.Errorf("allowed set: %w", err)
	}

	// Infra IPs set (interval for CIDR support) - split IPv4 and IPv6
	e.setInfra = &nftables.Set{
		Table:    e.table,
		Name:     "infra_ips",
		KeyType:  nftables.TypeIPAddr,
		Interval: true,
	}

	var infraElements []nftables.SetElement
	var infra6Elements []nftables.SetElement
	for _, cidr := range e.cfg.InfraIPs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			ip := net.ParseIP(cidr)
			if ip == nil {
				continue
			}
			if ip4 := ip.To4(); ip4 != nil {
				infraElements = appendIntervalSetElements(infraElements, ip4, ip4)
			} else if e.cfg.IPv6 {
				ip16 := ip.To16()
				infra6Elements = appendIntervalSetElements(infra6Elements, ip16, ip16)
			}
			continue
		}
		if network.IP.To4() != nil {
			start := network.IP.To4()
			end := lastIPInRange(network)
			if start != nil && end != nil {
				infraElements = appendIntervalSetElements(infraElements, start, end)
			}
		} else if e.cfg.IPv6 {
			start := network.IP.To16()
			end := lastIPInRange(network)
			if start != nil && end != nil {
				infra6Elements = appendIntervalSetElements(infra6Elements, start, end)
			}
		}
	}

	if err := e.conn.AddSet(e.setInfra, NormalizeIntervalElements(infraElements)); err != nil {
		return fmt.Errorf("infra set: %w", err)
	}

	// Cloudflare IP whitelist sets (interval for CIDR ranges, accept on 80/443 only)
	e.setCFWhitelist = &nftables.Set{
		Table:    e.table,
		Name:     "cf_whitelist",
		KeyType:  nftables.TypeIPAddr,
		Interval: true,
	}
	if err := e.conn.AddSet(e.setCFWhitelist, nil); err != nil {
		return fmt.Errorf("cf_whitelist set: %w", err)
	}
	e.setCFWhitelist6 = &nftables.Set{
		Table:    e.table,
		Name:     "cf_whitelist6",
		KeyType:  nftables.TypeIP6Addr,
		Interval: true,
	}
	if err := e.conn.AddSet(e.setCFWhitelist6, nil); err != nil {
		return fmt.Errorf("cf_whitelist6 set: %w", err)
	}
	if err := e.fillCloudflareSets(e.cloudflare4, e.cloudflare6); err != nil {
		return err
	}

	// Country-blocked IPs set (interval for CIDR ranges). The replaced table
	// took the old one with it.
	e.setCountry = nil
	if countryBlockingActive(e.cfg) {
		e.setCountry = &nftables.Set{
			Table:    e.table,
			Name:     "country_blocked",
			KeyType:  nftables.TypeIPAddr,
			Interval: true,
		}
		if err := e.conn.AddSet(e.setCountry, nil); err != nil {
			fmt.Fprintf(os.Stderr, "firewall: warning creating country set: %v\n", err)
			e.setCountry = nil
		}
	}

	e.clearIPv6SetsLocked()
	if e.cfg.IPv6 {
		// No set-level default timeout; see the blocked_ips comment above.
		e.setBlocked6 = &nftables.Set{
			Table: e.table, Name: "blocked_ips6",
			KeyType: nftables.TypeIP6Addr, HasTimeout: true,
		}
		if err := e.conn.AddSet(e.setBlocked6, nil); err != nil {
			return fmt.Errorf("blocked6 set: %w", err)
		}

		e.setBlockedNet6 = &nftables.Set{
			Table: e.table, Name: "blocked_nets6",
			KeyType: nftables.TypeIP6Addr, Interval: true,
		}
		if err := e.conn.AddSet(e.setBlockedNet6, nil); err != nil {
			return fmt.Errorf("blocked_nets6 set: %w", err)
		}

		e.setAllowed6 = &nftables.Set{
			Table: e.table, Name: "allowed_ips6",
			KeyType: nftables.TypeIP6Addr,
		}
		if err := e.conn.AddSet(e.setAllowed6, nil); err != nil {
			return fmt.Errorf("allowed6 set: %w", err)
		}

		e.setInfra6 = &nftables.Set{
			Table: e.table, Name: "infra_ips6",
			KeyType: nftables.TypeIP6Addr, Interval: true,
		}
		if err := e.conn.AddSet(e.setInfra6, NormalizeIntervalElements(infra6Elements)); err != nil {
			return fmt.Errorf("infra6 set: %w", err)
		}

		// IPv6 country-block set, mirroring the IPv4 set above. Without it an
		// attacker on an IPv6 address from a blocked country was never dropped.
		if countryBlockingActive(e.cfg) {
			e.setCountry6 = &nftables.Set{
				Table: e.table, Name: "country_blocked6",
				KeyType: nftables.TypeIP6Addr, Interval: true,
			}
			if err := e.conn.AddSet(e.setCountry6, nil); err != nil {
				fmt.Fprintf(os.Stderr, "firewall: warning creating IPv6 country set: %v\n", err)
				e.setCountry6 = nil
			}
		}
	}

	// DoS-exempt sets: sources here bypass connection meters and mail-port
	// flood rules. Populated from operator dos_exempt_ranges + provider
	// overlay (pushed by the daemon before Apply).
	v4Exempt, v6Exempt := EffectiveDOSExemptNets(e.cfg, e.dosExemptProviderNets)
	e.setDOSExempt = &nftables.Set{
		Table:    e.table,
		Name:     "dos_exempt_nets",
		KeyType:  nftables.TypeIPAddr,
		Interval: true,
	}
	if err := e.conn.AddSet(e.setDOSExempt, dosExemptIntervalElems(v4Exempt)); err != nil {
		return fmt.Errorf("dos_exempt_nets set: %w", err)
	}
	if e.cfg.IPv6 {
		e.setDOSExempt6 = &nftables.Set{
			Table:    e.table,
			Name:     "dos_exempt_nets6",
			KeyType:  nftables.TypeIP6Addr,
			Interval: true,
		}
		if err := e.conn.AddSet(e.setDOSExempt6, dosExemptIntervalElems(v6Exempt)); err != nil {
			return fmt.Errorf("dos_exempt_nets6 set: %w", err)
		}
	}

	// Meter sets for per-IP rate limiting (dynamic sets). The IPv6 siblings key
	// on the /64 prefix; see ipv6MeterSet.
	if e.cfg.SYNFloodProtection {
		e.meterSYN = &nftables.Set{
			Table: e.table, Name: "meter_syn", KeyType: nftables.TypeIPAddr,
			Dynamic: true, HasTimeout: true, Timeout: time.Minute,
		}
		_ = e.conn.AddSet(e.meterSYN, nil)
		if e.cfg.IPv6 {
			e.meterSYN6 = e.ipv6MeterSet("meter_syn6")
		}
	}
	if e.cfg.ConnRateLimit > 0 {
		e.meterConn = &nftables.Set{
			Table: e.table, Name: "meter_conn", KeyType: nftables.TypeIPAddr,
			Dynamic: true, HasTimeout: true, Timeout: time.Minute,
		}
		_ = e.conn.AddSet(e.meterConn, nil)
		if e.cfg.IPv6 {
			e.meterConn6 = e.ipv6MeterSet("meter_conn6")
		}
	}
	if e.cfg.UDPFlood && e.cfg.UDPFloodRate > 0 {
		e.meterUDP = &nftables.Set{
			Table: e.table, Name: "meter_udp", KeyType: nftables.TypeIPAddr,
			Dynamic: true, HasTimeout: true, Timeout: time.Minute,
		}
		_ = e.conn.AddSet(e.meterUDP, nil)
		if e.cfg.IPv6 {
			e.meterUDP6 = e.ipv6MeterSet("meter_udp6")
		}
	}
	if e.cfg.ConnLimit > 0 {
		e.meterConnlim = &nftables.Set{
			Table: e.table, Name: "meter_connlimit", KeyType: nftables.TypeIPAddr,
			Dynamic: true,
		}
		_ = e.conn.AddSet(e.meterConnlim, nil)
	}
	if portFloodNeedsMeter(e.cfg.PortFlood) {
		e.meterPortFlood4 = make(map[string]*nftables.Set)
		if e.cfg.IPv6 {
			e.meterPortFlood6 = make(map[string]*nftables.Set)
		}
		for _, pf := range e.cfg.PortFlood {
			if !usablePortFloodRule(pf) {
				continue
			}
			name4 := portFloodMeterName(pf, portFloodIPv4)
			if _, ok := e.meterPortFlood4[name4]; !ok {
				set := &nftables.Set{
					Table: e.table, Name: name4, KeyType: nftables.TypeIPAddr,
					Dynamic: true, HasTimeout: true, Timeout: time.Minute,
				}
				_ = e.conn.AddSet(set, nil)
				e.meterPortFlood4[name4] = set
			}
			if e.cfg.IPv6 {
				name6 := portFloodMeterName(pf, portFloodIPv6)
				if _, ok := e.meterPortFlood6[name6]; !ok {
					set := &nftables.Set{
						Table: e.table, Name: name6, KeyType: nftables.TypeIP6Addr,
						Dynamic: true, HasTimeout: true, Timeout: time.Minute,
					}
					_ = e.conn.AddSet(set, nil)
					e.meterPortFlood6[name6] = set
				}
			}
		}
	}

	return nil
}

// portFloodNeedsMeter reports whether any port_flood rule has a usable rate,
// so the meter set is only created when at least one rule will reference it.
func portFloodNeedsMeter(rules []PortFloodRule) bool {
	for _, pf := range rules {
		if usablePortFloodRule(pf) {
			return true
		}
	}
	return false
}

func usablePortFloodRule(pf PortFloodRule) bool {
	return pf.Hits > 0 && pf.Seconds > 0 && pf.Port > 0
}

// createPreroutingChain drops inbound IPv4 TCP packets that carry IP
// options. Priority -310 runs it before conntrack (-200) and the DNAT that
// hands published ports to containers (-100): forwarded traffic never reaches
// the input chain. A drop in any base chain is final, so no accept elsewhere,
// infra included, can let such a packet through.
func (e *Engine) createPreroutingChain() {
	if !e.cfg.DropIPv4Options {
		return
	}
	policy := nftables.ChainPolicyAccept
	chain := e.conn.AddChain(&nftables.Chain{
		Name:     "prerouting",
		Table:    e.table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: nftables.ChainPriorityRef(-310),
		Policy:   &policy,
	})
	exprs := append(ipv4NFProtoGuard(),
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		// IHL is the low nibble of the first header byte; 5 words is a
		// header without options.
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 0, Len: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x0f}, Xor: []byte{0}},
		&expr.Cmp{Op: expr.CmpOpGt, Register: 1, Data: []byte{5}},
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictDrop},
	)
	e.conn.AddRule(&nftables.Rule{Table: e.table, Chain: chain, Exprs: exprs})
}

// createInputChain builds the input filter chain with proper rule ordering.
func (e *Engine) createInputChain() {
	policy := nftables.ChainPolicyDrop
	e.chainIn = e.conn.AddChain(&nftables.Chain{
		Name:     "input",
		Table:    e.table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &policy,
	})

	// Rule 1: Allow loopback
	e.conn.AddRule(&nftables.Rule{
		Table: e.table,
		Chain: e.chainIn,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     []byte("lo\x00"),
			},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})
	if !e.cfg.IPv6 {
		e.conn.AddRule(&nftables.Rule{Table: e.table, Chain: e.chainIn, Exprs: familyBypassRuleExprs(10)})
	}

	// Rule 2: Drop INVALID conntrack state (malformed packets)
	e.conn.AddRule(&nftables.Rule{
		Table: e.table,
		Chain: e.chainIn,
		Exprs: []expr.Any{
			&expr.Ct{Register: 1, SourceRegister: false, Key: expr.CtKeySTATE},
			&expr.Bitwise{
				SourceRegister: 1, DestRegister: 1, Len: 4,
				Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitINVALID),
				Xor:  binaryutil.NativeEndian.PutUint32(0),
			},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
			&expr.Verdict{Kind: expr.VerdictDrop},
		},
	})

	// Rule 3: Allow infra IPs FIRST - infra must NEVER be blocked, even accidentally
	e.addSetMatchRule(e.setInfra, expr.VerdictAccept)
	e.addSetMatchRuleV6(e.setInfra6, expr.VerdictAccept)

	// Peer-scoped protocol allows (VRRP between HA members) also precede the
	// blocklists. A member that stops hearing its peer claims the shared
	// address too, so a block on a peer must not cut its advertisements; the
	// accept covers only that protocol from that peer.
	protocolIn, _ := protocolAllowRuleExprs(e.cfg.ProtocolAllow, e.cfg.IPv6)
	for _, exprs := range protocolIn {
		e.conn.AddRule(&nftables.Rule{Table: e.table, Chain: e.chainIn, Exprs: exprs})
	}

	// Source-scoped port allows share that position: a listed source keeps
	// reaching its port when a blocklist or the country block covers it, and
	// reaches nothing else through this rule.
	for _, exprs := range inAllowRuleExprs(e.cfg.TCPInAllow, e.cfg.IPv6) {
		e.conn.AddRule(&nftables.Rule{Table: e.table, Chain: e.chainIn, Exprs: exprs})
	}

	// Rule 4: Cloudflare IP whitelist - accept on TCP 80/443 only.
	// CF IPs can still be blocked on other ports (unlike infra).
	e.addCFWhitelistRule(e.setCFWhitelist, false)
	e.addCFWhitelistRule(e.setCFWhitelist6, true)

	// Rule 5: Drop blocked IPs before established/related so active
	// keep-alive connections do not bypass a new block.
	e.addSetMatchRule(e.setBlocked, expr.VerdictDrop)
	e.addSetMatchRuleV6(e.setBlocked6, expr.VerdictDrop)

	// Rule 6: Drop blocked subnets (interval set for CIDR ranges)
	e.addSetMatchRule(e.setBlockedNet, expr.VerdictDrop)
	e.addSetMatchRuleV6(e.setBlockedNet6, expr.VerdictDrop)

	// Rule 7: Allow established/related connections after block checks.
	e.conn.AddRule(&nftables.Rule{
		Table: e.table,
		Chain: e.chainIn,
		Exprs: []expr.Any{
			&expr.Ct{Register: 1, SourceRegister: false, Key: expr.CtKeySTATE},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED),
				Xor:            binaryutil.NativeEndian.PutUint32(0),
			},
			&expr.Cmp{
				Op:       expr.CmpOpNeq,
				Register: 1,
				Data:     binaryutil.NativeEndian.PutUint32(0),
			},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// Rule 8: Allow explicitly allowed IPs
	e.addSetMatchRule(e.setAllowed, expr.VerdictAccept)
	e.addSetMatchRuleV6(e.setAllowed6, expr.VerdictAccept)

	// Rule 9: Port-specific allows (IP+port, e.g. MySQL access for specific IPs)
	state := e.loadStateFile()
	for _, pa := range state.PortAllowed {
		exprs := buildPortAllowExprs(pa, e.cfg.IPv6)
		if exprs == nil {
			continue
		}
		e.conn.AddRule(&nftables.Rule{Table: e.table, Chain: e.chainIn, Exprs: exprs})
	}

	// ICMPv4 echo-request (type 8)
	e.conn.AddRule(&nftables.Rule{
		Table: e.table,
		Chain: e.chainIn,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{1}}, // ICMPv4
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{8}}, // echo-request
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// ICMPv6 echo-request (type 128) + neighbor discovery (types 133-137, required for IPv6)
	if e.cfg.IPv6 {
		for _, icmp6Type := range []byte{128, 133, 134, 135, 136, 137} {
			e.conn.AddRule(&nftables.Rule{
				Table: e.table,
				Chain: e.chainIn,
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{58}}, // ICMPv6
					&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{icmp6Type}},
					&expr.Verdict{Kind: expr.VerdictAccept},
				},
			})
		}
	}

	// Per-IP SYN flood protection via meter
	if e.cfg.SYNFloodProtection && e.meterSYN != nil {
		e.conn.AddRule(&nftables.Rule{
			Table: e.table,
			Chain: e.chainIn,
			Exprs: e.synFloodRuleExprs(),
		})
		if e.meterSYN6 != nil {
			e.conn.AddRule(&nftables.Rule{
				Table: e.table,
				Chain: e.chainIn,
				Exprs: e.synFloodRuleExprs6(),
			})
		}
	}

	// Per-IP new connection rate limit via meter
	if e.cfg.ConnRateLimit > 0 && e.meterConn != nil {
		// #nosec G115 -- ConnRateLimit is an operator-configured int (typical 10–1000);
		// /2 is non-negative and well below uint32 max.
		burst := uint32(e.cfg.ConnRateLimit / 2)
		if burst < 5 {
			burst = 5
		}
		e.conn.AddRule(&nftables.Rule{
			Table: e.table,
			Chain: e.chainIn,
			Exprs: e.connMeterRuleExprs(uint64(e.cfg.ConnRateLimit), burst),
		})
		if e.meterConn6 != nil {
			e.conn.AddRule(&nftables.Rule{
				Table: e.table,
				Chain: e.chainIn,
				Exprs: e.connMeterRuleExprs6(uint64(e.cfg.ConnRateLimit), burst),
			})
		}
	}

	// Per-IP concurrent connection limit (CONNLIMIT)
	if e.cfg.ConnLimit > 0 && e.meterConnlim != nil {
		// #nosec G115 -- ConnLimit is operator-configured non-negative int; fits in uint32.
		e.conn.AddRule(&nftables.Rule{
			Table: e.table,
			Chain: e.chainIn,
			Exprs: e.connlimitRuleExprs(uint32(e.cfg.ConnLimit)),
		})
	}

	// Rule 9: Country block - drop traffic from blocked countries
	if e.setCountry != nil {
		e.addSetMatchRule(e.setCountry, expr.VerdictDrop)
	}
	if e.setCountry6 != nil {
		e.addSetMatchRuleV6(e.setCountry6, expr.VerdictDrop)
	}

	// Per-port flood protection - rate-limit new connections per source IP.
	// Each rule has separate IPv4 and IPv6 meters so ports and families do not
	// consume each other's token buckets.
	for _, pf := range e.cfg.PortFlood {
		items := []struct {
			family portFloodIPFamily
			meter  *nftables.Set
		}{
			{family: portFloodIPv4, meter: e.meterPortFlood4[portFloodMeterName(pf, portFloodIPv4)]},
		}
		if e.cfg.IPv6 {
			items = append(items, struct {
				family portFloodIPFamily
				meter  *nftables.Set
			}{family: portFloodIPv6, meter: e.meterPortFlood6[portFloodMeterName(pf, portFloodIPv6)]})
		}
		for _, item := range items {
			exprs := e.portFloodRuleExprs(pf, item.meter, item.family)
			if exprs == nil {
				continue
			}
			e.conn.AddRule(&nftables.Rule{
				Table: e.table,
				Chain: e.chainIn,
				Exprs: exprs,
			})
		}
	}

	// Per-IP UDP flood protection via meter
	if e.cfg.UDPFlood && e.cfg.UDPFloodRate > 0 && e.meterUDP != nil {
		// #nosec G115 -- UDPFloodBurst is operator-configured non-negative int.
		burst := uint32(e.cfg.UDPFloodBurst)
		if burst < 10 {
			burst = 10
		}
		e.conn.AddRule(&nftables.Rule{
			Table: e.table,
			Chain: e.chainIn,
			Exprs: e.udpFloodRuleExprs(uint64(e.cfg.UDPFloodRate), burst),
		})
		if e.meterUDP6 != nil {
			e.conn.AddRule(&nftables.Rule{
				Table: e.table,
				Chain: e.chainIn,
				Exprs: e.udpFloodRuleExprs6(uint64(e.cfg.UDPFloodRate), burst),
			})
		}
	}

	// Build restricted port set - these are only reachable via infra IPs (rule 4)
	restricted := make(map[int]bool)
	for _, p := range e.cfg.RestrictedTCP {
		restricted[p] = true
	}

	// Open TCP ports (public) - restricted ports excluded
	for _, port := range e.cfg.TCPIn {
		if restricted[port] {
			continue
		}
		e.addPortAcceptRule(port, true, 2)
	}

	// Open UDP ports (public)
	for _, port := range e.cfg.UDPIn {
		e.addPortAcceptRule(port, false, 2)
	}
	if e.cfg.IPv6 {
		for _, port := range effectiveIPv6Ports(e.cfg.TCPIn, e.cfg.TCP6In) {
			if !restricted[port] {
				e.addPortAcceptRule(port, true, 10)
			}
		}
		for _, port := range effectiveIPv6Ports(e.cfg.UDPIn, e.cfg.UDP6In) {
			e.addPortAcceptRule(port, false, 10)
		}
	}

	// Passive FTP range
	if e.cfg.PassiveFTPStart > 0 && e.cfg.PassiveFTPEnd > 0 {
		e.addPortRangeAcceptRule(e.cfg.PassiveFTPStart, e.cfg.PassiveFTPEnd, true, 2)
		if e.cfg.IPv6 {
			e.addPortRangeAcceptRule(e.cfg.PassiveFTPStart, e.cfg.PassiveFTPEnd, true, 10)
		}
	}

	// Silent drop for commonly-scanned ports (no logging)
	for _, port := range e.cfg.DropNoLog {
		e.conn.AddRule(&nftables.Rule{
			Table: e.table,
			Chain: e.chainIn,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{6}}, // TCP
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(portU16(port))},
				&expr.Verdict{Kind: expr.VerdictDrop},
			},
		})
		e.conn.AddRule(&nftables.Rule{
			Table: e.table,
			Chain: e.chainIn,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{17}}, // UDP
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(portU16(port))},
				&expr.Verdict{Kind: expr.VerdictDrop},
			},
		})
	}

	// Rate-limited log for remaining dropped packets
	if e.cfg.LogDropped {
		e.conn.AddRule(&nftables.Rule{
			Table: e.table,
			Chain: e.chainIn,
			Exprs: []expr.Any{
				&expr.Limit{
					Type:  expr.LimitTypePkts,
					Rate:  uint64(max(e.cfg.LogRate, 1)),
					Unit:  expr.LimitTimeMinute,
					Burst: 5,
				},
				&expr.Log{Key: 1, Data: []byte("CSM-DROP: ")},
			},
		})
	}

	// Default policy is DROP - anything not matched above is dropped
}

// createOutputChain builds the output filter chain. Outbound port lists
// restrict it to those ports (prevents C2 on non-standard ports); without
// one it accepts everything smtp_block does not refuse.
func (e *Engine) createOutputChain() {
	tcp6Out := effectiveIPv6Ports(e.cfg.TCPOut, e.cfg.TCP6Out)
	udp6Out := effectiveIPv6Ports(e.cfg.UDPOut, e.cfg.UDP6Out)
	filtered := len(e.cfg.TCPOut) > 0 || len(e.cfg.UDPOut) > 0 || e.cfg.IPv6 && (len(tcp6Out) > 0 || len(udp6Out) > 0)
	policy := nftables.ChainPolicyAccept
	if filtered {
		policy = nftables.ChainPolicyDrop
	}
	e.chainOut = e.conn.AddChain(&nftables.Chain{
		Name:     "output",
		Table:    e.table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &policy,
	})
	if !filtered && !e.cfg.SMTPRestricted() {
		e.addLocalPortLockRules()
		return
	}

	// Allow established/related outbound
	e.conn.AddRule(&nftables.Rule{
		Table: e.table,
		Chain: e.chainOut,
		Exprs: []expr.Any{
			&expr.Ct{Register: 1, SourceRegister: false, Key: expr.CtKeySTATE},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED),
				Xor:            binaryutil.NativeEndian.PutUint32(0),
			},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// Port locks decide new loopback connections before loopback is accepted.
	e.addLocalPortLockRules()

	// Allow loopback outbound
	e.conn.AddRule(&nftables.Rule{
		Table: e.table,
		Chain: e.chainOut,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte("lo\x00")},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})
	if !e.cfg.IPv6 {
		e.conn.AddRule(&nftables.Rule{Table: e.table, Chain: e.chainOut, Exprs: familyBypassRuleExprs(10)})
	}

	// Peer-scoped protocol allows: advertisements to each peer and to the
	// protocol's multicast group.
	_, protocolOut := protocolAllowRuleExprs(e.cfg.ProtocolAllow, e.cfg.IPv6)
	for _, exprs := range protocolOut {
		e.conn.AddRule(&nftables.Rule{Table: e.table, Chain: e.chainOut, Exprs: exprs})
	}

	// SMTP block - restrict outbound mail to allowed users only.
	// SMTPAllowedUIDs unconditionally includes root and the host's mail
	// server users; without them queued mail is silently dropped while CSM
	// still reports healthy.
	smtpBlocked := make(map[int]bool)
	if e.cfg.SMTPRestricted() {
		allowedUIDs := SMTPAllowedUIDs(e.cfg.SMTPAllowUsers)

		for _, port := range e.cfg.SMTPPorts {
			smtpBlocked[port] = true
			// Accept from each allowed UID
			for _, uid := range allowedUIDs {
				e.conn.AddRule(&nftables.Rule{
					Table: e.table,
					Chain: e.chainOut,
					Exprs: []expr.Any{
						&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
						&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{6}},
						&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
						&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(portU16(port))},
						&expr.Meta{Key: expr.MetaKeySKUID, Register: 1},
						&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(uid)},
						&expr.Verdict{Kind: expr.VerdictAccept},
					},
				})
			}
			// Drop SMTP from everyone else
			e.conn.AddRule(&nftables.Rule{
				Table: e.table,
				Chain: e.chainOut,
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{6}},
					&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(portU16(port))},
					&expr.Verdict{Kind: expr.VerdictDrop},
				},
			})
		}
	}

	if !filtered {
		return // the accept policy covers the rest
	}

	// The operator restricted egress for another family (e.g. IPv6 only) but
	// configured no IPv4 out-ports. Accept IPv4 egress wholesale rather than let
	// the chain's DROP policy sever it. Placed after the SMTP guard above so
	// smtp_block still governs IPv4 mail.
	if e.cfg.restrictedOutputNeedsIPv4Bypass() {
		e.conn.AddRule(&nftables.Rule{Table: e.table, Chain: e.chainOut, Exprs: familyBypassRuleExprs(2)})
	}

	// Destination-scoped outbound allows. Deliberately emitted AFTER the
	// smtp_block guard above: nftables takes the first verdict, so the drop on
	// each smtp port is already decided and no range here can bypass it. The
	// config validator rejects an overlapping range as well; rule order must
	// not be the only guard between a config key and outbound mail.
	for _, r := range e.cfg.TCPOutAllow {
		exprs := buildOutAllowExprs(r, e.cfg.IPv6)
		if exprs == nil {
			continue
		}
		e.conn.AddRule(&nftables.Rule{Table: e.table, Chain: e.chainOut, Exprs: exprs})
	}

	// Allow configured outbound TCP ports (skip SMTP-blocked ports - handled above)
	for _, port := range e.cfg.TCPOut {
		if smtpBlocked[port] {
			continue
		}
		e.addOutboundPortRule(port, true, 2)
	}

	// Allow configured outbound UDP ports
	for _, port := range e.cfg.UDPOut {
		e.addOutboundPortRule(port, false, 2)
	}
	if e.cfg.IPv6 {
		for _, port := range tcp6Out {
			if !smtpBlocked[port] {
				e.addOutboundPortRule(port, true, 10)
			}
		}
		for _, port := range udp6Out {
			e.addOutboundPortRule(port, false, 10)
		}
	}

	// Allow only safe ICMP outbound (echo-reply + echo-request, block dest-unreachable)
	// Blocking ICMP type 3 (dest-unreachable) prevents leaking closed port info to scanners
	for _, icmpType := range []byte{0, 8} { // 0=echo-reply, 8=echo-request
		e.conn.AddRule(&nftables.Rule{
			Table: e.table,
			Chain: e.chainOut,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{1}}, // ICMP
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{icmpType}},
				&expr.Verdict{Kind: expr.VerdictAccept},
			},
		})
	}
	// ICMPv6 outbound - allow echo-reply (129) + echo-request (128) + ND (133-137)
	if e.cfg.IPv6 {
		for _, icmp6Type := range []byte{128, 129, 133, 134, 135, 136, 137} {
			e.conn.AddRule(&nftables.Rule{
				Table: e.table,
				Chain: e.chainOut,
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{58}}, // ICMPv6
					&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{icmp6Type}},
					&expr.Verdict{Kind: expr.VerdictAccept},
				},
			})
		}
	}

	e.conn.AddRule(&nftables.Rule{Table: e.table, Chain: e.chainOut, Exprs: openConnectionRuleExprs()})

	// REJECT outbound TCP with RST (faster failure than silent DROP)
	// UDP still silently drops via chain policy.
	e.conn.AddRule(&nftables.Rule{
		Table: e.table,
		Chain: e.chainOut,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{6}},
			&expr.Reject{Type: 1}, // NFT_REJECT_TCP_RST
		},
	})
}

// openConnectionRuleExprs accepts the first tracked packet of a TCP connection
// that is already open: ct state new, SYN clear. Tracking starts with the first
// ruleset, so without this the reject below resets every older connection this
// host speaks first on, the operator's SSH session included. Opening a
// connection takes a SYN, so new ones still need an allowed port.
func openConnectionRuleExprs() []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
		&expr.Bitwise{
			SourceRegister: 1, DestRegister: 1, Len: 4,
			Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitNEW),
			Xor:  binaryutil.NativeEndian.PutUint32(0),
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 13, Len: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x02}, Xor: []byte{0}},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0}},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

// --- Helper methods ---

// resolveIPSet returns the appropriate set and key bytes for an IP address.
// Falls back to IPv6 set if the IP is not IPv4.
func (e *Engine) resolveIPSet(ip string, set4, set6 *nftables.Set) (*nftables.Set, []byte, error) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return nil, nil, fmt.Errorf("invalid IP: %s", ip)
	}
	if ip4 := parsed.To4(); ip4 != nil {
		return set4, ip4, nil
	}
	if set6 == nil {
		return nil, nil, fmt.Errorf("IPv6 not enabled in firewall config: %s", ip)
	}
	return set6, parsed.To16(), nil
}

func canonicalFirewallIP(ip string) (string, error) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "", fmt.Errorf("invalid IP: %s", ip)
	}
	return parsed.String(), nil
}

func canonicalIPKey(ip string) (string, bool) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "", false
	}
	return parsed.String(), true
}

func stateIPKey(ip string) string {
	if key, ok := canonicalIPKey(ip); ok {
		return key
	}
	return ip
}

func sameIPString(a, b string) bool {
	if a == b {
		return true
	}
	aKey, aOK := canonicalIPKey(a)
	if !aOK {
		return false
	}
	bKey, bOK := canonicalIPKey(b)
	return bOK && aKey == bKey
}

func preferLongerLivedBlock(current, candidate BlockedEntry) BlockedEntry {
	if current.Unverified != candidate.Unverified {
		if current.Unverified {
			return current
		}
		return candidate
	}
	if current.ExpiresAt.IsZero() {
		return current
	}
	if candidate.ExpiresAt.IsZero() || candidate.ExpiresAt.After(current.ExpiresAt) {
		return candidate
	}
	return current
}

func preferLongerLivedAllow(current, candidate AllowedEntry) AllowedEntry {
	if current.ExpiresAt.IsZero() {
		return current
	}
	if candidate.ExpiresAt.IsZero() || candidate.ExpiresAt.After(current.ExpiresAt) {
		return candidate
	}
	return current
}

type allowedKey struct {
	ip     string
	source string
}

func normalizeFirewallStateIPs(state *FirewallState) {
	blockedPos := make(map[string]int, len(state.Blocked))
	blocked := state.Blocked[:0]
	for _, entry := range state.Blocked {
		key, ok := canonicalIPKey(entry.IP)
		if !ok {
			blocked = append(blocked, entry)
			continue
		}
		entry.IP = key
		if i, exists := blockedPos[key]; exists {
			// An automatic alias cannot erase an operator's ownership.
			automatic := blocked[i].Automatic && entry.Automatic
			blocked[i] = preferLongerLivedBlock(blocked[i], entry)
			blocked[i].Automatic = automatic
			continue
		}
		blockedPos[key] = len(blocked)
		blocked = append(blocked, entry)
	}
	state.Blocked = blocked

	allowedPos := make(map[allowedKey]int, len(state.Allowed))
	allowed := state.Allowed[:0]
	for _, entry := range state.Allowed {
		key, ok := canonicalIPKey(entry.IP)
		if !ok {
			allowed = append(allowed, entry)
			continue
		}
		entry.IP = key
		dedupKey := allowedKey{ip: key, source: entry.Source}
		if i, exists := allowedPos[dedupKey]; exists {
			allowed[i] = preferLongerLivedAllow(allowed[i], entry)
			continue
		}
		allowedPos[dedupKey] = len(allowed)
		allowed = append(allowed, entry)
	}
	state.Allowed = allowed

	type portAllowKey struct {
		ip    string
		port  int
		proto string
	}
	portAllowedPos := make(map[portAllowKey]struct{}, len(state.PortAllowed))
	portAllowed := state.PortAllowed[:0]
	for _, entry := range state.PortAllowed {
		key, ok := canonicalIPKey(entry.IP)
		if !ok {
			portAllowed = append(portAllowed, entry)
			continue
		}
		entry.IP = key
		dedupKey := portAllowKey{ip: key, port: entry.Port, proto: entry.Proto}
		if _, exists := portAllowedPos[dedupKey]; exists {
			continue
		}
		portAllowedPos[dedupKey] = struct{}{}
		portAllowed = append(portAllowed, entry)
	}
	state.PortAllowed = portAllowed
}

// addSetMatchRule adds an IPv4 source-IP set match rule on the input chain.
func (e *Engine) addSetMatchRule(set *nftables.Set, verdict expr.VerdictKind) {
	exprs := buildSetMatchRuleExprs(set, verdict, 2, 12, 4)
	if exprs == nil {
		return
	}
	e.conn.AddRule(&nftables.Rule{
		Table: e.table,
		Chain: e.chainIn,
		Exprs: exprs,
	})
}

// addSetMatchRuleV6 adds an IPv6 source-IP set match rule on the input chain.
func (e *Engine) addSetMatchRuleV6(set *nftables.Set, verdict expr.VerdictKind) {
	exprs := buildSetMatchRuleExprs(set, verdict, 10, 8, 16)
	if exprs == nil {
		return
	}
	e.conn.AddRule(&nftables.Rule{
		Table: e.table,
		Chain: e.chainIn,
		Exprs: exprs,
	})
}

func buildSetMatchRuleExprs(set *nftables.Set, verdict expr.VerdictKind, nfproto byte, sourceOffset, sourceLen uint32) []expr.Any {
	if set == nil {
		return nil
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nfproto}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: sourceOffset, Len: sourceLen},
		&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
		&expr.Verdict{Kind: verdict},
	}
}

// ipv4NFProtoGuard returns the NFPROTO==IPV4 family guard prepended to every
// per-IP meter rule. The meters live in the dual-stack inet table and key on a
// raw IPv4 network-header source load (offset 12, len 4); on an IPv6 packet that
// offset reads bytes 4..7 of the 16-byte IPv6 source and writes a fake IPv4 key
// into the IPv4-typed meter set. The guard makes the meter rules run on IPv4
// only. Register 1 is reloaded by the expression that follows, so the guard does
// not disturb later register use.
func ipv4NFProtoGuard() []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{2}}, // NFPROTO_IPV4
	}
}

// ipv6NFProtoGuard is the NFPROTO==IPV6 sibling of ipv4NFProtoGuard, prepended
// to the IPv6 meter rules so they only run on IPv6 packets.
func ipv6NFProtoGuard() []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{10}}, // NFPROTO_IPV6
	}
}

func buildPortAllowExprs(pa PortAllowEntry, ipv6Enabled bool) []expr.Any {
	parsed := net.ParseIP(pa.IP)
	if parsed == nil || pa.Port <= 0 || pa.Port > 65535 {
		return nil
	}
	proto := byte(6)
	if pa.Proto == "udp" {
		proto = 17
	}
	common := func(ip net.IP, offset, length uint32) []expr.Any {
		return []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ip},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(portU16(pa.Port))},
			&expr.Verdict{Kind: expr.VerdictAccept},
		}
	}
	if ip4 := parsed.To4(); ip4 != nil {
		return append(ipv4NFProtoGuard(), common(ip4, 12, 4)...)
	}
	if !ipv6Enabled {
		return nil
	}
	return append(ipv6NFProtoGuard(), common(parsed.To16(), 8, 16)...)
}

// ipv6Saddr64Key loads the IPv6 source address into register 1 and masks it to
// its /64 prefix. IPv6 hosts routinely own a whole /64 and rotate addresses
// within it for free, so the flood meters key on the /64 rather than the full
// /128, which a rotating source would trivially evade.
func ipv6Saddr64Key() []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 8, Len: 16},
		&expr.Bitwise{
			SourceRegister: 1, DestRegister: 1, Len: 16,
			Mask: []byte{
				0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			},
			Xor: make([]byte, 16),
		},
	}
}

// ipv6MeterSet builds a dynamic IPv6 meter set keyed on the /64 prefix, with the
// same one-minute element timeout as the v4 meters.
func (e *Engine) ipv6MeterSet(name string) *nftables.Set {
	set := &nftables.Set{
		Table: e.table, Name: name, KeyType: nftables.TypeIP6Addr,
		Dynamic: true, HasTimeout: true, Timeout: time.Minute,
	}
	_ = e.conn.AddSet(set, nil)
	return set
}

// synFloodRuleExprs6 is the IPv6 sibling of synFloodRuleExprs: same TCP-SYN
// match, keyed on the /64 source prefix into the v6 meter.
func (e *Engine) synFloodRuleExprs6() []expr.Any {
	exprs := append(ipv6NFProtoGuard(), []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{6}}, // TCP
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 13, Len: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x12}, Xor: []byte{0x00}},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0x02}}, // SYN only
	}...)
	exprs = append(exprs, ipv6Saddr64Key()...)
	return append(exprs,
		&expr.Dynset{
			SrcRegKey: 1, SetName: e.meterSYN6.Name, SetID: e.meterSYN6.ID, Operation: 1,
			Exprs: []expr.Any{
				&expr.Limit{Type: expr.LimitTypePkts, Rate: 25, Unit: expr.LimitTimeSecond, Burst: 100, Over: true},
			},
		},
		&expr.Verdict{Kind: expr.VerdictDrop},
	)
}

// udpFloodRuleExprs6 is the IPv6 sibling of udpFloodRuleExprs.
func (e *Engine) udpFloodRuleExprs6(rate uint64, burst uint32) []expr.Any {
	exprs := append(ipv6NFProtoGuard(), []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{17}}, // UDP
	}...)
	exprs = append(exprs, ipv6Saddr64Key()...)
	return append(exprs,
		&expr.Dynset{
			SrcRegKey: 1, SetName: e.meterUDP6.Name, SetID: e.meterUDP6.ID, Operation: 1,
			Exprs: []expr.Any{
				&expr.Limit{Type: expr.LimitTypePkts, Rate: rate, Unit: expr.LimitTimeSecond, Burst: burst, Over: true},
			},
		},
		&expr.Verdict{Kind: expr.VerdictDrop},
	)
}

// connMeterRuleExprs6 is the IPv6 sibling of connMeterRuleExprs. The exempt
// lookup matches the full v6 source (exempt ranges are CIDRs); the meter keys on
// the /64 prefix.
func (e *Engine) connMeterRuleExprs6(rate uint64, burst uint32) []expr.Any {
	core := []expr.Any{
		&expr.Ct{Register: 1, SourceRegister: false, Key: expr.CtKeySTATE},
		&expr.Bitwise{
			SourceRegister: 1, DestRegister: 1, Len: 4,
			Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitNEW),
			Xor:  binaryutil.NativeEndian.PutUint32(0),
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
	}
	core = append(core, ipv6Saddr64Key()...)
	core = append(core,
		&expr.Dynset{
			SrcRegKey: 1, SetName: e.meterConn6.Name, SetID: e.meterConn6.ID, Operation: 1,
			Exprs: []expr.Any{
				&expr.Limit{Type: expr.LimitTypePkts, Rate: rate, Unit: expr.LimitTimeMinute, Burst: burst, Over: true},
			},
		},
		&expr.Verdict{Kind: expr.VerdictDrop},
	)
	if e.setDOSExempt6 != nil {
		core = append(e.dosExemptV6Lookup(1), core...)
	}
	return append(ipv6NFProtoGuard(), core...)
}

// synFloodRuleExprs builds the expression list for the per-IP SYN flood
// rate-limit rule. The rule is intentionally NOT exempt-aware: SYN flood
// protection targets TCP half-open storms and is applied without a dos_exempt
// guard (unlike connection meters).
func (e *Engine) synFloodRuleExprs() []expr.Any {
	return append(ipv4NFProtoGuard(), []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{6}}, // TCP
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 13, Len: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x12}, Xor: []byte{0x00}},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0x02}}, // SYN only
		// Load source IP for per-IP metering
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
		&expr.Dynset{
			SrcRegKey: 1,
			SetName:   e.meterSYN.Name,
			SetID:     e.meterSYN.ID,
			Operation: 1, // NFT_DYNSET_OP_UPDATE
			Exprs: []expr.Any{
				&expr.Limit{Type: expr.LimitTypePkts, Rate: 25, Unit: expr.LimitTimeSecond, Burst: 100, Over: true},
			},
		},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}...)
}

// udpFloodRuleExprs builds the expression list for the per-IP UDP flood
// rate-limit rule. Like synFloodRuleExprs, this rule carries no dos_exempt
// guard.
func (e *Engine) udpFloodRuleExprs(rate uint64, burst uint32) []expr.Any {
	return append(ipv4NFProtoGuard(), []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{17}}, // UDP
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
		&expr.Dynset{
			SrcRegKey: 1,
			SetName:   e.meterUDP.Name,
			SetID:     e.meterUDP.ID,
			Operation: 1,
			Exprs: []expr.Any{
				&expr.Limit{Type: expr.LimitTypePkts, Rate: rate, Unit: expr.LimitTimeSecond, Burst: burst, Over: true},
			},
		},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}...)
}

// connMeterRuleExprs builds the expression list for the per-IP new-connection
// rate-limit rule. When setDOSExempt is non-nil, an inverted source-set lookup
// is prepended so sources in dos_exempt_nets bypass the rule entirely.
//
// Register-reuse safety: dosExemptV4Lookup writes saddr into reg 1. The
// following Ct and Payload exprs reload reg 1 with ct-state and saddr
// respectively, so the exempt check can never interfere with the meter logic.
func (e *Engine) connMeterRuleExprs(rate uint64, burst uint32) []expr.Any {
	exprs := []expr.Any{
		&expr.Ct{Register: 1, SourceRegister: false, Key: expr.CtKeySTATE},
		&expr.Bitwise{
			SourceRegister: 1, DestRegister: 1, Len: 4,
			Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitNEW),
			Xor:  binaryutil.NativeEndian.PutUint32(0),
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
		// Load source IP for per-IP metering
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
		&expr.Dynset{
			SrcRegKey: 1,
			SetName:   e.meterConn.Name,
			SetID:     e.meterConn.ID,
			Operation: 1,
			Exprs: []expr.Any{
				&expr.Limit{Type: expr.LimitTypePkts, Rate: rate, Unit: expr.LimitTimeMinute, Burst: burst, Over: true},
			},
		},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}
	if e.setDOSExempt != nil {
		exprs = append(e.dosExemptV4Lookup(1), exprs...)
	}
	// The IPv4 family guard must precede the exempt lookup, which also loads an
	// IPv4 network-header source and would otherwise misread IPv6 packets.
	return append(ipv4NFProtoGuard(), exprs...)
}

// connlimitRuleExprs builds the expression list for the per-IP concurrent
// connection limit rule. When setDOSExempt is non-nil, an inverted source-set
// lookup is prepended so sources in dos_exempt_nets bypass the rule.
func (e *Engine) connlimitRuleExprs(limit uint32) []expr.Any {
	exprs := []expr.Any{
		&expr.Ct{Register: 1, SourceRegister: false, Key: expr.CtKeySTATE},
		&expr.Bitwise{
			SourceRegister: 1, DestRegister: 1, Len: 4,
			Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitNEW),
			Xor:  binaryutil.NativeEndian.PutUint32(0),
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
		&expr.Dynset{
			SrcRegKey: 1,
			SetName:   e.meterConnlim.Name,
			SetID:     e.meterConnlim.ID,
			Operation: 1,
			Exprs: []expr.Any{
				&expr.Connlimit{Count: limit, Flags: 1}, // 1 = over
			},
		},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}
	if e.setDOSExempt != nil {
		exprs = append(e.dosExemptV4Lookup(1), exprs...)
	}
	// The IPv4 family guard must precede the exempt lookup, which also loads an
	// IPv4 network-header source and would otherwise misread IPv6 packets.
	return append(ipv4NFProtoGuard(), exprs...)
}

// addCFWhitelistRule adds an accept rule for Cloudflare IPs on TCP ports 80 and 443.
// Equivalent to: ip saddr @cf_whitelist tcp dport {80, 443} accept
func (e *Engine) addCFWhitelistRule(set *nftables.Set, ipv6 bool) {
	if set == nil {
		return
	}
	for _, port := range []uint16{80, 443} {
		e.conn.AddRule(&nftables.Rule{
			Table: e.table,
			Chain: e.chainIn,
			Exprs: cfWhitelistRuleExprs(set, ipv6, port),
		})
	}
}

// cfWhitelistRuleExprs builds the expression list for one Cloudflare whitelist
// accept rule: <family> saddr @set tcp dport <port> accept. The NFPROTO guard
// must precede the raw network-header source load: without it the v4 load also
// runs on IPv6 packets, where offset 12 reads bytes 4..7 of the IPv6 source,
// so a colliding IPv6 address would be accepted ahead of the block rules.
func cfWhitelistRuleExprs(set *nftables.Set, ipv6 bool, port uint16) []expr.Any {
	var exprs []expr.Any
	if ipv6 {
		exprs = append(ipv6NFProtoGuard(),
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 8, Len: 16},
		)
	} else {
		exprs = append(ipv4NFProtoGuard(),
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
		)
	}
	return append(exprs,
		&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{6}}, // TCP
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(port)},
		&expr.Verdict{Kind: expr.VerdictAccept},
	)
}

func buildFamilyPortRuleExprs(nfproto byte, port int, tcp bool) []expr.Any {
	proto := byte(6) // TCP
	if !tcp {
		proto = 17 // UDP
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nfproto}},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(portU16(port))},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

// buildOutAllowExprs builds one destination-scoped outbound accept rule:
// nfproto guard, TCP, destination address, destination port range, accept.
//
// The neighbouring buildPortAllowExprs matches the SOURCE address because it
// serves the input chain. This rule serves the output chain and matches the
// DESTINATION, at offset 16 for IPv4 and 24 for IPv6.
//
// Returns nil when the rule cannot be expressed -- an unparseable destination,
// or an IPv6 destination while dual-stack filtering is off. Callers must emit
// nothing rather than a rule matching more than the operator asked for.
func buildOutAllowExprs(r OutAllowRule, ipv6Enabled bool) []expr.Any {
	network, err := ParseOutAllowDst(r.Dst)
	if err != nil {
		return nil
	}
	if !validOutAllowRange(r) {
		return nil
	}

	var (
		exprs  []expr.Any
		addr   net.IP
		mask   net.IPMask
		offset uint32
		length uint32
	)
	if ip4 := network.IP.To4(); ip4 != nil {
		exprs, addr, mask, offset, length = ipv4NFProtoGuard(), ip4, network.Mask, 16, 4
	} else {
		if !ipv6Enabled {
			return nil
		}
		exprs, addr, mask, offset, length = ipv6NFProtoGuard(), network.IP.To16(), network.Mask, 24, 16
	}

	exprs = append(exprs,
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{6}}, // TCP
	)

	// A zero-length prefix means every destination, and the honest encoding of
	// that is no address match at all rather than a compare against nothing.
	exprs = append(exprs, networkMatchExprs(addr, mask, offset, length)...)

	return append(exprs,
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpGte, Register: 1, Data: binaryutil.BigEndian.PutUint16(portU16(r.PortStart))},
		&expr.Cmp{Op: expr.CmpOpLte, Register: 1, Data: binaryutil.BigEndian.PutUint16(portU16(r.PortEnd))},
		&expr.Verdict{Kind: expr.VerdictAccept},
	)
}

// networkMatchExprs matches the network-header address at offset against
// addr/mask: a load, a mask when the prefix is shorter than the address, and
// a compare. A zero-length prefix matches every address and emits nothing.
func networkMatchExprs(addr net.IP, mask net.IPMask, offset, length uint32) []expr.Any {
	ones, _ := mask.Size()
	if ones == 0 {
		return nil
	}
	exprs := []expr.Any{&expr.Payload{
		DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length,
	}}
	if ones < int(length)*8 {
		exprs = append(exprs, &expr.Bitwise{
			SourceRegister: 1, DestRegister: 1, Len: length,
			Mask: mask, Xor: make([]byte, length),
		})
	}
	return append(exprs, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: addr.Mask(mask)})
}

// protocolAllowRuleExprs renders firewall.protocol_allow: per peer, an input
// accept on the source and an output accept on the destination, plus one
// output accept per family to each multicast group the protocol advertises
// to. Inbound advertisements to a group come from a peer and match the
// source rule. An unknown protocol, an unparseable or world-wide peer, and an
// IPv6 peer while dual-stack filtering is off render nothing: validation
// reports the first three, and the family bypass already passes IPv6.
func protocolAllowRuleExprs(rules []ProtocolAllowRule, ipv6Enabled bool) (input, output [][]expr.Any) {
	type groupKey struct {
		proto  byte
		family byte
	}
	grouped := make(map[groupKey]bool)
	var groups [][]expr.Any
	match := func(proto, family byte, addr net.IP, mask net.IPMask, offset, length uint32) []expr.Any {
		exprs := []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
		}
		exprs = append(exprs, networkMatchExprs(addr, mask, offset, length)...)
		return append(exprs, &expr.Verdict{Kind: expr.VerdictAccept})
	}
	for _, r := range rules {
		p, known := allowedProtocols[r.Protocol]
		if !known {
			continue
		}
		for _, peer := range r.Peers {
			network, err := ParseOutAllowDst(peer)
			if err != nil {
				continue
			}
			if ones, _ := network.Mask.Size(); ones == 0 {
				continue
			}
			family, addr, srcOffset, dstOffset, length := byte(2), network.IP.To4(), uint32(12), uint32(16), uint32(4)
			if addr == nil {
				if !ipv6Enabled {
					continue
				}
				family, addr, srcOffset, dstOffset, length = 10, network.IP.To16(), 8, 24, 16
			}
			input = append(input, match(p.number, family, addr, network.Mask, srcOffset, length))
			output = append(output, match(p.number, family, addr, network.Mask, dstOffset, length))
			if grouped[groupKey{p.number, family}] {
				continue
			}
			grouped[groupKey{p.number, family}] = true
			for _, group := range p.groups {
				if (group.To4() != nil) == (family == 2) {
					bits := int(length) * 8
					groups = append(groups, match(p.number, family, group, net.CIDRMask(bits, bits), dstOffset, length))
				}
			}
		}
	}
	return input, append(output, groups...)
}

// inAllowRuleExprs renders firewall.tcp_in_allow: per source, an input accept
// on that source and the entry's destination port. InAllowRule.Networks
// decides which sources render; a rule wider than the operator asked for
// must never be the fallback.
func inAllowRuleExprs(rules []InAllowRule, ipv6Enabled bool) [][]expr.Any {
	var out [][]expr.Any
	for _, r := range rules {
		for _, network := range r.Networks(ipv6Enabled) {
			exprs, addr, offset, length := ipv4NFProtoGuard(), network.IP.To4(), uint32(12), uint32(4)
			if addr == nil {
				exprs, addr, offset, length = ipv6NFProtoGuard(), network.IP.To16(), 8, 16
			}
			exprs = append(exprs,
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{6}}, // TCP
			)
			exprs = append(exprs, networkMatchExprs(addr, network.Mask, offset, length)...)
			out = append(out, append(exprs,
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(portU16(r.Port))},
				&expr.Verdict{Kind: expr.VerdictAccept},
			))
		}
	}
	return out
}

// validOutAllowRange mirrors the config validator so a rule that slipped past
// validation still emits nothing rather than a range that matches everything.
func validOutAllowRange(r OutAllowRule) bool {
	return r.PortStart >= 1 && r.PortStart <= 65535 &&
		r.PortEnd >= 1 && r.PortEnd <= 65535 &&
		r.PortStart <= r.PortEnd
}

func familyBypassRuleExprs(nfproto byte) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nfproto}},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

func (e *Engine) addPortAcceptRule(port int, tcp bool, nfproto byte) {
	e.conn.AddRule(&nftables.Rule{
		Table: e.table,
		Chain: e.chainIn,
		Exprs: buildFamilyPortRuleExprs(nfproto, port, tcp),
	})
}

func (e *Engine) addPortRangeAcceptRule(startPort, endPort int, tcp bool, nfproto byte) {
	proto := byte(6)
	if !tcp {
		proto = 17
	}
	e.conn.AddRule(&nftables.Rule{
		Table: e.table,
		Chain: e.chainIn,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nfproto}},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
			// Load dest port once, check range
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Cmp{Op: expr.CmpOpGte, Register: 1, Data: binaryutil.BigEndian.PutUint16(portU16(startPort))},
			&expr.Cmp{Op: expr.CmpOpLte, Register: 1, Data: binaryutil.BigEndian.PutUint16(portU16(endPort))},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})
}

func (e *Engine) addOutboundPortRule(port int, tcp bool, nfproto byte) {
	e.conn.AddRule(&nftables.Rule{
		Table: e.table,
		Chain: e.chainOut,
		Exprs: buildFamilyPortRuleExprs(nfproto, port, tcp),
	})
}

// --- Public API ---

// BlockIP adds an IP to the blocked set with optional timeout.
// timeout 0 = permanent block.
//
// Thin wrapper over BlockIPOutcome that discards the outcome. Existing
// callers that only need success/error semantics keep working; auto-
// response callers should use BlockIPOutcome so they can suppress local
// side effects (state mutation, AUTO-BLOCK alert) when the kernel was
// not actually touched.
func (e *Engine) BlockIP(ip string, reason string, timeout time.Duration) error {
	_, err := e.BlockIPOutcome(ip, reason, timeout)
	return err
}

// BlockIPOutcome is the AUTO-RESPONSE entry point. It performs the same
// guards, verdict-callback consultation, and dry-run gating as BlockIP,
// but additionally reports which path was taken via BlockOutcome so the
// caller can decide whether to record local state. See the BlockOutcome
// godoc for the meaning of each return value.
//
// Operator-initiated commands (csm firewall block, Web UI manual block) must
// call BlockIPForce instead, which skips the dry-run gate unconditionally.
func (e *Engine) BlockIPOutcome(ip string, reason string, timeout time.Duration) (outcome BlockOutcome, resultErr error) {
	return e.BlockIPOutcomeWithFindingID(ip, reason, timeout, "")
}

// BlockIPOutcomeWithFindingID preserves the originating audit identity across
// every automatic outcome without changing the block policy or result.
func (e *Engine) BlockIPOutcomeWithFindingID(ip, reason string, timeout time.Duration, findingID string) (outcome BlockOutcome, resultErr error) {
	return e.BlockIPRequest(ActionRequest{Operation: "block", Target: ip, Reason: reason, TTL: timeout, FindingID: findingID, Automatic: true, Actor: string(actionlog.Daemon)}, nil)
}

func (e *Engine) blockIPOutcomeRequest(req ActionRequest, budget *ScanAdmission) (outcome BlockOutcome, resultErr error) {
	ip, reason, timeout, findingID := req.Target, req.Reason, req.TTL, req.FindingID
	defer func() {
		if !req.op.done() && (e.shouldLegacyOutcome(resultErr) || resultErr == nil && outcome != BlockOutcomeLive) {
			recordBlockOutcome(ip, reason, req.Source, timeout, outcome, resultErr, false, findingID)
		}
	}()

	canonical, err := canonicalFirewallIP(ip)
	if err != nil {
		return BlockOutcomeNoop, err
	}
	ip = canonical

	// Soft-allow gate: an automatic block must never re-add an operator
	// full-IP/port allow or a verified-bot range to blocked_ips. The nftables
	// input chain drops @blocked_ips before it accepts operator allows, so the
	// only safe fix is to keep the IP out of the blocked set. Checked before
	// the local validation guards so a soft-allowed IP is skipped cleanly even
	// when the deny limit is full. Operator `firewall deny` uses BlockIPForce,
	// which never reaches this path, so an explicit deny still overrides a
	// soft-allow.
	if e.AutoBlockSoftAllowed(ip) {
		e.logAutoBlockSoftAllowed(ip)
		return BlockOutcomeAllowlisted, nil
	}

	// Local safety checks always run before consulting the external callback.
	// The callback can downgrade a block decision, but it cannot bypass
	// malformed-IP, IPv6-disabled, infra-IP, or block-limit guards.
	alreadyBlocked, err := e.validateBlockIP(ip, timeout, true)
	if err != nil {
		return BlockOutcomeNoop, err
	}
	if alreadyBlocked {
		return BlockOutcomeNoop, nil
	}

	// Verdict gate: consult the panel after local validation and before the
	// dry-run gate so that an "allow" verdict short-circuits everything.
	// Fail-open: errors proceed with the default block. Nil callback skips
	// the gate entirely.
	if asker := e.verdictAskerFn(); asker != nil {
		v, tenant, note, verr := asker(e.verdictContext(), ip, reason)
		switch {
		case verr != nil:
			fmt.Fprintf(os.Stderr, "[%s] verdict callback failed for %s: %v - proceeding with default block\n",
				time.Now().Format("2006-01-02 15:04:05"), ip, verr)
		case v == "allow":
			fmt.Fprintf(os.Stderr, "[%s] verdict callback returned allow for %s (tenant=%q note=%q) - not blocking\n",
				time.Now().Format("2006-01-02 15:04:05"), ip, tenant, note)
			return BlockOutcomeAllowed, nil
		case tenant != "" || note != "":
			fmt.Fprintf(os.Stderr, "[%s] verdict callback returned block for %s (tenant=%q note=%q) - proceeding with default block\n",
				time.Now().Format("2006-01-02 15:04:05"), ip, tenant, note)
		}
		// "block" / empty / error -> proceed with default flow.
	}

	if e.AutoBlockSoftAllowed(ip) {
		e.logAutoBlockSoftAllowed(ip)
		return BlockOutcomeAllowlisted, nil
	}

	// Dry-run gate: the daemon callback reads the current daemon config at
	// call time so a SIGHUP takes effect without a daemon restart. Nil
	// callback means live.
	if e.autoResponseDryRunEnabled() {
		fmt.Fprintf(os.Stderr, "[%s] auto_response dry_run: would have blocked %s (%s)\n",
			time.Now().Format("2006-01-02 15:04:05"), ip, reason)
		e.recordDryRunBlock(ip, reason, timeout)
		return BlockOutcomeDryRun, nil
	}
	if e.autoBlockVerifiedRange(ip) {
		e.logAutoBlockSoftAllowed(ip)
		return BlockOutcomeAllowlisted, nil
	}
	lockedOutcome, err := e.blockIPLockedRequest(ip, reason, timeout, true, true, req, budget)
	if err != nil {
		return lockedOutcome, err
	}
	if lockedOutcome == BlockOutcomeAllowlisted {
		e.logAutoBlockSoftAllowed(ip)
		return BlockOutcomeAllowlisted, nil
	}
	return lockedOutcome, nil
}

func (e *Engine) autoResponseDryRunEnabled() bool {
	e.mu.Lock()
	fn := e.dryRunEnabled
	e.mu.Unlock()
	return fn != nil && fn()
}

// BlockIPForce adds an IP to the blocked set unconditionally, bypassing the
// auto_response.dry_run gate. Use this for operator-initiated commands (CLI,
// Web UI manual block) where the operator has explicitly decided to block.
// source names the operator's channel; a free-text reason cannot.
func (e *Engine) BlockIPForce(ip, reason, source string, timeout time.Duration) (resultErr error) {
	op := e.newOp()
	defer func() {
		if e.legacyOutcome(op, resultErr) {
			recordBlockOutcome(ip, reason, source, timeout, BlockOutcomeLive, resultErr, true, "")
		}
	}()
	_, err := e.blockIPLockedRequest(ip, reason, timeout, false, false,
		ActionRequest{Operation: "block", Target: ip, Reason: reason, TTL: timeout, Source: source, op: op}, nil)
	return err
}

// BlockIPForcePreserveLifetime is the Web UI timed-block path. The guard
// and replacement share the engine lock, including concurrent CLI promotions.
func (e *Engine) BlockIPForcePreserveLifetime(ip, reason, source string, timeout time.Duration) (resultErr error) {
	op := e.newOp()
	defer func() {
		if e.legacyOutcome(op, resultErr) {
			recordBlockOutcome(ip, reason, source, timeout, BlockOutcomeLive, resultErr, true, "")
		}
	}()
	_, err := e.blockIPLockedRequestGuarded(ip, reason, timeout, false, false,
		ActionRequest{Operation: "block", Target: ip, Reason: reason, TTL: timeout, Source: source, op: op}, nil, true)
	return err
}

// PromoteToPermanentBlock makes a standing temporary block permanent.
func (e *Engine) PromoteToPermanentBlock(ip, reason string) error {
	return e.PromoteToPermanentBlockWithFindingID(ip, reason, "")
}

func (e *Engine) PromoteToPermanentBlockWithFindingID(ip, reason, findingID string) error {
	_, err := e.LengthenBlockWithFindingID(ip, reason, findingID, 0)
	return err
}

// LengthenBlockWithFindingID replaces a standing block's deadline. A timed
// request leaves longer and permanent rows alone. Non-positive lifetimes
// retain the permanent promotion used by the compatibility methods.
func (e *Engine) LengthenBlockWithFindingID(ip, reason, findingID string, timeout time.Duration) (outcome BlockOutcome, resultErr error) {
	return e.lengthenBlock(ip, reason, findingID, timeout, nil)
}

// LengthenBlockIfUnchanged extends a verified automatic row only while it
// still belongs to the same decision and the current block policy allows it.
func (e *Engine) LengthenBlockIfUnchanged(row BlockedEntry, reason, findingID string, timeout time.Duration) (BlockOutcome, error) {
	if !row.Automatic || timeout <= 0 || e.autoResponseDryRunEnabled() || e.AutoBlockSoftAllowed(row.IP) {
		return BlockOutcomeNoop, nil
	}
	return e.lengthenBlock(row.IP, reason, findingID, timeout, &row)
}

func (e *Engine) lengthenBlock(ip, reason, findingID string, timeout time.Duration, expected *BlockedEntry) (outcome BlockOutcome, resultErr error) {
	timeout = max(timeout, 0)
	source := InferProvenance("permblock", reason)
	op := e.newOp()
	defer func() {
		if (outcome == BlockOutcomeLive || resultErr != nil) && e.legacyOutcome(op, resultErr) {
			recordFirewallFindingResult("permblock", ip, reason, source, timeout, actionlog.Applied, resultErr, findingID)
		}
	}()

	canonical, err := canonicalFirewallIP(ip)
	if err != nil {
		return BlockOutcomeNoop, err
	}
	ip = canonical
	e.mu.Lock()
	defer e.mu.Unlock()

	if err = e.blockProtectionLocked(net.ParseIP(ip), ip); err != nil {
		return BlockOutcomeNoop, err
	}
	targetSet, key, err := e.resolveIPSet(ip, e.setBlocked, e.setBlocked6)
	if err != nil {
		return BlockOutcomeNoop, err
	}
	prior, active, err := e.blockPlanningStatesLocked()
	if err != nil {
		return BlockOutcomeNoop, err
	}
	entry, found := blockedStateEntry(active, ip)
	if !found || entry.Unverified {
		return BlockOutcomeNoop, fmt.Errorf("cannot promote %s: not currently blocked", ip)
	}
	if expected != nil && (!SameBlockedEntry(entry, *expected) || e.operatorSoftAllowedLocked(ip)) {
		return BlockOutcomeNoop, ErrBlockChanged
	}
	if entry.ActionID != "" {
		return BlockOutcomeNoop, fmt.Errorf("cannot promote %s: %w", ip, ErrAdmissionOwnsBlock)
	}
	if timeout > 0 {
		expiresAt := e.leaseNowLocked().Add(timeout)
		if entry.ExpiresAt.IsZero() || !entry.ExpiresAt.Before(expiresAt) {
			return BlockOutcomeNoop, nil
		}
		if err := e.saveLeaseLocked(); err != nil {
			return BlockOutcomeNoop, fmt.Errorf("saving block lease: %w", err)
		}
		entry.ExpiresAt = expiresAt
		// A row already marked keeps its start: that moves too.
		at := entry.Held.At
		if at.IsZero() {
			at = e.leaseNowLocked()
		}
		entry.Held = e.heldStampLocked(at, expiresAt)
	} else {
		if !entry.ExpiresAt.IsZero() && e.cfg != nil && e.cfg.DenyIPLimit > 0 {
			perm, _, _, ok := e.livePermTempCountsLocked(active)
			if !ok {
				perm = countPermanentBlockedEntries(active)
			}
			if perm >= e.cfg.DenyIPLimit {
				return BlockOutcomeNoop, fmt.Errorf("permanent deny limit reached (%d)", e.cfg.DenyIPLimit)
			}
		}
		entry.ExpiresAt = time.Time{}
		entry.Automatic, entry.LoginSpray = false, false
	}
	entry.IP, entry.Reason = ip, reason
	if entry.Source == "" {
		entry.Source = SourceSystem
	}
	next := copyFirewallState(prior)
	upsertBlockedEntryInState(&next, entry)
	req := ActionRequest{Operation: "promote", Target: ip, Reason: reason, FindingID: findingID, TTL: timeout, Automatic: timeout > 0 || findingID != ""}
	if e.lifecycle != nil {
		err := e.runDurableLocked(req, nil, next)
		if err != nil && !errors.Is(err, ErrActionAuditPending) {
			return BlockOutcomeNoop, err
		}
		return BlockOutcomeLive, err
	}

	req.Source, req.op = entry.Source, op
	act, beginErr := e.beginActionLocked(req, "", prior, next)
	if beginErr != nil {
		return BlockOutcomeNoop, beginErr
	}
	defer act.finishFailure(&resultErr)
	if err := e.persistFirewallIntent(prior, next); err != nil {
		return BlockOutcomeNoop, fmt.Errorf("persisting block promotion for %s: %w", ip, err)
	}
	rollback := func(err error) (BlockOutcome, error) {
		return BlockOutcomeNoop, errors.Join(err, act.restored(e.restoreBlockStateAfterFailureLocked(prior, ip)))
	}
	var kernelTTL time.Duration
	if timeout > 0 {
		var ok bool
		if kernelTTL, ok = blockTimeout(entry.ExpiresAt, e.leaseNowLocked()); !ok {
			return rollback(errors.New("lengthened block expired before send"))
		}
	}
	// A plain add on an existing key leaves its old timeout in place.
	if err := e.conn.SetDeleteElements(targetSet, []nftables.SetElement{{Key: key}}); err != nil {
		return rollback(fmt.Errorf("promoting %s: delete timed element: %w", ip, err))
	}
	if err := e.conn.SetAddElements(targetSet, []nftables.SetElement{{Key: key, Timeout: kernelTTL}}); err != nil {
		return rollback(fmt.Errorf("promoting %s: re-add element: %w", ip, err))
	}
	if err := act.flushed(e.conn.Flush()); err != nil {
		return rollback(fmt.Errorf("promoting %s: flush: %w", ip, err))
	}
	source = entry.Source
	e.legacyFileAuditLocked(op, "permblock", ip, reason, entry.Source, timeout)
	return BlockOutcomeLive, act.finish(nil)
}

// recordDryRunBlock persists a dry-run record through the daemon-installed
// recorder so operators can review the count via /api/v1/status.
// No-op when no recorder is installed.
func (e *Engine) recordDryRunBlock(ip, reason string, timeout time.Duration) {
	e.mu.Lock()
	recorder := e.dryRunRecorder
	e.mu.Unlock()
	if recorder != nil {
		recorder(ip, reason, timeout)
	}
}

func (e *Engine) blockIPLockedRequest(ip string, reason string, timeout time.Duration, skipExisting bool, enforceSoftAllow bool, req ActionRequest, budget *ScanAdmission) (BlockOutcome, error) {
	return e.blockIPLockedRequestGuarded(ip, reason, timeout, skipExisting, enforceSoftAllow, req, budget, false)
}

func (e *Engine) blockIPLockedRequestGuarded(ip string, reason string, timeout time.Duration, skipExisting bool, enforceSoftAllow bool, req ActionRequest, budget *ScanAdmission, preserveLifetime bool) (BlockOutcome, error) {
	canonical, err := canonicalFirewallIP(ip)
	if err != nil {
		return BlockOutcomeNoop, err
	}
	ip = canonical

	e.mu.Lock()
	defer e.mu.Unlock()

	return e.blockIPRequestLocked(ip, reason, timeout, skipExisting, enforceSoftAllow, req, budget, preserveLifetime, nil)
}

// blockIPRequestLocked runs with e.mu held, including snapshot-checked undo.
func (e *Engine) blockIPRequestLocked(ip string, reason string, timeout time.Duration, skipExisting bool, enforceSoftAllow bool, req ActionRequest, budget *ScanAdmission, preserveLifetime bool, restore *BlockedEntry) (outcome BlockOutcome, resultErr error) {
	if req.op != nil && req.Target != ip {
		req.op.auditTarget = req.Target
	}
	req.Target = ip
	req = normalizeActionRequest(req)
	if found, replayErr := e.replayActionLocked(req); found || replayErr != nil {
		return BlockOutcomeNoop, replayErr
	}
	if readyErr := e.lifecycleReadyLocked(); readyErr != nil {
		return BlockOutcomeNoop, readyErr
	}

	priorState, policyState, readErr := e.blockPlanningStatesLocked()
	if readErr != nil {
		return BlockOutcomeNoop, readErr
	}
	if preserveLifetime && timeout > 0 {
		if e.stateReadErr != nil {
			return BlockOutcomeNoop, e.stateReadErr
		}
		// A legacy lifetime or failed kernel probe must not mask the address
		// refusal. Capacity checks still follow lifetime checks for usable IPs.
		if isUnblockableAddress(ip) {
			return BlockOutcomeNoop, ipProtectedErrorf("refusing to block non-routable address: %s", ip)
		}
		if entry, found := blockedStateEntry(policyState, ip); found {
			if entry.ExpiresAt.IsZero() {
				return BlockOutcomeNoop, ErrPermanentBlock
			}
			if entry.ExpiresAt.Sub(e.leaseNowLocked()) > timeout {
				return BlockOutcomeNoop, ErrLongerBlock
			}
		} else {
			set, key, err := e.resolveIPSet(ip, e.setBlocked, e.setBlocked6)
			if err != nil {
				return BlockOutcomeNoop, err
			}
			live, temporary, classified := e.liveBlockElementKindLocked(set, key)
			if !classified {
				return BlockOutcomeNoop, fmt.Errorf("cannot verify existing block lifetime for %s", ip)
			}
			if live && !temporary {
				return BlockOutcomeNoop, ErrPermanentBlock
			}
		}
	}

	// Safety, capacity, eviction and the resulting state share one snapshot.
	if enforceSoftAllow && (ipSetIndexContains(e.allowedIPIndex, ip) || ipSetIndexContains(e.portAllowedIndex, ip)) {
		return BlockOutcomeAllowlisted, nil
	}

	targetSet, key, alreadyBlocked, evictTempIP, err := e.blockIPTargetFromStates(ip, timeout, skipExisting, policyState, priorState)
	if err != nil {
		return BlockOutcomeNoop, err
	}
	if alreadyBlocked {
		return BlockOutcomeNoop, nil
	}

	// Persist to state BEFORE adding the kernel element. state.json is the
	// seed source on the next Apply, so a crash after this point but before the
	// kernel add leaves a durable record that Apply re-applies. The previous
	// ordering (kernel first, then state) left a window where a process kill
	// produced a permanent kernel block with no state row: it never expired
	// (timeout 0) yet a later state-seeded Apply would silently drop it.
	// Zero ExpiresAt means permanent.
	at := e.leaseNowLocked()
	entry := BlockedEntry{
		IP:        ip,
		Reason:    reason,
		Source:    req.blockEntrySource(),
		BlockedAt: at,
	}
	if timeout > 0 {
		entry.ExpiresAt = at.Add(timeout)
	}
	entry.Held = e.heldStampLocked(at, entry.ExpiresAt)
	auditSource := entry.Source
	if restore != nil {
		// The restored deadline is on the held clock only if it was set there.
		entry.Held.Until = restore.Held.Until
		entry.ExpiresAt = restore.ExpiresAt
		entry.Source = restore.Source
		if entry.Source == "" {
			entry.Source = InferProvenance("block", restore.Reason)
		}
	}
	expiresAt := entry.ExpiresAt
	entry.Automatic = req.Automatic && !expiresAt.IsZero()
	entry.LoginSpray = req.LoginSpray && entry.Automatic

	var evictSet *nftables.Set
	var evictKey []byte
	if evictTempIP != "" {
		evictSet, evictKey, err = e.resolveIPSet(evictTempIP, e.setBlocked, e.setBlocked6)
		if err != nil {
			return BlockOutcomeNoop, fmt.Errorf("resolving temp block eviction target %s: %w", evictTempIP, err)
		}
	}

	// A forced block over an address that is already blocked changes the
	// timeout (deny over an auto-block, tempban over a permanent deny).
	// nf_tables treats NEWSETELEM without NLM_F_EXCL on an existing key as
	// an acknowledged no-op that keeps the old timeout, so the element must be
	// deleted and re-added in the same batch, as PromoteToPermanentBlock does;
	// otherwise state.json and every CSM surface disagree with the kernel.
	replaceExisting := !skipExisting && firewallStateHasBlocked(policyState, ip)
	if !skipExisting && !replaceExisting {
		// State is normally written before the kernel batch, but older builds
		// and partial recovery can leave a live kernel element without a state
		// row. A plain add would be acknowledged without replacing its timeout,
		// recreating the state/kernel drift this path is meant to repair.
		live, liveErr := e.isBlockedLiveLocked(ip)
		if liveErr != nil {
			return BlockOutcomeNoop, fmt.Errorf("checking existing block for %s: %w", ip, liveErr)
		}
		replaceExisting = live
	}
	nextState := copyFirewallState(priorState)
	if evictTempIP != "" {
		removeBlockedIPFromState(&nextState, evictTempIP)
	}
	upsertBlockedEntryInState(&nextState, entry)
	// A new deadline may use a forward-ratcheted lease. Save its clock
	// before either intent so a crash cannot restore more than authorized.
	if !expiresAt.IsZero() {
		if err := e.saveLeaseLocked(); err != nil {
			return BlockOutcomeNoop, fmt.Errorf("saving block lease: %w", err)
		}
	}
	if e.lifecycle != nil {
		plan := FirewallAction{Request: req, Budget: budget, After: nextState}
		if evictTempIP != "" {
			for _, row := range priorState.Blocked {
				if row.IP == evictTempIP {
					plan.Members = []ActionMember{{Request: req, Budget: budget, Victims: []BlockedEntry{row}}}
					break
				}
			}
		}
		if _, err := e.runDurablePlanLocked(plan); err != nil {
			if errors.Is(err, ErrActionAuditPending) {
				return BlockOutcomeLive, err
			}
			return BlockOutcomeNoop, err
		}
		return BlockOutcomeLive, nil
	}

	req.Reason, req.TTL = reason, timeout
	if restore != nil {
		// The row retains its spray eviction priority. Its restoration
		// is an operator decision even when the row was automatic.
		req.Automatic, req.LoginSpray = false, false
	}
	act, beginErr := e.beginActionLocked(req, evictTempIP, priorState, nextState)
	if beginErr != nil {
		return BlockOutcomeNoop, beginErr
	}
	defer act.finishFailure(&resultErr)
	if err := e.persistFirewallIntent(priorState, nextState); err != nil {
		return BlockOutcomeNoop, fmt.Errorf("persisting block for %s: %w", ip, err)
	}

	if !expiresAt.IsZero() {
		var ok bool
		if timeout, ok = blockTimeout(expiresAt, e.leaseNowLocked()); !ok {
			restoreErr := act.restored(e.restoreBlockStateAfterFailureLocked(priorState, ip))
			return BlockOutcomeNoop, errors.Join(errors.New("restored block expired before send"), restoreErr)
		}
	}
	conn := e.blockMutationConn()
	elem := []nftables.SetElement{{Key: key, Timeout: timeout}}
	if replaceExisting {
		if err := conn.SetDeleteElements(targetSet, []nftables.SetElement{{Key: key}}); err != nil {
			if restoreErr := act.restored(e.restoreBlockStateAfterFailureLocked(priorState, ip)); restoreErr != nil {
				return BlockOutcomeNoop, fmt.Errorf("replacing blocked element: %w (state restore failed: %v)", err, restoreErr)
			}
			return BlockOutcomeNoop, fmt.Errorf("replacing blocked element: %w", err)
		}
	}
	if err := conn.SetAddElements(targetSet, elem); err != nil {
		if restoreErr := act.restored(e.restoreBlockStateAfterFailureLocked(priorState, ip)); restoreErr != nil {
			return BlockOutcomeNoop, fmt.Errorf("adding to blocked set: %w (state restore failed: %v)", err, restoreErr)
		}
		return BlockOutcomeNoop, fmt.Errorf("adding to blocked set: %w", err)
	}
	if evictTempIP != "" {
		if err := conn.SetDeleteElements(evictSet, []nftables.SetElement{{Key: evictKey}}); err != nil {
			if restoreErr := act.restored(e.restoreBlockStateAfterFailureLocked(priorState, ip)); restoreErr != nil {
				return BlockOutcomeNoop, fmt.Errorf("evicting temp block %s: %w (state restore failed: %v)", evictTempIP, err, restoreErr)
			}
			return BlockOutcomeNoop, fmt.Errorf("evicting temp block %s: %w", evictTempIP, err)
		}
	}
	// A lost reply can still be confirmed from the saved intent later.
	if act != nil && timeout != req.TTL {
		act.rec.AppliedTTL = &timeout
	}
	if err := act.flushed(conn.Flush()); err != nil {
		if (replaceExisting || evictSet != nil) && act.missingElement(err) {
			// state.json said blocked but the kernel had already expired the
			// replacement or eviction element, so the whole batch was rejected
			// on that delete. Retry without whichever stale delete failed.
			err = e.retryBlockAddAfterMissingElement(targetSet, elem, evictSet, evictKey, replaceExisting, expiresAt, act)
		}
		if err != nil {
			if restoreErr := act.restored(e.restoreBlockStateAfterFailureLocked(priorState, ip)); restoreErr != nil {
				return BlockOutcomeNoop, fmt.Errorf("flushing: %w (state restore failed: %v)", err, restoreErr)
			}
			return BlockOutcomeNoop, fmt.Errorf("flushing: %w", err)
		}
	}
	if evictTempIP != "" {
		e.legacyActionAuditLocked(req.op, "evict_temp", evictTempIP, evictTempReason, SourceSystem, 0)
	}
	e.legacyFileAuditLocked(req.op, "block", ip, reason, auditSource, timeout)

	return BlockOutcomeLive, act.finish(nil)
}

// A failed eviction must not leave a queued block for a later flush,
// even if the operator is working through a journal outage.
func (e *Engine) blockMutationConn() *nftables.Conn {
	if e.journalOn {
		return e.newMutationConn()
	}
	return e.conn
}

// retryBlockAddAfterMissingElement re-queues a block batch without the
// delete of an element the kernel no longer holds. Caller must hold e.mu.
func (e *Engine) retryBlockAddAfterMissingElement(targetSet *nftables.Set, elem []nftables.SetElement, evictSet *nftables.Set, evictKey []byte, replaceExisting bool, expiresAt time.Time, act *journalAction) error {
	conn := e.blockMutationConn()
	refresh := func() error {
		if !expiresAt.IsZero() {
			timeout, ok := blockTimeout(expiresAt, e.leaseNowLocked())
			if !ok {
				return errors.New("restored block expired before retry")
			}
			elem[0].Timeout = timeout
		}
		return nil
	}
	queueAdd := func() error {
		if err := refresh(); err != nil {
			return err
		}
		if err := conn.SetAddElements(targetSet, elem); err != nil {
			return fmt.Errorf("retry adding to blocked set: %w", err)
		}
		return nil
	}
	flush := func(stage string) error {
		if err := act.flushed(conn.Flush()); err != nil {
			return fmt.Errorf("%s: %w", stage, err)
		}
		return nil
	}

	if !replaceExisting {
		// The only delete in the rejected batch was the expired eviction
		// victim. Re-add the new target without repeating that stale delete.
		if err := queueAdd(); err != nil {
			return err
		}
		return flush("retry flushing block without eviction")
	}

	// First assume the replacement target expired but the eviction victim is
	// still live. Adding the target and evicting the victim remains atomic.
	if err := queueAdd(); err != nil {
		return err
	}
	if evictSet != nil {
		if err := conn.SetDeleteElements(evictSet, []nftables.SetElement{{Key: evictKey}}); err != nil {
			return fmt.Errorf("retry evicting temp block: %w", err)
		}
	}
	if err := flush("retry flushing block after missing replacement"); err == nil {
		return nil
	} else if !act.missingElement(err) {
		return err
	}

	// The eviction victim was the stale element instead. Replace the target
	// without repeating the eviction delete, keeping a live target blocked for
	// the whole atomic transaction. Validate the lease before queueing a delete.
	if err := refresh(); err != nil {
		return err
	}
	if err := conn.SetDeleteElements(targetSet, []nftables.SetElement{{Key: elem[0].Key}}); err != nil {
		return fmt.Errorf("retry deleting replacement target: %w", err)
	}
	if err := conn.SetAddElements(targetSet, elem); err != nil {
		return fmt.Errorf("retry adding to blocked set: %w", err)
	}
	if err := flush("retry flushing block without eviction"); err == nil {
		return nil
	} else if !act.missingElement(err) {
		return err
	}

	// Both deletes raced expired elements. No live target remains to preserve,
	// so an add-only transaction is the final bounded retry.
	if err := queueAdd(); err != nil {
		return err
	}
	return flush("retry flushing add-only block")
}

func (e *Engine) validateBlockIP(ip string, timeout time.Duration, skipExisting bool) (bool, error) {
	canonical, err := canonicalFirewallIP(ip)
	if err != nil {
		return false, err
	}
	ip = canonical

	e.mu.Lock()
	defer e.mu.Unlock()
	_, _, alreadyBlocked, _, err := e.blockIPTarget(ip, timeout, skipExisting)
	return alreadyBlocked, err
}

// blockPlanningStatesLocked keeps saved rows separate from active policy
// rows, both from one read. Expiry must not erase victim identity or make
// an expired row occupy a policy slot.
func (e *Engine) blockPlanningStatesLocked() (FirewallState, FirewallState, error) {
	if e.lifecycle == nil {
		state := e.loadStateFile()
		return state, state, nil
	}
	state, _, err := e.readCommittedStateLocked()
	if err != nil {
		return FirewallState{}, FirewallState{}, err
	}
	e.installCommittedCache(state)
	return state, copyFirewallState(*e.stateCache), nil
}

//nolint:unparam // keeps the result shape of blockIPTargetFromStates, which it forwards
func (e *Engine) blockIPTarget(ip string, timeout time.Duration, skipExisting bool) (*nftables.Set, []byte, bool, string, error) {
	state, policyState, err := e.blockPlanningStatesLocked()
	if err != nil {
		return nil, nil, false, "", err
	}
	return e.blockIPTargetFromStates(ip, timeout, skipExisting, policyState, state)
}

func (e *Engine) blockIPTargetFromStates(ip string, timeout time.Duration, skipExisting bool, st, victimState FirewallState) (*nftables.Set, []byte, bool, string, error) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return nil, nil, false, "", fmt.Errorf("invalid IP: %s", ip)
	}
	ip = parsed.String()

	if err := e.blockProtectionLocked(parsed, ip); err != nil {
		return nil, nil, false, "", err
	}

	targetSet, key, err := e.resolveIPSet(ip, e.setBlocked, e.setBlocked6)
	if err != nil {
		return nil, nil, false, "", err
	}

	cachedBlockMissingLive := false
	if skipExisting && firewallStateHasBlocked(st, ip) {
		// An automatic block never replaces a row an admission action
		// wrote, even one whose element is gone or unproven: the owner
		// retires it.
		if row, _ := blockedStateEntry(st, ip); row.ActionID != "" {
			return targetSet, key, true, "", nil
		}
		liveBlocked, liveErr := e.isBlockedLiveLocked(ip)
		if liveErr != nil || liveBlocked {
			// Treat a probe error as "still blocked" so we never demote a
			// cached block on transient netlink trouble. Returning nil
			// here is intentional and the conservative posture.
			return targetSet, key, true, "", nil //nolint:nilerr // intentional fail-safe on netlink probe error
		}
		cachedBlockMissingLive = true
	}

	// Enforce deny IP limits. Prefer counts from the live nft set
	// so an entry the kernel already expired no longer counts
	// against the cap. Fall back to the cached state.json count
	// (existing behaviour) if the live query is unavailable.
	if e.cfg.DenyIPLimit > 0 || e.cfg.DenyTempIPLimit > 0 {
		// A row of a family the firewall does not filter holds no element:
		// it fills no slot and no block can replace it.
		st, victimState = e.filteredRowsLocked(st), e.filteredRowsLocked(victimState)
		var perm, temp int
		// The addresses the count found in the kernel, when it read them.
		var live map[string]bool
		if timeout > 0 && !skipExisting && e.lifecycle == nil && hasAdmissionRows(st) {
			// Count ownership and occupancy from one image, including replacement.
			temp, live = e.operatorTempCountLocked(st, ip)
		} else {
			var ok bool
			perm, temp, live, ok = e.livePermTempCountsLocked(st)
			stateEntry, replacingStateEntry := blockedStateEntry(st, ip)
			if ok && !skipExisting {
				if replacingStateEntry && !stateEntry.Unverified {
					// Replacing an element already occupying a limit slot is not a new
					// block. Only subtract it when the kernel confirms the state entry
					// is still live; stale state must not hide some other live element.
					if live, liveErr := e.isBlockedLiveLocked(ip); liveErr == nil && live {
						if stateEntry.ExpiresAt.IsZero() && perm > 0 {
							perm--
						} else if !stateEntry.ExpiresAt.IsZero() && temp > 0 {
							temp--
						}
					}
				} else if live, temporary, classified := e.liveBlockElementKindLocked(targetSet, key); classified && live {
					// Recovery may leave a kernel element with no state row. It still
					// occupies one of the counted slots, so replacing it must release
					// that same slot before enforcing the limit.
					if temporary && temp > 0 {
						temp--
					} else if !temporary && perm > 0 {
						perm--
					}
				}
			}
			if !ok {
				excludeIP := ""
				if cachedBlockMissingLive || (!skipExisting && replacingStateEntry) {
					excludeIP = ip
				}
				perm, temp = blockedStatePermTempCounts(st, excludeIP)
			}
		}
		if timeout == 0 && e.cfg.DenyIPLimit > 0 && perm >= e.cfg.DenyIPLimit {
			return nil, nil, false, "", fmt.Errorf("permanent deny limit reached (%d)", e.cfg.DenyIPLimit)
		}
		if timeout > 0 && e.cfg.DenyTempIPLimit > 0 && temp >= e.cfg.DenyTempIPLimit {
			// Validation must stay read-only because verdict and dry-run gates run
			// after it. The live block path applies this eviction target.
			victim, ok := e.evictionVictimLocked(heldRows(victimState, live), ip, skipExisting)
			if !ok {
				return nil, nil, false, "", fmt.Errorf("temporary deny limit reached (%d) and no temp entry to evict", e.cfg.DenyTempIPLimit)
			}
			return targetSet, key, false, victim, nil
		}
	}

	return targetSet, key, false, "", nil
}

// BlockProtected reports whether no block may name ip: infra, the current
// address of an infra hostname, the host's own interfaces or an address that
// is never a packet's source. Callers about to act on an address in another
// way ask it so they skip what a block would refuse.
func (e *Engine) BlockProtected(ip string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.blockProtectionLocked(parsed, parsed.String()) != nil
}

// blockProtectionLocked refuses an address no block may name: infra,
// the host's own interfaces and addresses that are never a packet's source.
func (e *Engine) blockProtectionLocked(parsed net.IP, ip string) error {
	// SAFETY: never block infra IPs - prevents admin lockout.
	// Runs before resolveIPSet so that an IPv6-disabled config (set6 == nil)
	// cannot bypass the infra guard when the caller passes the canonical
	// IPv6 form of a listed infra address.
	for _, cidr := range e.cfg.InfraIPs {
		_, network, cidrErr := net.ParseCIDR(cidr)
		if cidrErr != nil {
			if infraIP := net.ParseIP(cidr); infraIP != nil && infraIP.String() == parsed.String() {
				return ipProtectedErrorf("refusing to block infra IP: %s", ip)
			}
			continue
		}
		if network.Contains(parsed) {
			return ipProtectedErrorf("refusing to block infra IP: %s (in %s)", ip, cidr)
		}
	}
	// Hostnames in cfg.InfraIPs are resolved by the DynDNS loop and
	// pushed in via UpdateInfraResolved. Without this check a hostname
	// listed as infra would only be honoured when the operator also
	// pinned the IP, so a moving panel IP would silently drop out of
	// the lockout guard.
	if host, ok := e.infraIPResolvedHostLocked(ip); ok {
		return ipProtectedErrorf("refusing to block infra IP: %s (resolved from %s)", ip, host)
	}
	// Daemon's own interface addresses are always off-limits. Without
	// this guard a stray request from the host to itself (cron, panel
	// callback, internal probe) could trigger an auto-block that
	// firewalls every customer hosted on the same IP.
	if e.isLocalAddrLocked(ip) {
		return ipProtectedErrorf("refusing to block local host IP: %s (own interface address)", ip)
	}
	// Loopback and link-local are excluded from the interface set above, so
	// they need their own refusal: the panel's own proxied requests appear as
	// loopback, and a WAF denial count for it must not become a block.
	if isUnblockableAddress(ip) {
		return ipProtectedErrorf("refusing to block non-routable address: %s", ip)
	}
	return nil
}

// soonestExpiringTempIP returns the IP of the temporary block closest to
// expiry, skipping permanent blocks, unverified rows and excludeIP. Pure
// helper so the eviction policy is unit-testable without nftables. An
// unverified row is never an automatic victim: its effect is unproven and
// only the owner's retirement may remove it.
func soonestExpiringTempIP(st FirewallState, excludeIP string) (string, bool) {
	var best string
	var bestExp time.Time
	found := false
	for _, b := range st.Blocked {
		if sameIPString(b.IP, excludeIP) || b.ExpiresAt.IsZero() || b.Unverified {
			continue
		}
		if !found || b.ExpiresAt.Before(bestExp) {
			best, bestExp, found = b.IP, b.ExpiresAt, true
		}
	}
	return best, found
}

func firewallStateHasBlocked(state FirewallState, ip string) bool {
	_, ok := blockedStateEntry(state, ip)
	return ok
}

func hasAdmissionRows(state FirewallState) bool {
	for _, row := range state.Blocked {
		if row.ActionID != "" {
			return true
		}
	}
	return false
}

// operatorTempCountLocked counts non-admission occupants from one complete
// live image and returns the addresses in it. Partial dumps fall back as
// a whole to lease-pruned policy and return no addresses.
// The aggregate liveBlockCounts test seam cannot describe ownership.
func (e *Engine) operatorTempCountLocked(state FirewallState, excludeIP string) (int, map[string]bool) {
	var conn *nftables.Conn
	readable := e.liveBlockedDump != nil
	if !readable {
		var err error
		conn, err = newLifecycleConn(e)
		readable = err == nil
	}
	live := make(map[string]nftables.SetElement)
	gotAny := false
	for _, set := range []*nftables.Set{e.setBlocked, e.setBlocked6} {
		if !readable || set == nil || (set == e.setBlocked6 && !e.cfg.IPv6) {
			continue
		}
		elements, err := e.blockSnapshotElementsLocked(conn, set)
		if err != nil {
			readable = false
			break
		}
		gotAny = true
		for _, el := range elements {
			if ip, valid := blockSetIP(set, el.Key); valid {
				live[ip] = el
			}
		}
	}
	// A lease may end while the last family is read.
	at := e.leaseNowLocked()
	state = copyFirewallState(state)
	state.Blocked, _ = pruneBlocked(state.Blocked, at)
	owners := make(map[string]string)
	for _, row := range state.Blocked {
		ip := stateIPKey(row.IP)
		id := row.ActionID
		if !row.ExpiresAt.After(at) {
			id = ""
		}
		if prior, exists := owners[ip]; exists && prior != id {
			id = ""
		}
		owners[ip] = id
	}
	// Use the same permanent-over-timed precedence as the policy view.
	normalizeFirewallStateIPs(&state)
	types := blockedStateTempByIP(state)
	if readable && gotAny {
		n := 0
		held := make(map[string]bool, len(live))
		for ip, el := range live {
			held[ip] = true
			if !sameIPString(ip, excludeIP) && liveBlockTemporary(el, ip, types) && owners[ip] == "" {
				n++
			}
		}
		return n, held
	}
	var other []BlockedEntry
	for _, row := range state.Blocked {
		if owners[stateIPKey(row.IP)] == "" {
			other = append(other, row)
		}
	}
	state.Blocked = other
	_, n := blockedStatePermTempCounts(state, excludeIP)
	return n, nil
}

func blockedStateEntry(state FirewallState, ip string) (BlockedEntry, bool) {
	for _, entry := range state.Blocked {
		if sameIPString(entry.IP, ip) {
			return entry, true
		}
	}
	return BlockedEntry{}, false
}

func countPermanentBlockedEntries(state FirewallState) int {
	perm, _ := blockedStatePermTempCounts(state, "")
	return perm
}

func blockedStatePermTempCounts(state FirewallState, excludeIP string) (perm, temp int) {
	seen := make(map[string]bool, len(state.Blocked))
	for _, entry := range state.Blocked {
		key, ok := canonicalIPKey(entry.IP)
		if !ok || entry.Unverified {
			continue
		}
		if excludeIP != "" && sameIPString(key, excludeIP) {
			continue
		}
		isTemp := !entry.ExpiresAt.IsZero()
		if priorTemp, exists := seen[key]; exists {
			if priorTemp && !isTemp {
				seen[key] = false
			}
			continue
		}
		seen[key] = isTemp
	}
	for _, isTemp := range seen {
		if isTemp {
			temp++
		} else {
			perm++
		}
	}
	return perm, temp
}

// UnblockIP removes an IP from the blocked set and state.
func (e *Engine) UnblockIP(ip string) error {
	return e.unblockIP(ip, ReleaseOperator)
}

// UnbanIP is UnblockIP for a self-service unban: the release hook is told
// ReleaseUnban, so the address keeps its failure history.
func (e *Engine) UnbanIP(ip string) error {
	return e.unblockIP(ip, ReleaseUnban)
}

func (e *Engine) unblockIP(ip string, kind ReleaseKind) (resultErr error) {
	op := e.newOp()
	defer func() { e.legacyFirewallFailure(op, "unblock", ip, "", "", 0, resultErr) }()

	canonical, err := canonicalFirewallIP(ip)
	if err != nil {
		return err
	}
	ip = canonical
	defer func() { e.released(ip, kind, resultErr, op) }()

	e.mu.Lock()
	defer e.mu.Unlock()

	return e.unblockIPLocked(ip, op)
}

func (e *Engine) unblockIPLocked(ip string, op *journalOp) error {
	if err := e.removeBlockedIPLocked(ActionRequest{Operation: "unblock", Target: ip, op: op}, nil); err != nil {
		return err
	}
	e.legacyActionAuditLocked(op, "unblock", ip, "", "", 0)
	return nil
}

// removeBlockedIPLocked removes the block at req.Target from state and the
// kernel. The caller writes the legacy audit; a durable request delivers its
// own journal event.
func (e *Engine) removeBlockedIPLocked(req ActionRequest, checked *FirewallState) (resultErr error) {
	ip := req.Target
	targetSet, key, err := e.resolveIPSet(ip, e.setBlocked, e.setBlocked6)
	if err != nil {
		return err
	}

	if targetSet == nil {
		return errors.New("blocked set unavailable")
	}

	// Remove from state BEFORE the kernel delete: a crash between the two
	// must converge to the operator's intent (unblocked) on the next Apply,
	// not silently re-block the IP from a stale state row. On kernel failure
	// the prior state is restored so the entry stays visible for a retry.
	var priorState FirewallState
	save := e.saveState
	if checked == nil {
		priorState = e.loadStateFile()
	} else {
		// Keep the checked revision for admission and the full set of rows
		// for commit or rollback, including unrelated recovery records.
		priorState = *checked
		save = func(state *FirewallState) error { return e.writeStateLocked(*state) }
	}
	nextState := copyFirewallState(priorState)
	removeBlockedIPFromState(&nextState, ip)
	if e.lifecycle != nil {
		return e.runDurableLocked(req, nil, nextState)
	}

	act, beginErr := e.beginActionLocked(req, "", priorState, nextState)
	if beginErr != nil {
		return beginErr
	}
	defer act.finishFailure(&resultErr)
	if err := persistStateIntent(&priorState, &nextState, save); err != nil {
		return fmt.Errorf("persisting unblock for %s: %w", ip, err)
	}

	if err := e.conn.SetDeleteElements(targetSet, []nftables.SetElement{{Key: key}}); err != nil {
		if restoreErr := act.restored(save(&priorState)); restoreErr != nil {
			return fmt.Errorf("removing from blocked set: %w (state restore failed: %v)", err, restoreErr)
		}
		return fmt.Errorf("removing from blocked set: %w", err)
	}
	if err := act.flushed(e.conn.Flush()); err != nil {
		if act.missingElement(err) {
			// The delete target already disappeared from nft, so the
			// persisted removal is the only remaining state to keep.
			return act.finish(nil)
		}
		if restoreErr := act.restored(save(&priorState)); restoreErr != nil {
			return fmt.Errorf("flushing: %w (state restore failed: %v)", err, restoreErr)
		}
		return fmt.Errorf("flushing: %w", err)
	}
	return act.finish(nil)
}

// IsBlocked returns true if the IP is currently in the engine's blocked state.
// Uses the persisted state file (which is cleaned of expired entries on load).
//
// The lookup is O(1) via the blockedIPIndex map populated from the
// cached state. Linear scans over the parsed slice are gone -- on
// hosts with hundreds of persisted blocks the scan was the dominant
// cost of every connection-handler IsBlocked check.
func (e *Engine) IsBlocked(ip string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ensureStateCacheLocked()
	if _, ok := e.blockedIPIndex[ip]; ok {
		return true
	}
	// The index is keyed by canonical form (blockIPLocked stores
	// net.ParseIP(ip).String()). A caller passing a non-canonical form -- an
	// IPv4-mapped IPv6 like "::ffff:1.2.3.4" from a dual-stack listener --
	// would otherwise miss the block. Retry with the canonical form.
	if parsed := net.ParseIP(ip); parsed != nil {
		if canon := parsed.String(); canon != ip {
			_, ok := e.blockedIPIndex[canon]
			return ok
		}
	}
	return false
}

// IsAllowed reports whether ip is on the operator allowed_ips set, read from
// the in-memory cache built from state.json. Mirrors IsBlocked, including the
// canonical-form retry for IPv4-mapped IPv6 callers.
func (e *Engine) IsAllowed(ip string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ensureStateCacheLocked()
	return ipSetIndexContains(e.allowedIPIndex, ip)
}

func (e *Engine) operatorSoftAllowed(ip string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.operatorSoftAllowedLocked(ip)
}

func (e *Engine) operatorSoftAllowedLocked(ip string) bool {
	e.ensureStateCacheLocked()
	return ipSetIndexContains(e.allowedIPIndex, ip) || ipSetIndexContains(e.portAllowedIndex, ip)
}

func ipSetIndexContains(index map[string]struct{}, ip string) bool {
	if _, ok := index[ip]; ok {
		return true
	}
	if parsed := net.ParseIP(ip); parsed != nil {
		if canon := parsed.String(); canon != ip {
			_, ok := index[canon]
			return ok
		}
	}
	return false
}

// IsBlockedLive queries the live nftables set, not the in-memory cache built
// from state.json. The cache can drift from the kernel when nft auto-expires
// entries faster than CSM rewrites state.json, or when an out-of-band flush
// happens. Reconcile loops should consult this method so the local tracker
// shrinks in lock-step with the kernel; per-packet hot paths should stay on
// IsBlocked since this issues a netlink RTT.
//
// Malformed IPs are reported as absent. Netlink and engine-initialization
// failures are returned so callers can keep their cached answer instead of
// deleting local state on a transient lookup failure.
func (e *Engine) IsBlockedLive(ip string) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.isBlockedLiveLocked(ip)
}

// livePermTempCountsLocked returns the count of permanent and temporary
// entries across the blocked v4 + v6 nft sets. Used by blockIPTarget so
// the deny limits trip against the kernel's actual state instead of
// stale state.json entries that the kernel already expired. Live keys
// with verified CSM state are classified from state because nft
// timeout attributes can reflect inherited/default set behaviour rather
// than the operator's block intent. Out-of-state live keys fall back to
// the kernel expiration attributes. live is the addresses it read from
// the sets, nil when a seam supplied the counts.
//
// Must be called with e.mu held.
func (e *Engine) livePermTempCountsLocked(state FirewallState) (perm, temp int, live map[string]bool, ok bool) {
	if e.liveBlockCounts != nil {
		p, t, err := e.liveBlockCounts()
		if err != nil {
			return 0, 0, nil, false
		}
		return p, t, nil, true
	}
	if e.conn == nil && e.liveBlockedDump == nil {
		return 0, 0, nil, false
	}
	stateTempByIP := blockedStateTempByIP(state)
	gotAny := false
	live = make(map[string]bool)
	for _, set := range []*nftables.Set{e.setBlocked, e.setBlocked6} {
		// An IPv6 set an earlier ruleset left behind is not in the kernel.
		if set == nil || (set == e.setBlocked6 && !e.cfg.IPv6) {
			continue
		}
		elements, err := e.dumpBlockedSetLocked(set)
		if err != nil {
			return 0, 0, nil, false
		}
		gotAny = true
		p, t := countLiveBlockElements(elements, stateTempByIP)
		perm += p
		temp += t
		for _, el := range elements {
			if ip, valid := blockSetIP(set, el.Key); valid {
				live[ip] = true
			}
		}
	}
	if !gotAny {
		return 0, 0, nil, false
	}
	return perm, temp, live, true
}

func blockedStateTempByIP(state FirewallState) map[string]bool {
	byIP := make(map[string]bool, len(state.Blocked)*2)
	for _, entry := range state.Blocked {
		if entry.IP == "" || entry.Unverified {
			continue
		}
		temp := !entry.ExpiresAt.IsZero()
		byIP[entry.IP] = temp
		if parsed := net.ParseIP(entry.IP); parsed != nil {
			byIP[parsed.String()] = temp
		}
	}
	return byIP
}

func countLiveBlockElements(elements []nftables.SetElement, stateTempByIP map[string]bool) (perm, temp int) {
	for _, el := range elements {
		ip, _ := setElementIPString(el.Key)
		if liveBlockTemporary(el, ip, stateTempByIP) {
			temp++
		} else {
			perm++
		}
	}
	return perm, temp
}

// liveBlockTemporary classifies a blocked-set element with address ip
// ("" when its key is none): by the verified row that names the address,
// otherwise by the element's own timeout.
func liveBlockTemporary(el nftables.SetElement, ip string, stateTempByIP map[string]bool) bool {
	if stateTemp, found := stateTempByIP[ip]; found {
		return stateTemp
	}
	return el.Timeout > 0 || el.Expires > 0
}

func (e *Engine) liveBlockElementKindLocked(set *nftables.Set, key []byte) (live, temporary, classified bool) {
	if set == nil || (e.liveBlockedDump == nil && e.conn == nil) {
		return false, false, false
	}
	elements, err := e.dumpBlockedSetLocked(set)
	if err != nil {
		return false, false, false
	}
	for _, el := range elements {
		if bytes.Equal(el.Key, key) {
			return true, el.Timeout > 0 || el.Expires > 0, true
		}
	}
	return false, false, true
}

func setElementIPString(key []byte) (string, bool) {
	switch len(key) {
	case net.IPv4len:
		return net.IP(key).String(), true
	case net.IPv6len:
		return net.IP(key).String(), true
	default:
		return "", false
	}
}

func (e *Engine) isBlockedLiveLocked(ip string) (bool, error) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false, nil
	}
	var (
		set *nftables.Set
		key []byte
	)
	if ip4 := parsed.To4(); ip4 != nil {
		set = e.setBlocked
		key = ip4
	} else {
		set = e.setBlocked6
		key = parsed.To16()
	}
	if set == nil {
		return false, fmt.Errorf("blocked set unavailable for %s", ip)
	}
	if e.liveBlockLookup != nil {
		return e.liveBlockLookup(set, key)
	}
	if e.conn == nil {
		return false, fmt.Errorf("nftables connection unavailable")
	}
	elements, err := e.conn.GetSetElements(set)
	if err != nil {
		return false, fmt.Errorf("listing blocked set: %w", err)
	}
	for _, el := range elements {
		if bytes.Equal(el.Key, key) {
			return true, nil
		}
	}
	return false, nil
}

// LiveBlockedSet dumps the blocked v4 and v6 sets once and returns a
// membership snapshot. IsBlockedLive issues a full set dump per call, so a
// reconcile pass over N tracked IPs cost N dumps of the entire set; callers
// testing more than one IP should snapshot instead.
//
// A nil set is left uncovered rather than reported empty, and so is one whose
// dump failed: the returned snapshot always describes whichever families did
// answer, with the failures joined into the error. Callers keep their cached
// view for uncovered families instead of erasing local state on a transient
// netlink error, while a family that dumped cleanly stays reconciled.
func (e *Engine) LiveBlockedSet() (LiveBlockedSnapshot, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.setBlocked == nil && e.setBlocked6 == nil {
		return LiveBlockedSnapshot{}, fmt.Errorf("blocked sets unavailable")
	}
	if e.liveBlockedDump == nil && e.conn == nil {
		return LiveBlockedSnapshot{}, fmt.Errorf("nftables connection unavailable")
	}

	var snap LiveBlockedSnapshot
	var dumpErrs []error
	for _, target := range []struct {
		set     *nftables.Set
		members *map[string]struct{}
		covered *bool
	}{
		{e.setBlocked, &snap.V4, &snap.HasV4},
		{e.setBlocked6, &snap.V6, &snap.HasV6},
	} {
		if target.set == nil {
			continue
		}
		elements, err := e.dumpBlockedSetLocked(target.set)
		if err != nil {
			// One family failing does not invalidate the other. Leaving this
			// family uncovered keeps its callers on their cached answer while
			// the family that did dump stays reconciled against the kernel.
			dumpErrs = append(dumpErrs, fmt.Errorf("listing blocked set %s: %w", target.set.Name, err))
			continue
		}
		members := make(map[string]struct{}, len(elements))
		for _, el := range elements {
			// Keys come from the kernel; anything that is not an address
			// width cannot be matched against and is not ours to interpret.
			if len(el.Key) != net.IPv4len && len(el.Key) != net.IPv6len {
				continue
			}
			members[net.IP(el.Key).String()] = struct{}{}
		}
		*target.members = members
		*target.covered = true
	}
	return snap, errors.Join(dumpErrs...)
}

func (e *Engine) dumpBlockedSetLocked(set *nftables.Set) ([]nftables.SetElement, error) {
	if e.liveBlockedDump != nil {
		return e.liveBlockedDump(set)
	}
	return e.conn.GetSetElements(set)
}

// AllowIP adds an IP to the allowed set and persists it.
// If the IP is currently blocked, the block is removed first.
func (e *Engine) AllowIP(ip, reason, source string) error {
	return e.changeAllow(ip, reason, source, 0, "allow", nil)
}

// TempAllowIP adds a temporary allow with expiry. Uses the same allowed set
// but tracks expiry in state - CleanExpiredAllows removes them periodically.
func (e *Engine) TempAllowIP(ip, reason, source string, timeout time.Duration) error {
	return e.changeAllow(ip, reason, source, timeout, "temp_allow", nil)
}

// changeAllow checks an undo and chooses its mutation under the same lock.
// A temporary allow can lapse while waiting for the lock or the kernel.
func (e *Engine) changeAllow(ip, reason, source string, timeout time.Duration, action string, undo *allowUndo) (resultErr error) {
	req := normalizeActionRequest(ActionRequest{Operation: action, Target: ip, Reason: reason, TTL: timeout, Source: source})
	actorSource := req.Source
	// Whitelist entries have their own source but the same operator as a Web UI allow.
	if source == SourceWhitelist && action != "remove_allow" {
		actorSource = SourceWebUI
		req.Actor = string(actionlog.WebUI)
	}
	req.op = e.newOp()
	defer func() {
		e.legacyFirewallFailure(req.op, action, ip, reason, actorSource, timeout, resultErr)
	}()

	canonical, err := canonicalFirewallIP(ip)
	if err != nil {
		return err
	}
	ip = canonical
	defer func() {
		if action != "remove_allow" {
			e.released(ip, ReleaseOperator, resultErr, req.op)
		}
	}()

	e.mu.Lock()
	defer e.mu.Unlock()
	var expires time.Time
	if undo != nil {
		if err = e.checkAllowUndoLocked(ip, undo.expected); err != nil {
			return err
		}
		if !undo.expiresAt.IsZero() {
			expires = undo.expiresAt
			timeout = time.Until(expires)
			if timeout <= 0 {
				action, reason, actorSource, timeout = "remove_allow", "", source, 0
			}
			req.TTL = timeout
		}
	} else if action == "temp_allow" && timeout > 0 {
		expires = time.Now().Add(timeout)
	}
	if action == "remove_allow" {
		return e.removeAllowIPBySourceLocked(ip, source, req.op)
	}

	blockedSet, blockedKey, _ := e.resolveIPSet(ip, e.setBlocked, e.setBlocked6)
	allowedSet, allowedKey, err := e.resolveIPSet(ip, e.setAllowed, e.setAllowed6)
	if err != nil {
		return err
	}
	if allowedSet == nil {
		return fmt.Errorf("allowed set unavailable for %s", ip)
	}

	entry := AllowedEntry{IP: ip, Reason: reason, Source: req.Source, ExpiresAt: expires}

	priorState := e.loadStateFile()
	nextState := copyFirewallState(priorState)
	removeBlockedIPFromState(&nextState, ip)
	upsertAllowedEntryInState(&nextState, entry)
	req.Target = ip
	if e.lifecycle != nil {
		return e.runDurableLocked(req, nil, nextState)
	}

	act, beginErr := e.beginActionLocked(req, "", priorState, nextState)
	if beginErr != nil {
		return beginErr
	}
	defer act.finishFailure(&resultErr)
	if err := e.persistFirewallIntent(priorState, nextState); err != nil {
		return fmt.Errorf("persisting %s for %s: %w", action, ip, err)
	}

	conn := e.newMutationConn()
	if blockedSet != nil {
		if err := conn.SetDeleteElements(blockedSet, []nftables.SetElement{{Key: blockedKey}}); err != nil {
			if restoreErr := act.restored(e.saveState(&priorState)); restoreErr != nil {
				return fmt.Errorf("removing from blocked set: %w (state restore failed: %v)", err, restoreErr)
			}
			logNftSetOpErr(action+" remove from blocked", ip, err)
			return fmt.Errorf("removing from blocked set: %w", err)
		}
	}
	if err := conn.SetAddElements(allowedSet, []nftables.SetElement{{Key: allowedKey}}); err != nil {
		if restoreErr := act.restored(e.saveState(&priorState)); restoreErr != nil {
			return fmt.Errorf("adding to allowed set: %w (state restore failed: %v)", err, restoreErr)
		}
		return fmt.Errorf("adding to allowed set: %w", err)
	}
	if err := act.flushed(conn.Flush()); err != nil {
		if retryErr := e.retryAllowAfterBenignFlushError(allowedSet, allowedKey, err, act); retryErr != nil {
			if restoreErr := act.restored(e.saveState(&priorState)); restoreErr != nil {
				return fmt.Errorf("flushing: %w (state restore failed: %v)", err, restoreErr)
			}
			if act.missingElement(err) {
				return fmt.Errorf("flushing: %w (retry failed: %w)", err, retryErr)
			}
			return fmt.Errorf("flushing: %w", err)
		}
	}
	if !req.op.done() {
		recordFirewallAction(action, ip, reason, actorSource, timeout)
		appendAudit(e.statePath, action, ip, reason, entry.Source, timeout)
	}

	return act.finish(nil)
}

func (e *Engine) retryAllowAfterBenignFlushError(allowedSet *nftables.Set, allowedKey []byte, flushErr error, act *journalAction) error {
	if !act.missingElement(flushErr) {
		return flushErr
	}
	// Only the blocked delete can be absent when the allowed set exists.
	// Retrying the add alone keeps the retry atomic and avoids a committed
	// delete followed by a failed add.
	conn := e.newMutationConn()
	if err := conn.SetAddElements(allowedSet, []nftables.SetElement{{Key: allowedKey}}); err != nil {
		return fmt.Errorf("retry adding to allowed set: %w", err)
	}
	if err := act.flushed(conn.Flush()); err != nil {
		return fmt.Errorf("retry flushing allowed add: %w", err)
	}
	return nil
}

// CleanExpiredAllows removes expired temporary allows from the set and state.
// An IP is only removed from nftables if no non-expired entries remain for it.
// Called periodically by the daemon.
func (e *Engine) CleanExpiredAllows() int {
	e.mu.Lock()
	defer e.mu.Unlock()

	prior, ok := e.loadStateFileRawLocked()
	if !ok {
		return 0
	}
	next := copyFirewallState(prior)
	next.Allowed = nil
	var expired []AllowedEntry
	expiredIPs := make(map[string]bool)
	now := time.Now()
	for _, entry := range prior.Allowed {
		if !entry.ExpiresAt.IsZero() && !now.Before(entry.ExpiresAt) {
			expired = append(expired, entry)
			expiredIPs[stateIPKey(entry.IP)] = true
		} else {
			next.Allowed = append(next.Allowed, entry)
		}
	}
	if len(expired) == 0 {
		return 0
	}
	for _, entry := range next.Allowed {
		delete(expiredIPs, stateIPKey(entry.IP))
	}
	var removeIPs []string
	for ip := range expiredIPs {
		removeIPs = append(removeIPs, ip)
	}
	e.expiredRows = FirewallState{}
	if err := e.commitAllowedRemovals(prior, next, removeIPs, ActionRequest{Operation: "temp_allow_expired", Target: "*", Actor: "daemon", Source: SourceSystem}); err != nil {
		for _, entry := range expired {
			if e.lifecycle == nil {
				recordFirewallFailure("temp_allow_expired", entry.IP, "", SourceSystem, 0, err)
			}
		}
		fmt.Fprintf(os.Stderr, "firewall: expired-allow cleanup failed: %v\n", err)
		return 0
	}
	for _, entry := range expired {
		e.legacyActionAuditLocked(nil, "temp_allow_expired", entry.IP, "", SourceSystem, 0)
	}
	return len(expired)
}

// CleanExpiredSubnets removes expired temporary subnet blocks from nftables and state.
func (e *Engine) CleanExpiredSubnets() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	prior, ok := e.loadStateFileRawLocked()
	if !ok {
		return 0
	}
	e.overlayUnverifiedBlockActionsLocked(&prior)
	next := copyFirewallState(prior)
	var active, expired []SubnetEntry
	now := e.expiryNow()
	lease := e.leaseAtLocked(now)
	for _, entry := range prior.BlockedNet {
		if entry.expired(now, lease) {
			expired = append(expired, entry)
		} else {
			active = append(active, entry)
		}
	}
	if len(expired) == 0 {
		return 0
	}
	next.BlockedNet = active
	e.expiredRows = FirewallState{}
	if err := e.updateSubnetMutation(prior, next, ActionRequest{Operation: "temp_subnet_expired", Target: "*", Actor: "daemon", Source: SourceSystem}, nil); err != nil {
		for _, entry := range expired {
			if e.lifecycle == nil {
				recordFirewallFailure("temp_subnet_expired", entry.CIDR, "", SourceSystem, 0, err)
			}
		}
		fmt.Fprintf(os.Stderr, "firewall: expired-subnet cleanup failed: %v\n", err)
		return 0
	}
	for _, entry := range expired {
		e.legacyActionAuditLocked(nil, "temp_subnet_expired", entry.CIDR, "", SourceSystem, 0)
	}
	return len(expired)
}

// RemoveAllowIP removes an IP from the allowed set and state.
func (e *Engine) RemoveAllowIP(ip string) (resultErr error) {
	op := e.newOp()
	defer func() { e.legacyFirewallFailure(op, "remove_allow", ip, "", "", 0, resultErr) }()

	canonical, err := canonicalFirewallIP(ip)
	if err != nil {
		return err
	}
	ip = canonical

	e.mu.Lock()
	defer e.mu.Unlock()

	prior := e.loadStateFile()
	next := copyFirewallState(prior)
	next.Allowed = nil
	for _, entry := range prior.Allowed {
		if !sameIPString(entry.IP, ip) {
			next.Allowed = append(next.Allowed, entry)
		}
	}
	if err := e.commitAllowedRemovals(prior, next, []string{ip}, ActionRequest{Operation: "remove_allow", Target: ip, op: op}); err != nil {
		return err
	}

	e.legacyActionAuditLocked(op, "remove_allow", ip, "", "", 0)
	return nil
}

// RemoveAllowIPBySource removes only allow entries from a specific source.
// The IP is only removed from the nftables set if no other sources remain.
func (e *Engine) RemoveAllowIPBySource(ip, source string) error {
	return e.changeAllow(ip, "", source, 0, "remove_allow", nil)
}

func (e *Engine) removeAllowIPBySourceLocked(ip, source string, op *journalOp) error {
	prior := e.loadStateFile()
	next := copyFirewallState(prior)
	_, ipGone := removeAllowedSourceFromState(&next, ip, source)
	var removeIPs []string
	if ipGone {
		removeIPs = []string{ip}
	}
	if err := e.commitAllowedRemovals(prior, next, removeIPs, ActionRequest{Operation: "remove_allow", Target: ip, Reason: "source: " + source, Source: source, op: op}); err != nil {
		return err
	}

	e.legacyActionAuditLocked(op, "remove_allow", ip, "source: "+source, source, 0)
	return nil
}

// AllowIPPort adds a port-specific IP allow. The rule is persisted to state
// and applied on the next Apply(). For immediate effect, call Apply() after.
func (e *Engine) AllowIPPort(ip string, port int, proto, reason, source string) (resultErr error) {
	source = normalizeActionRequest(ActionRequest{Operation: "allow_port", Reason: reason, Source: source}).Source
	op := e.newOp()
	defer func() {
		e.legacyFirewallFailure(op, "allow_port", fmt.Sprintf("%s:%d/%s", ip, port, proto), reason, source, 0, resultErr)
	}()

	canonical, err := canonicalFirewallIP(ip)
	if err != nil {
		return err
	}
	ip = canonical
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid port: %d", port)
	}
	if proto != "tcp" && proto != "udp" {
		proto = "tcp"
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	st := e.loadStateFile()
	// Deduplicate
	for _, existing := range st.PortAllowed {
		if sameIPString(existing.IP, ip) && existing.Port == port && existing.Proto == proto {
			return e.savePortPolicyLocked(&st, ActionRequest{Operation: "configure_port_allow", Target: fmt.Sprintf("%s:%d/%s", ip, port, proto), Reason: reason, Source: source, op: op}) // Confirm durability even after a prior uncertain write.
		}
	}
	st.PortAllowed = append(st.PortAllowed, PortAllowEntry{
		IP: ip, Port: port, Proto: proto, Reason: reason, Source: source,
	})
	if err := e.commitPortPolicyLocked(&st, ActionRequest{Operation: "configure_port_allow", Target: fmt.Sprintf("%s:%d/%s", ip, port, proto), Reason: reason, Source: source, op: op}); err != nil {
		return err
	}
	e.legacyActionAuditLocked(op, "allow_port", fmt.Sprintf("%s:%d/%s", ip, port, proto), reason, source, 0)
	return nil
}

// RemoveAllowIPPort removes a port-specific IP allow from state.
func (e *Engine) RemoveAllowIPPort(ip string, port int, proto string) (resultErr error) {
	op := e.newOp()
	defer func() {
		e.legacyFirewallFailure(op, "remove_port_allow", fmt.Sprintf("%s:%d/%s", ip, port, proto), "", "", 0, resultErr)
	}()

	canonical, err := canonicalFirewallIP(ip)
	if err != nil {
		return err
	}
	ip = canonical

	e.mu.Lock()
	defer e.mu.Unlock()

	st := e.loadStateFile()
	var remaining []PortAllowEntry
	found := false
	for _, entry := range st.PortAllowed {
		if sameIPString(entry.IP, ip) && entry.Port == port && entry.Proto == proto {
			found = true
			continue
		}
		remaining = append(remaining, entry)
	}
	if !found {
		return fmt.Errorf("port allow not found: %s:%d/%s", ip, port, proto)
	}
	st.PortAllowed = remaining
	if err := e.commitPortPolicyLocked(&st, ActionRequest{Operation: "remove_port_allow", Target: fmt.Sprintf("%s:%d/%s", ip, port, proto), op: op}); err != nil {
		return err
	}
	e.legacyActionAuditLocked(op, "remove_port_allow", fmt.Sprintf("%s:%d/%s", ip, port, proto), "", "", 0)
	return nil
}

// A duplicate port allow still confirms durability, but only an actual
// policy change gets a journal record and a success audit.
func (e *Engine) commitPortPolicyLocked(state *FirewallState, req ActionRequest) error {
	act, err := e.beginActionLocked(req, "", FirewallState{}, *state)
	if err != nil {
		return err
	}
	if err = e.savePortPolicyLocked(state, req); err != nil {
		err = fmt.Errorf("persisting port allow change: %w", err)
	}
	return act.finish(err)
}

// FlushBlocked removes all IPs from the blocked set and clears persisted state.
func (e *Engine) FlushBlocked() (resultErr error) {
	op := e.newOp()
	defer func() { e.legacyFirewallFailure(op, "flush", "", "", "", 0, resultErr) }()
	defer func() { e.released("", ReleaseOperator, resultErr, op) }()

	e.mu.Lock()
	defer e.mu.Unlock()

	// Persist the operator's intent before changing nftables. If the process
	// dies between these steps, the next Apply must converge to an empty block
	// set instead of restoring every flushed IP from stale state.
	priorState := e.loadStateFile()
	nextState := copyFirewallState(priorState)
	nextState.Blocked = nil
	cleared := fmt.Sprintf("cleared %d entries", len(priorState.Blocked))
	if e.lifecycle != nil {
		return e.runDurableLocked(ActionRequest{Operation: "flush", Target: "*"}, nil, nextState)
	}

	act, beginErr := e.beginActionLocked(ActionRequest{Operation: "flush", Source: SourceSystem, Reason: cleared, op: op}, "", priorState, nextState)
	if beginErr != nil {
		return beginErr
	}
	defer act.finishFailure(&resultErr)
	if err := e.persistFirewallIntent(priorState, nextState); err != nil {
		return fmt.Errorf("persisting flush: %w", err)
	}

	e.conn.FlushSet(e.setBlocked)
	if e.setBlocked6 != nil {
		e.conn.FlushSet(e.setBlocked6)
	}
	if err := act.flushed(e.conn.Flush()); err != nil {
		if restoreErr := act.restored(e.saveState(&priorState)); restoreErr != nil {
			return fmt.Errorf("flushing blocked set: %w (state restore failed: %v)", err, restoreErr)
		}
		return fmt.Errorf("flushing blocked set: %w", err)
	}

	e.legacyActionAuditLocked(op, "flush", "", cleared, SourceSystem, 0)

	return act.finish(nil)
}

// subnetSafetyGuardLocked refuses a CIDR block that would firewall traffic the
// daemon must keep reachable: infra IPs or ranges, DNS-resolved infra hosts,
// local interface addresses, full-IP allows, port-specific allows, or the
// default route. Subnet blocks cover many addresses, and the output chain has
// no infra carve-out, so an unsafe subnet can lock out operators or kill the
// daemon's own egress.
// Must be called with e.mu held.
func (e *Engine) subnetSafetyGuardLocked(network *net.IPNet) error {
	state := e.loadStateFile()
	if e.lifecycle != nil && e.stateReadErr != nil {
		return e.stateReadErr
	}
	return e.subnetSafetyGuardStateLocked(network, state)
}

func (e *Engine) subnetSafetyGuardStateLocked(network *net.IPNet, state FirewallState) error {
	if ones, _ := network.Mask.Size(); ones == 0 {
		return ipProtectedErrorf("refusing to block default route: %s", network.String())
	}
	// An unspecified or broadcast host is not a usable target, but its
	// containing range can be: operators may block 0.0.0.0/8 or 240.0.0.0/4
	// as bogon ranges.
	if ones, bits := network.Mask.Size(); ones == bits && (network.IP.IsUnspecified() || network.IP.Equal(net.IPv4bcast)) {
		return ipProtectedErrorf("refusing to block non-routable range: %s", network.String())
	}
	// Checking only the first address misses larger ranges covering a
	// protected one. Interface enumeration omits loopback and link-local, and
	// no packet reaching the input chain carries a multicast source.
	for _, protected := range unblockableRanges {
		if network.Contains(protected.IP) || protected.Contains(network.IP) {
			return ipProtectedErrorf("refusing to block subnet %s: overlaps protected range %s", network, protected)
		}
	}

	for _, raw := range e.cfg.InfraIPs {
		if _, infraNet, cidrErr := net.ParseCIDR(raw); cidrErr == nil {
			if network.Contains(infraNet.IP) || infraNet.Contains(network.IP) {
				return ipProtectedErrorf("refusing to block subnet %s: overlaps infra range %s", network.String(), raw)
			}
			continue
		}
		if infraIP := net.ParseIP(raw); infraIP != nil && network.Contains(infraIP) {
			return ipProtectedErrorf("refusing to block subnet %s: contains infra IP %s", network.String(), raw)
		}
	}

	for host, set := range e.infraResolved {
		for key := range set {
			if ip := net.ParseIP(key); ip != nil && network.Contains(ip) {
				return ipProtectedErrorf("refusing to block subnet %s: contains infra IP %s (resolved from %s)", network.String(), key, host)
			}
		}
	}

	e.refreshLocalAddrsLocked()
	for key := range e.localAddrs {
		if ip := net.ParseIP(key); ip != nil && network.Contains(ip) {
			return ipProtectedErrorf("refusing to block subnet %s: contains local host IP %s", network.String(), key)
		}
	}

	for _, entry := range state.Allowed {
		if ip := net.ParseIP(entry.IP); ip != nil && network.Contains(ip) {
			return ipProtectedErrorf("refusing to block subnet %s: contains allowed IP %s", network.String(), entry.IP)
		}
	}
	for _, entry := range state.PortAllowed {
		if ip := net.ParseIP(entry.IP); ip != nil && network.Contains(ip) {
			return ipProtectedErrorf("refusing to block subnet %s: contains port-allowed IP %s", network.String(), entry.IP)
		}
	}

	return nil
}

var unblockableRanges = []*net.IPNet{
	{IP: net.IPv4(127, 0, 0, 0), Mask: net.CIDRMask(8, 32)},
	{IP: net.IPv4(169, 254, 0, 0), Mask: net.CIDRMask(16, 32)},
	{IP: net.IPv4(224, 0, 0, 0), Mask: net.CIDRMask(4, 32)},
	{IP: net.ParseIP("::1"), Mask: net.CIDRMask(128, 128)},
	{IP: net.ParseIP("fe80::"), Mask: net.CIDRMask(10, 128)},
	{IP: net.ParseIP("ff00::"), Mask: net.CIDRMask(8, 128)},
}

func (e *Engine) validateSubnetBlockLocked(network *net.IPNet, state FirewallState) error {
	if err := e.subnetSafetyGuardStateLocked(network, state); err != nil {
		return err
	}
	// A saved row can outlive the installed set when IPv6 is turned off.
	if set, _, _ := e.resolveSubnetSet(network); set == nil {
		return fmt.Errorf("no matching set for %s (IPv6 disabled?)", network)
	}
	return nil
}

// An existing operator decision stands. An operator replacing automatic
// decisions keeps the longest remaining lifetime and leaves unverified
// rows for their owner to settle. Return the effective expiry even when
// the operator's row already exists after an interrupted write.
func (e *Engine) planSubnetBlockLocked(state FirewallState, row SubnetEntry) (FirewallState, time.Time, bool) {
	now := row.BlockedAt
	lease := e.leaseAtLocked(now)
	next := make([]SubnetEntry, 0, len(state.BlockedNet)+1)
	for _, entry := range state.BlockedNet {
		if entry.CIDR != row.CIDR || !entry.enforced(now, lease) {
			next = append(next, entry)
			continue
		}
		if row.Automatic || !entry.ConfirmedAutomatic() {
			return state, entry.ExpiresAt, false
		}
		until := entry.ExpiresAt
		if entry.ActionID != "" && !until.IsZero() {
			// Operator rows expire on wall time. A backward clock step
			// can put an admission deadline ahead by the size of the step.
			until = now.Add(until.Sub(lease))
		}
		if !row.ExpiresAt.IsZero() && (until.IsZero() || until.After(row.ExpiresAt)) {
			row.ExpiresAt = until
		}
		if !row.Held.At.IsZero() && entry.Held.Until.After(row.Held.Until) {
			row.Held.Until = entry.Held.Until
		}
	}
	next = append(next, row)
	state.BlockedNet = next
	return state, row.ExpiresAt, true
}

// ValidateSubnetBlock runs the same safety and capability checks as
// BlockSubnet without changing persisted or kernel firewall state.
func (e *Engine) ValidateSubnetBlock(cidr string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	state := e.loadStateFile()
	if e.lifecycle != nil && e.stateReadErr != nil {
		return e.stateReadErr
	}
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("invalid CIDR: %s", cidr)
	}
	return e.validateSubnetBlockLocked(network, state)
}

// BlockSubnet adds a CIDR range to the blocked subnets set (IPv4 or IPv6).
// timeout 0 = permanent block.
func (e *Engine) BlockSubnet(cidr string, reason string, timeout time.Duration) (resultErr error) {
	return e.BlockSubnetWithFindingID(cidr, reason, timeout, "")
}

// BlockSubnetWithFindingID records a causal finding for an automatic subnet
// decision. Manual and maintenance callers use BlockSubnet without one.
func (e *Engine) BlockSubnetWithFindingID(cidr, reason string, timeout time.Duration, findingID string) (resultErr error) {
	return e.BlockSubnetRequest(ActionRequest{Operation: "block_subnet", Target: cidr, Reason: reason, TTL: timeout, FindingID: findingID, Automatic: findingID != ""}, nil)
}
func (e *Engine) BlockSubnetRequest(req ActionRequest, budget *ScanAdmission) (resultErr error) {
	cidr, reason, timeout, findingID := req.Target, req.Reason, req.TTL, req.FindingID
	// Keep display provenance aligned with the request's automatic intent.
	// Free-form operator reasons cannot establish automatic ownership.
	source := req.Source
	if source == "" {
		source = InferProvenance("block_subnet", reason)
	}
	if req.Automatic {
		source = SourceAutoResponse
	} else if source == SourceAutoResponse {
		source = SourceUnknown
	}

	req.op = e.newOp()
	defer func() {
		if e.legacyOutcome(req.op, resultErr) {
			result, auditErr := actionlog.Applied, resultErr
			if errors.Is(resultErr, ErrActionDryRun) {
				result, auditErr = actionlog.DryRun, nil
			}
			recordFirewallFindingResult("block_subnet", cidr, reason, source, timeout, result, auditErr, findingID)
		}
	}()

	_, network, parseErr := net.ParseCIDR(req.Target)
	if parseErr != nil {
		return fmt.Errorf("invalid CIDR: %s", req.Target)
	}
	req.Operation = "block_subnet"
	req.Target = network.String()
	dryRun := req.Automatic && e.autoResponseDryRunEnabled()

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.lifecycle != nil {
		req = normalizeActionRequest(req)
	} else {
		req.Source = source
	}
	if found, replayErr := e.replayActionLocked(req); found || replayErr != nil {
		return replayErr
	}
	if readyErr := e.lifecycleReadyLocked(); readyErr != nil {
		return readyErr
	}
	priorState := e.loadStateFile()
	if e.lifecycle != nil && e.stateReadErr != nil {
		return e.stateReadErr
	}
	if err := e.validateSubnetBlockLocked(network, priorState); err != nil {
		return err
	}
	if dryRun {
		return ErrActionDryRun
	}
	cidr = network.String()
	entry := SubnetEntry{
		CIDR:      cidr,
		Reason:    reason,
		Source:    source,
		BlockedAt: e.expiryNow(),
		Automatic: req.Automatic,
	}
	if timeout > 0 {
		entry.ExpiresAt = entry.BlockedAt.Add(timeout)
	}
	entry.Held = e.heldStampLocked(entry.BlockedAt, entry.ExpiresAt)
	next, expires, changed := e.planSubnetBlockLocked(priorState, entry)
	if !changed && e.lifecycle != nil {
		return nil
	}
	// A prior file write can be visible despite a durability error before
	// the kernel changed. Reconcile that intent even on an unchanged retry.
	left := timeout
	if !req.Automatic {
		left = 0
		if !expires.IsZero() {
			left = expires.Sub(entry.BlockedAt)
		}
	}
	if req.op != nil && left != timeout {
		req.op.appliedTTL = &left
	}
	if err := e.updateSubnetMutation(priorState, next, req, budget); err != nil {
		return err
	}
	// Failures describe the request. A successful operator action reports
	// the time left on the block, including on an unchanged retry.
	timeout = left
	e.legacyFileAuditLocked(req.op, "block_subnet", cidr, reason, source, timeout)
	return nil
}

// IsSubnetBlocked returns true if the CIDR is present in the persisted subnet block state.
func (e *Engine) IsSubnetBlocked(cidr string) bool {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.isSubnetBlockedStateLocked(network.String())
}

// BlockedSubnetCovering reports the blocked CIDR (if any) that contains ip.
// The input-chain drops blocked_nets before the allowed_ips accept, so an
// allow on an IP inside a blocked subnet has no effect: the subnet drop still
// fires. Callers surface this so an operator is not told an IP is reachable
// when a subnet rule still blocks it. The subnet block stays authoritative by
// design (see subnetSafetyGuardLocked); this only reports, it does not unblock.
func (e *Engine) BlockedSubnetCovering(ip string) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return subnetCovering(e.blockedSubnetsLocked(), ip)
}

// UnblockSubnet removes a CIDR range from the blocked subnets set (IPv4 or IPv6).
func (e *Engine) UnblockSubnet(cidr string) (resultErr error) {
	return e.unblockSubnet(cidr, nil)
}

// UnblockSubnetIfUnchanged refuses to remove a replacement decision after a
// caller checked the subnet's provenance in a snapshot.
func (e *Engine) UnblockSubnetIfUnchanged(expected SubnetEntry) error {
	return e.unblockSubnet(expected.CIDR, &expected)
}

func (e *Engine) unblockSubnet(cidr string, expected *SubnetEntry) (resultErr error) {
	op := e.newOp()
	defer func() { e.legacyFirewallFailure(op, "unblock_subnet", cidr, "", "", 0, resultErr) }()

	e.mu.Lock()
	defer e.mu.Unlock()

	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("invalid CIDR: %s", cidr)
	}

	targetSet, _, _ := e.resolveSubnetSet(network)
	if targetSet == nil {
		return fmt.Errorf("no matching set for %s (IPv6 disabled?)", cidr)
	}

	prior := e.loadStateFile()
	next := copyFirewallState(prior)
	cidr = network.String()
	if expected == nil {
		next.BlockedNet = slices.DeleteFunc(next.BlockedNet, func(entry SubnetEntry) bool { return entry.CIDR == cidr })
	} else {
		if e.stateReadErr != nil {
			return e.stateReadErr
		}
		now := e.expiryNow()
		lease := e.leaseAtLocked(now)
		// A conditional unban consumes one row from the caller's snapshot.
		i := slices.IndexFunc(next.BlockedNet, func(entry SubnetEntry) bool {
			return entry.CIDR == cidr && entry.enforced(now, lease) && entry.ActionID == expected.ActionID &&
				entry.Unverified == expected.Unverified && entry.Reason == expected.Reason &&
				entry.Source == expected.Source && entry.Automatic == expected.Automatic &&
				entry.BlockedAt.Equal(expected.BlockedAt) && entry.ExpiresAt.Equal(expected.ExpiresAt)
		})
		if i < 0 {
			return ErrBlockChanged
		}
		next.BlockedNet = slices.Delete(next.BlockedNet, i, i+1)
	}
	if err := e.updateSubnetMutation(prior, next, ActionRequest{Operation: "unblock_subnet", Target: cidr, op: op}, nil); err != nil {
		return err
	}

	e.legacyActionAuditLocked(op, "unblock_subnet", cidr, "", "", 0)
	return nil
}

// resolveSubnetSet returns the correct blocked_nets set and start/end keys
// for a CIDR. Returns (nil, nil, nil) when IPv6 is disabled for a v6 CIDR,
// or when lastIPInRange cannot produce an interval end (malformed
// net.IPNet whose IP is neither 4 nor 16 bytes) -- callers already check
// for a nil set, so this also short-circuits the degenerate case where
// nextIP(nil) would feed an empty Key to the kernel.
func (e *Engine) resolveSubnetSet(network *net.IPNet) (*nftables.Set, net.IP, net.IP) {
	end := lastIPInRange(network)
	if end == nil {
		return nil, nil, nil
	}
	if start := network.IP.To4(); start != nil {
		return e.setBlockedNet, start, end
	}
	if e.setBlockedNet6 != nil {
		return e.setBlockedNet6, network.IP.To16(), end
	}
	return nil, nil, nil
}

func intervalSetElements(start, end net.IP) []nftables.SetElement {
	if start == nil || end == nil {
		return nil
	}
	return appendIntervalSetElements(nil, start, end)
}

func appendIntervalSetElements(dst []nftables.SetElement, start, end net.IP) []nftables.SetElement {
	if start == nil || end == nil {
		return dst
	}
	endMarker, ok := nextIntervalKey(end)
	if !ok {
		// nftables represents an interval through the last address with an
		// open end. Wrapping its exclusive end to zero would change its meaning.
		return append(dst, nftables.SetElement{Key: start})
	}
	return append(dst,
		nftables.SetElement{Key: start},
		nftables.SetElement{Key: endMarker, IntervalEnd: true},
	)
}

// UpdateInfraResolved records the IP set last resolved for an infra
// hostname. Replaces any previous entry for that host so the resolver's
// per-tick refresh leaves no stale ghost IPs. Pass an empty ips slice
// to remove the host entirely (e.g. when DNS stopped resolving).
func (e *Engine) UpdateInfraResolved(host string, ips []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if host == "" {
		return
	}
	if e.infraResolved == nil {
		e.infraResolved = make(map[string]map[string]struct{})
	}
	if len(ips) == 0 {
		delete(e.infraResolved, host)
		return
	}
	set := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		// Normalise via net.ParseIP so canonical form is stored
		// (collapses IPv6 forms and drops malformed values).
		if parsed := net.ParseIP(ip); parsed != nil {
			set[parsed.String()] = struct{}{}
		}
	}
	if len(set) == 0 {
		delete(e.infraResolved, host)
		return
	}
	e.infraResolved[host] = set
}

// DropInfraResolved clears all resolved IPs for a host. Equivalent to
// UpdateInfraResolved(host, nil); separate name surfaces operator
// intent at call sites that purposefully retire a hostname.
func (e *Engine) DropInfraResolved(host string) {
	e.UpdateInfraResolved(host, nil)
}

// infraIPResolvedHostLocked reports whether ip matches any IP recorded
// for any tracked infra hostname. Must be called with e.mu held; the
// existing blockIPTarget path already does so. The lookup normalizes ip
// to the same canonical form the storage path applies (net.ParseIP
// collapses IPv6 and rewrites ::ffff:1.2.3.4 to 1.2.3.4), so a caller
// passing the IPv4-mapped or uncanonical form still hits the guard.
func (e *Engine) infraIPResolvedHostLocked(ip string) (string, bool) {
	if e.infraResolved == nil {
		return "", false
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "", false
	}
	key := parsed.String()
	for host, set := range e.infraResolved {
		if _, ok := set[key]; ok {
			return host, true
		}
	}
	return "", false
}

// localAddrsCacheTTL bounds how stale the host-own-IP set can get before
// the next block call rebuilds it. The trade-off: a newly assigned local
// address could be auto-blocked for up to this window if a flagged source
// happens to share that address. Local-address changes (operator running
// `ip addr add`) are rare, so 60s keeps both the FP window and the steady
// per-block syscall cost negligible. Refreshing every miss instead would
// pin the cache to permanently-fresh under any scan storm.
const localAddrsCacheTTL = 60 * time.Second

// refreshLocalAddrsLocked rebuilds the cache of host-own interface
// addresses when the TTL has expired. Must be called with e.mu held.
// Failure leaves the previous cache in place so a transient netlink
// hiccup cannot demote the lockout guard.
func (e *Engine) refreshLocalAddrsLocked() {
	if e.localAddrs != nil && !e.localAddrsExpiresAt.IsZero() && time.Now().Before(e.localAddrsExpiresAt) {
		return
	}
	var ips []string
	if e.localAddrsLookup != nil {
		got, err := e.localAddrsLookup()
		if err != nil {
			return
		}
		ips = got
	} else {
		addrs, err := net.InterfaceAddrs()
		if err != nil {
			return
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ips = append(ips, ipnet.IP.String())
		}
	}
	set := make(map[string]struct{}, len(ips))
	for _, raw := range ips {
		key, ok := localAddrGuardKey(raw)
		if !ok {
			continue
		}
		set[key] = struct{}{}
	}
	e.localAddrs = set
	e.localAddrsExpiresAt = time.Now().Add(localAddrsCacheTTL)
}

// isUnblockableAddress reports addresses that can never legitimately be
// blocked, independent of what the interface enumeration returned.
//
// The local-address guard is built from localAddrGuardKey, which drops
// loopback and link-local, so those were the one class the guard did not
// cover -- and loopback is precisely what a control panel's own proxied
// requests appear as. A block of 127.0.0.1 was therefore accepted rather than
// refused; nothing broke only because the input chain accepts "iifname lo"
// before reaching the blocked set, leaving an entry that looked effective
// while doing nothing.
//
// Multicast and the limited broadcast address are never a packet's source:
// the kernel drops such packets before the input chain. A block on one
// matches nothing and only takes a slot in the deny set.
func isUnblockableAddress(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	return parsed.IsLoopback() ||
		parsed.IsUnspecified() ||
		parsed.IsLinkLocalUnicast() ||
		parsed.IsMulticast() ||
		parsed.Equal(net.IPv4bcast)
}

func localAddrGuardKey(raw string) (string, bool) {
	parsed := net.ParseIP(raw)
	if parsed == nil {
		return "", false
	}
	if isUnblockableAddress(raw) {
		return "", false
	}
	return parsed.String(), true
}

// isLocalAddrLocked reports whether ip is one of the daemon's own host
// addresses. Must be called with e.mu held.
func (e *Engine) isLocalAddrLocked(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	e.refreshLocalAddrsLocked()
	if len(e.localAddrs) == 0 {
		return false
	}
	_, ok := e.localAddrs[parsed.String()]
	return ok
}

// BlockedCount returns the number of live blocked IP entries the engine
// is enforcing. Sourced from the same state file Status() uses, so
// `/api/v1/status` and `csm firewall status` agree on the number. Expired
// entries are pruned by loadStateFile before being counted.
func (e *Engine) BlockedCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.loadStateFile()
	return countBlockedRules(s.Blocked, e.cfg != nil && e.cfg.IPv6)
}

// RuleCounts returns the cardinality of every firewall rule category from
// the engine state file with expired temp bans pruned. Callers needing a
// live count (e.g. Prometheus gauges) must use this rather than the bbolt
// store, which holds only the migration-time snapshot.
func (e *Engine) RuleCounts() RuleCounts {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.loadStateFile()
	s.BlockedNet = e.enforcedSubnetRowsLocked(s.BlockedNet)
	return countRuleEntries(s, e.cfg != nil && e.cfg.IPv6)
}

// BlockedSubnets returns a snapshot of the active persisted subnet blocks.
// Callers may modify the returned copy without changing the state cache.
func (e *Engine) BlockedSubnets() []SubnetEntry {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.blockedSubnetsLocked()
}

func (e *Engine) blockedSubnetsLocked() []SubnetEntry {
	return e.enforcedSubnetRowsLocked(e.loadStateFile().BlockedNet)
}

// rows belongs to the caller, which read a copy of the state cache.
func (e *Engine) enforcedSubnetRowsLocked(rows []SubnetEntry) []SubnetEntry {
	now := e.expiryNow()
	lease := e.leaseAtLocked(now)
	return slices.DeleteFunc(rows, func(row SubnetEntry) bool { return !row.enforced(now, lease) })
}

// Status returns current firewall statistics.
//
// Takes e.mu so the cached state can be read coherently. Before the
// cache existed loadStateFile was lock-free because every call did its
// own ReadFile + Unmarshal; now that loadStateFile mutates the shared
// cache + index, the lock is required.
func (e *Engine) Status() map[string]interface{} {
	e.mu.Lock()
	defer e.mu.Unlock()
	state := e.loadStateFile()
	return map[string]interface{}{
		"enabled":     e.cfg.Enabled,
		"tcp_in":      e.cfg.TCPIn,
		"tcp_out":     e.cfg.TCPOut,
		"udp_in":      e.cfg.UDPIn,
		"udp_out":     e.cfg.UDPOut,
		"infra_ips":   e.cfg.InfraIPs,
		"blocked":     len(state.Blocked) - unverifiedRows(state.Blocked),
		"allowed":     len(state.Allowed),
		"log_dropped": e.cfg.LogDropped,
	}
}

// --- State persistence ---

// initialBlockState is the pre-computed pool of nft set elements to
// seed a freshly-built csm table from persisted state. Populated by
// computeInitialBlockStateLocked and consumed by
// queueInitialBlockStateLocked.
type initialBlockState struct {
	leaseAt                  time.Time
	blocked4, blocked6       []nftables.SetElement
	allowed4, allowed6       []nftables.SetElement
	blockedNet4, blockedNet6 []nftables.SetElement
}

// computeInitialBlockStateLocked reads state.json and returns the
// nft elements needed to repopulate the blocked / allowed / blocked-
// net sets. Pure computation; does not touch nft. Safe to call from
// Apply before any AddTable / AddSet so the result can be queued
// into the same atomic netlink batch.
func (e *Engine) computeInitialBlockStateLocked() initialBlockState {
	now := e.expiryNow()
	state := e.loadStateFileAtLocked(now)
	return e.initialBlockStateFromRowsLocked(state, now)
}

// initialBlockStateFromRowsLocked also accepts a strictly read rollback image.
func (e *Engine) initialBlockStateFromRowsLocked(state FirewallState, now time.Time) initialBlockState {
	// Timeouts come from the lease clock, which a step back of the wall
	// clock cannot rewind: a reapplied block keeps only the time it had.
	lease := e.leaseAtLocked(now)
	if e.lifecycle != nil {
		sets := desiredActionSets(state, e.cfg.IPv6, now)
		return initialBlockState{leaseAt: lease, blocked4: actionElements(sets["blocked_ips"], lease), blocked6: actionElements(sets["blocked_ips6"], lease), allowed4: actionElements(sets["allowed_ips"], now), allowed6: actionElements(sets["allowed_ips6"], now), blockedNet4: actionElements(sets["blocked_nets"], now), blockedNet6: actionElements(sets["blocked_nets6"], now)}
	}

	// One reading for every row: a row must not pass the expiry check and
	// then encode the time left after a later reading.
	ibs := initialBlockState{leaseAt: lease}
	restoredBlocked := make(map[string]bool)
	for _, entry := range state.Blocked {
		if entry.Unverified {
			continue
		}
		timeout := time.Duration(0)
		if !entry.ExpiresAt.IsZero() {
			var ok bool
			if timeout, ok = blockTimeout(entry.ExpiresAt, lease); !ok {
				continue
			}
		}
		key, ok := canonicalIPKey(entry.IP)
		if !ok {
			continue
		}
		if restoredBlocked[key] {
			continue
		}
		parsed := net.ParseIP(entry.IP)
		if ip4 := parsed.To4(); ip4 != nil {
			ibs.blocked4 = append(ibs.blocked4, nftables.SetElement{Key: ip4, Timeout: timeout})
		} else if e.cfg.IPv6 {
			ibs.blocked6 = append(ibs.blocked6, nftables.SetElement{Key: parsed.To16(), Timeout: timeout})
		}
		restoredBlocked[key] = true
	}
	restoredAllowed := make(map[string]bool)
	for _, entry := range state.Allowed {
		if !entry.ExpiresAt.IsZero() && now.After(entry.ExpiresAt) {
			continue
		}
		key, ok := canonicalIPKey(entry.IP)
		if !ok {
			continue
		}
		if restoredAllowed[key] {
			continue
		}
		parsed := net.ParseIP(entry.IP)
		if ip4 := parsed.To4(); ip4 != nil {
			ibs.allowed4 = append(ibs.allowed4, nftables.SetElement{Key: ip4})
		} else if e.cfg.IPv6 {
			ibs.allowed6 = append(ibs.allowed6, nftables.SetElement{Key: parsed.To16()})
		}
		restoredAllowed[key] = true
	}
	ibs.blockedNet4, ibs.blockedNet6 = subnetIntervalElements(state.BlockedNet, e.cfg.IPv6, now, lease)
	return ibs
}

// queueInitialBlockStateLocked queues the previously-computed
// elements into the still-pending Apply netlink batch. Apply Flushes
// the whole batch as one transaction. No Flush here.
func (e *Engine) queueInitialBlockStateLocked(ibs initialBlockState) error {
	// Table discovery and rule construction can consume the saved lifetime.
	at := e.leaseNowLocked()
	refresh := func(elements []nftables.SetElement) []nftables.SetElement {
		live := elements[:0]
		for _, el := range elements {
			if el.Timeout > 0 {
				timeout, ok := blockTimeout(ibs.leaseAt.Add(el.Timeout), at)
				if !ok {
					continue
				}
				el.Timeout = timeout
			}
			live = append(live, el)
		}
		return live
	}
	ibs.blocked4, ibs.blocked6 = refresh(ibs.blocked4), refresh(ibs.blocked6)
	if err := e.addElementsChunked(e.setBlocked, ibs.blocked4); err != nil {
		return err
	}
	if e.setBlocked6 != nil {
		if err := e.addElementsChunked(e.setBlocked6, ibs.blocked6); err != nil {
			return err
		}
	}
	if err := e.addElementsChunked(e.setAllowed, ibs.allowed4); err != nil {
		return err
	}
	if e.setAllowed6 != nil {
		if err := e.addElementsChunked(e.setAllowed6, ibs.allowed6); err != nil {
			return err
		}
	}
	if err := e.addElementsChunked(e.setBlockedNet, ibs.blockedNet4); err != nil {
		return err
	}
	if e.setBlockedNet6 != nil {
		if err := e.addElementsChunked(e.setBlockedNet6, ibs.blockedNet6); err != nil {
			return err
		}
	}
	return nil
}

// addElementsChunked issues SetAddElements in fixed-size chunks. A single
// SetAddElements call encodes all elements into one netlink message whose
// size scales linearly with len(elems); the kernel's netlink socket rmem
// (typically 208 KB, tunable via net.core.rmem_max) caps how big that
// message can be before the receive path refuses it with ENOBUFS. At
// ~28 bytes per element worst-case a 1000-element chunk is ~28 KB, well
// under the default rmem and comfortably below any realistic rmem_max.
// The batch size must stay even so merged interval boundary pairs never
// split across chunks. Only the final range can have an open upper end.
func (e *Engine) addElementsChunked(s *nftables.Set, elems []nftables.SetElement) error {
	return addElementsChunked(e.conn, s, elems)
}

func addElementsChunked(conn *nftables.Conn, s *nftables.Set, elems []nftables.SetElement) error {
	const chunk = 1000
	for i := 0; i < len(elems); i += chunk {
		end := i + chunk
		if end > len(elems) {
			end = len(elems)
		}
		if err := conn.SetAddElements(s, elems[i:end]); err != nil {
			op := fmt.Sprintf("add elements to set %q chunk %d-%d", s.Name, i, end)
			logNftSetOpErr(op, "initial restore", err)
			return fmt.Errorf("adding initial elements to set %q chunk %d-%d: %w", s.Name, i, end, err)
		}
	}
	return nil
}

// logNftSetOpErr keeps operator-visible nft error logs grep-friendly.
func logNftSetOpErr(op, target string, err error) {
	fmt.Fprintf(os.Stderr, "firewall: nft %s for %s failed: %v\n", op, target, err)
}

// loadStateFile returns a deep copy of the cached firewall state with
// expired entries pruned. The on-disk state.json is re-read only when
// the file metadata key differs from the cached key (or the cache is empty).
//
// All callers must hold e.mu. The returned value is safe to mutate
// without affecting the cache; mutators write back via saveState which
// rebuilds the cache from the passed-in struct.
//
// Hot read paths (IsBlocked, IsSubnetBlocked, IsAllowed) bypass this
// allocation by consulting the index maps directly.
func (e *Engine) loadStateFile() FirewallState {
	return e.loadStateFileAtLocked(e.expiryNow())
}

func (e *Engine) loadStateFileAtLocked(now time.Time) FirewallState {
	e.ensureStateCacheAtLocked(now)
	if e.stateCache == nil {
		return FirewallState{}
	}
	s := e.stateCache
	return FirewallState{
		Blocked:     append([]BlockedEntry(nil), s.Blocked...),
		BlockedNet:  append([]SubnetEntry(nil), s.BlockedNet...),
		Allowed:     append([]AllowedEntry(nil), s.Allowed...),
		PortAllowed: append([]PortAllowEntry(nil), s.PortAllowed...),
	}
}

// loadStateFileRawLocked reads state.json without pruning expired entries.
// Expiry cleanup needs the stale rows so it can remove matching nftables
// elements before writing the active state back.
func (e *Engine) loadStateFileRawLocked() (FirewallState, bool) {
	if e.lifecycle != nil {
		state, _, err := e.readCommittedStateLocked()
		return state, err == nil
	}
	if e.stateAsideErr != nil {
		return FirewallState{}, false
	}

	stateFile := filepath.Join(e.statePath, "state.json")
	data, err := os.ReadFile(stateFile) // #nosec G304 -- filepath.Join under operator-configured statePath.
	if err != nil {
		if os.IsNotExist(err) {
			return FirewallState{}, true
		}
		e.ensureStateCacheLocked()
		return FirewallState{}, false
	}
	var state FirewallState
	if err := json.Unmarshal(data, &state); err != nil {
		e.keepPriorStateCacheAtLocked(e.expiryNow(), stateFile, err)
		return FirewallState{}, false
	}
	return state, true
}

// ensureStateCacheLocked populates or refreshes e.stateCache. Cheap on
// cache-hit (one stat). On cache-miss it does the full ReadFile +
// json.Unmarshal that the pre-cache implementation did on every call.
//
// Expired entries are pruned in-place after load so IsBlocked and the
// other index-backed lookups never report a stale block. Pruning
// updates the index maps via rebuildIndexLocked.
func (e *Engine) ensureStateCacheLocked() {
	e.ensureStateCacheAtLocked(e.expiryNow())
}

func (e *Engine) ensureStateCacheAtLocked(now time.Time) {
	if e.lifecycle != nil {
		state, _, err := e.readCommittedStateLocked()
		if err == nil {
			e.installCommittedCacheAtLocked(state, now)
		}
		return
	}
	// Preservation failure is terminal for this engine. In particular, the
	// port-allow read during a base install must not adopt replacement state.
	if e.stateAsideErr != nil {
		return
	}

	stateFile := filepath.Join(e.statePath, "state.json")
	info, statErr := os.Stat(stateFile)
	if statErr == nil && e.stateCache != nil && e.stateCacheKey.matches(info) {
		e.applyExpiryAtLocked(now)
		return
	}

	var fresh FirewallState
	switch {
	case statErr == nil:
		// #nosec G304 -- filepath.Join under operator-configured statePath.
		data, readErr := os.ReadFile(stateFile)
		if readErr != nil {
			e.keepPriorStateCacheAtLocked(now, stateFile, readErr)
			return
		}
		if err := json.Unmarshal(data, &fresh); err != nil {
			e.keepPriorStateCacheAtLocked(now, stateFile, err)
			return
		}
		e.stateCacheKey = stateFileCacheKeyFromInfo(info)
		e.stateCacheKey.savedRows = fresh.rowCount()
	case os.IsNotExist(statErr):
		e.stateCacheKey = stateFileCacheKey{}
	default:
		if e.stateCache != nil {
			e.applyExpiryAtLocked(now)
		} else {
			e.stateAsideErr = fmt.Errorf("%w: stat: %v", ErrStateNotKeptAside, statErr)
		}
		return
	}

	e.overlayUnverifiedBlockActionsLocked(&fresh)
	normalizeFirewallStateIPs(&fresh)
	e.stateCache = &fresh
	e.applyExpiryAtLocked(now)
	e.rebuildIndexLocked()
}

// keepPriorStateCacheAtLocked answers a state file the engine cannot read.
// A held cache stays, and the next write puts it back. Without one, the
// next write would replace the file and every entry in it, so the file is
// first renamed aside and the engine starts empty. If it cannot be moved,
// Apply refuses.
func (e *Engine) keepPriorStateCacheAtLocked(now time.Time, path string, cause error) {
	if e.stateCache != nil {
		e.applyExpiryAtLocked(now)
		return
	}
	base := path + ".unreadable-" + now.UTC().Format("20060102T150405Z")
	rename := e.renameStateAside
	if rename == nil {
		rename = func(old, kept string) error {
			return unix.Renameat2(unix.AT_FDCWD, old, unix.AT_FDCWD, kept, unix.RENAME_NOREPLACE)
		}
	}
	aside := base
	for collision := 0; ; collision++ {
		if collision > 0 {
			aside = fmt.Sprintf("%s-%d", base, collision)
		}
		if err := rename(path, aside); err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			e.stateAsideErr = fmt.Errorf("%w: %v; %v", ErrStateNotKeptAside, cause, err)
			return
		}
		break
	}
	e.stateSetAside = aside
	// The kept name must survive a crash before another state write.
	syncDir := e.syncStateAside
	if syncDir == nil {
		syncDir = syncKeptStateDirectory
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		e.stateAsideErr = fmt.Errorf("%w: sync kept state: %v", ErrStateNotKeptAside, err)
		return
	}
	e.stateAsideErr = nil
	e.stateCache = &FirewallState{}
	e.stateCacheKey = stateFileCacheKey{}
	e.rebuildIndexLocked()
}

func syncKeptStateDirectory(path string) error {
	// #nosec G304 -- parent of the operator-configured state path.
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

// StateSetAside names where an unreadable state file was kept when the
// engine first read its state, or "" when it read it.
func (e *Engine) StateSetAside() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stateSetAside
}

// applyExpiryAtLocked prunes expired entries from the cached state in
// place and rebuilds the index maps when something was dropped. It scans
// only when an entry is due or the cache was replaced since the last scan.
func (e *Engine) applyExpiryAtLocked(now time.Time) {
	if e.stateCache == nil {
		return
	}
	s := e.stateCache
	if !e.expiryDue.reached(s, now) {
		return
	}
	e.expiryScans++
	if e.expiryDue.state != s {
		e.expiredRows = FirewallState{}
	}
	changed := false
	if pruned, dropped := pruneBlocked(s.Blocked, now); dropped {
		s.Blocked = pruned
		changed = true
	}
	if pruned, dropped := pruneBlockedNet(s.BlockedNet, now); dropped {
		for _, entry := range s.BlockedNet {
			if entry.ActionID == "" && !entry.ExpiresAt.IsZero() && !entry.ExpiresAt.After(now) {
				e.expiredRows.BlockedNet = append(e.expiredRows.BlockedNet, entry)
			}
		}
		s.BlockedNet = pruned
		changed = true
	}
	if pruned, dropped := pruneAllowed(s.Allowed, now); dropped {
		for _, entry := range s.Allowed {
			if !entry.ExpiresAt.IsZero() && !entry.ExpiresAt.After(now) {
				e.expiredRows.Allowed = append(e.expiredRows.Allowed, entry)
			}
		}
		s.Allowed = pruned
		changed = true
	}
	if changed {
		e.rebuildIndexLocked()
	}
	e.expiryDue = nextExpiryDeadline(s)
}

// expiryNow is the time rows expire against. While the clock is held it runs
// from the saved time on elapsed time alone (HoldClock).
func (e *Engine) expiryNow() time.Time {
	now := e.wallNow()
	if !e.held.now.IsZero() {
		return e.held.now.Add(now.Sub(e.held.at))
	}
	return now
}

func (e *Engine) wallNow() time.Time {
	if e.expiryClock != nil {
		return e.expiryClock()
	}
	return time.Now()
}

// expiryDeadline is bound to the cache snapshot it was computed for, so
// replacing stateCache (reload, save, committed install) forces a fresh
// scan without each writer having to reset it. Only applyExpiryAtLocked
// changes a cached snapshot in place, and it recomputes the deadline.
//
// A cached ExpiresAt carries a monotonic reading when the entry was made
// in this process and none when it was decoded from disk. The prune
// compares on the monotonic clock only when both sides carry one. Keep
// separate minima for those clocks, plus the wall minimum of all entries
// for a lookup without a monotonic reading. Use the original timestamps:
// synthesizing a bound with Sub/Add loses clock information and saturates
// for distant expiries, causing late expiry or unnecessary scans.
type expiryDeadline struct {
	state    *FirewallState
	mono     time.Time
	wallOnly time.Time
	wall     time.Time
}

func (d expiryDeadline) reached(s *FirewallState, now time.Time) bool {
	if d.state != s {
		return true
	}
	wallNow := now.Round(0)
	if now == wallNow { //nolint:staticcheck // Equal ignores monotonic metadata; struct equality detects its absence.
		return !d.wall.IsZero() && !wallNow.Before(d.wall)
	}
	return (!d.mono.IsZero() && !now.Before(d.mono)) ||
		(!d.wallOnly.IsZero() && !wallNow.Before(d.wallOnly))
}

func nextExpiryDeadline(s *FirewallState) expiryDeadline {
	d := expiryDeadline{state: s}
	consider := func(at time.Time) {
		if at.IsZero() {
			return
		}
		wall := at.Round(0)
		if d.wall.IsZero() || wall.Before(d.wall) {
			d.wall = wall
		}
		if at != wall {
			if d.mono.IsZero() || at.Before(d.mono) {
				d.mono = at
			}
		} else if d.wallOnly.IsZero() || wall.Before(d.wallOnly) {
			d.wallOnly = wall
		}
	}
	for _, entry := range s.Blocked {
		if !entry.Unverified {
			consider(entry.ExpiresAt)
		}
	}
	for _, entry := range s.BlockedNet {
		if entry.ActionID == "" {
			consider(entry.ExpiresAt)
		}
	}
	for _, entry := range s.Allowed {
		consider(entry.ExpiresAt)
	}
	return d
}

// rebuildIndexLocked refreshes the three lookup maps from the cached
// state. Must be called any time e.stateCache is mutated.
func (e *Engine) rebuildIndexLocked() {
	if e.stateCache == nil {
		e.blockedIPIndex = nil
		e.allowedIPIndex = nil
		e.portAllowedIndex = nil
		e.blockedCIDRIndex = nil
		return
	}
	s := e.stateCache
	blocked := make(map[string]int, len(s.Blocked))
	for i, entry := range s.Blocked {
		if entry.Unverified {
			continue
		}
		blocked[entry.IP] = i
		if key, ok := canonicalIPKey(entry.IP); ok {
			blocked[key] = i
		}
	}
	e.blockedIPIndex = blocked
	allowed := make(map[string]struct{}, len(s.Allowed))
	for _, entry := range s.Allowed {
		allowed[entry.IP] = struct{}{}
		if key, ok := canonicalIPKey(entry.IP); ok {
			allowed[key] = struct{}{}
		}
	}
	e.allowedIPIndex = allowed
	portAllowed := make(map[string]struct{}, len(s.PortAllowed))
	for _, entry := range s.PortAllowed {
		portAllowed[entry.IP] = struct{}{}
		if key, ok := canonicalIPKey(entry.IP); ok {
			portAllowed[key] = struct{}{}
		}
	}
	e.portAllowedIndex = portAllowed
	subnets := make(map[string]time.Time, len(s.BlockedNet))
	for _, entry := range s.BlockedNet {
		if entry.Unverified {
			continue
		}
		// Legacy expiry is pruned from the cache. Admission rows must
		// survive unrelated writes until cleanup rebuilds the kernel set.
		var until time.Time
		if entry.ActionID != "" {
			until = entry.ExpiresAt
		}
		prev, found := subnets[entry.CIDR]
		if !found || (!prev.IsZero() && (until.IsZero() || until.After(prev))) {
			subnets[entry.CIDR] = until
		}
	}
	e.blockedCIDRIndex = subnets
}

// pruneBlocked retains unverified rows until their owner retires the
// matching attempt; expiry alone cannot settle an unknown kernel effect.
// Return the original slice when no enforced entry expired.
func pruneBlocked(in []BlockedEntry, now time.Time) ([]BlockedEntry, bool) {
	expired := 0
	for _, entry := range in {
		if !entry.Unverified && !entry.ExpiresAt.IsZero() && !entry.ExpiresAt.After(now) {
			expired++
		}
	}
	if expired == 0 {
		return in, false
	}
	out := make([]BlockedEntry, 0, len(in)-expired)
	for _, entry := range in {
		if !entry.Unverified && !entry.ExpiresAt.IsZero() && !entry.ExpiresAt.After(now) {
			continue
		}
		out = append(out, entry)
	}
	return out, true
}

func pruneBlockedNet(in []SubnetEntry, now time.Time) ([]SubnetEntry, bool) {
	expired := 0
	for _, entry := range in {
		if entry.ActionID == "" && !entry.ExpiresAt.IsZero() && !entry.ExpiresAt.After(now) {
			expired++
		}
	}
	if expired == 0 {
		return in, false
	}
	out := make([]SubnetEntry, 0, len(in)-expired)
	for _, entry := range in {
		if entry.ActionID == "" && !entry.ExpiresAt.IsZero() && !entry.ExpiresAt.After(now) {
			continue
		}
		out = append(out, entry)
	}
	return out, true
}

func pruneAllowed(in []AllowedEntry, now time.Time) ([]AllowedEntry, bool) {
	expired := 0
	for _, entry := range in {
		if !entry.ExpiresAt.IsZero() && !entry.ExpiresAt.After(now) {
			expired++
		}
	}
	if expired == 0 {
		return in, false
	}
	out := make([]AllowedEntry, 0, len(in)-expired)
	for _, entry := range in {
		if !entry.ExpiresAt.IsZero() && !entry.ExpiresAt.After(now) {
			continue
		}
		out = append(out, entry)
	}
	return out, true
}

var writeFirewallStateJSON = atomicio.AtomicWriteJSON

// saveState writes the firewall state to disk atomically (write to .tmp,
// rename into place) and rebuilds the in-memory cache to reflect the
// just-written snapshot. Callers must hold e.mu.
//
// The cache rebuild deep-copies the input slices so a caller that
// keeps mutating the local FirewallState after saveState returns cannot
// corrupt the cache.
func (e *Engine) saveState(s *FirewallState) error {
	if e.lifecycle != nil {
		return e.runDurableLocked(ActionRequest{Operation: "state", Target: "*"}, nil, *s)
	}

	if e.stateCache == nil {
		_, _ = e.loadStateFileRawLocked()
	}
	if e.stateAsideErr != nil {
		return e.stateAsideErr
	}
	return e.writeStateLocked(e.prepareStateLocked(*s))
}

// prepareStateLocked returns s as saveState writes it: with the expired
// rows and unverified marks the caller did not see, and canonical addresses.
func (e *Engine) prepareStateLocked(s FirewallState) FirewallState {
	state := copyFirewallState(s)
	e.keepExpiredRowsLocked(&state)
	e.overlayUnverifiedBlockActionsLocked(&state)
	normalizeFirewallStateIPs(&state)
	return state
}

// keepExpiredRowsLocked adds back the expired rows that state neither holds
// nor replaces. Cleanup clears expiredRows first, as it saves complete rows.
func (e *Engine) keepExpiredRowsLocked(state *FirewallState) {
	// Index once per save. Pairwise comparisons parse every address
	// repeatedly under the engine lock after a large batch expires.
	if expired := e.expiredRows.Allowed; len(expired) != 0 {
		seen := make(map[allowedKey]bool, len(state.Allowed)+len(expired))
		for _, row := range state.Allowed {
			seen[allowedKey{stateIPKey(row.IP), row.Source}] = true
		}
		for _, row := range expired {
			key := allowedKey{stateIPKey(row.IP), row.Source}
			if !seen[key] {
				state.Allowed = append(state.Allowed, row)
				seen[key] = true
			}
		}
	}
	if expired := e.expiredRows.BlockedNet; len(expired) != 0 {
		seen := make(map[string]bool, len(state.BlockedNet)+len(expired))
		for _, row := range state.BlockedNet {
			if row.ActionID == "" {
				seen[row.CIDR] = true
			}
		}
		for _, row := range expired {
			if !seen[row.CIDR] {
				state.BlockedNet = append(state.BlockedNet, row)
				seen[row.CIDR] = true
			}
		}
	}
}

// writeStateLocked persists a prepared state without merging rows. Callers
// must first load the prior state and preserve any pending action marks.
func (e *Engine) writeStateLocked(state FirewallState) error {
	path := filepath.Join(e.statePath, "state.json")
	if err := writeFirewallStateJSON(path, 0o600, &state); err != nil {
		if firewallStateFileMatches(path, 0o600, &state) {
			e.setStateCacheLocked(path, &state)
			return &stateDurabilityError{cause: err}
		}
		fmt.Fprintf(os.Stderr, "firewall: persist state.json failed: %v\n", err)
		// A failed write must not make a held engine fresh again: unreadable
		// external state still needs the last known snapshot for the retry.
		e.stateCacheKey = stateFileCacheKey{}
		return err
	}
	e.setStateCacheLocked(path, &state)
	e.unverifiedBlockActions = nil
	e.failedBlockActions = nil
	e.blockBatchStateErr = nil
	e.blockRemovalPending = false
	return nil
}

func firewallStateFileMatches(path string, perm os.FileMode, s *FirewallState) bool {
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != perm {
		return false
	}
	want, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return false
	}
	// #nosec G304 -- path is the engine-owned state file path.
	got, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return bytes.Equal(got, want)
}

func (e *Engine) setStateCacheLocked(path string, s *FirewallState) {
	var cacheKey stateFileCacheKey
	if info, statErr := os.Stat(path); statErr == nil {
		cacheKey = stateFileCacheKeyFromInfo(info)
		cacheKey.savedRows = s.rowCount()
	}

	state := copyFirewallState(*s)
	e.overlayUnverifiedBlockActionsLocked(&state)
	normalizeFirewallStateIPs(&state)
	e.stateCache = &FirewallState{
		Blocked:     append([]BlockedEntry(nil), state.Blocked...),
		BlockedNet:  append([]SubnetEntry(nil), state.BlockedNet...),
		Allowed:     append([]AllowedEntry(nil), state.Allowed...),
		PortAllowed: append([]PortAllowEntry(nil), state.PortAllowed...),
	}
	e.stateCacheKey = cacheKey
	e.rebuildIndexLocked()
}

func (e *Engine) clearStateCacheLocked() {
	e.stateCache = nil
	e.stateCacheKey = stateFileCacheKey{}
	e.rebuildIndexLocked()
}

func copyFirewallState(s FirewallState) FirewallState {
	return FirewallState{
		Blocked:     append([]BlockedEntry(nil), s.Blocked...),
		BlockedNet:  append([]SubnetEntry(nil), s.BlockedNet...),
		Allowed:     append([]AllowedEntry(nil), s.Allowed...),
		PortAllowed: append([]PortAllowEntry(nil), s.PortAllowed...),
	}
}

func upsertBlockedEntryInState(state *FirewallState, entry BlockedEntry) {
	if key, ok := canonicalIPKey(entry.IP); ok {
		entry.IP = key
	}
	out := state.Blocked[:0]
	written := false
	for _, existing := range state.Blocked {
		if sameIPString(existing.IP, entry.IP) {
			if !written {
				out = append(out, entry)
				written = true
			}
			continue
		}
		out = append(out, existing)
	}
	if !written {
		out = append(out, entry)
	}
	state.Blocked = out
}

func removeBlockedIPFromState(state *FirewallState, ip string) {
	remaining := state.Blocked[:0]
	for _, entry := range state.Blocked {
		if sameIPString(entry.IP, ip) {
			continue
		}
		remaining = append(remaining, entry)
	}
	state.Blocked = remaining
}

func upsertAllowedEntryInState(state *FirewallState, entry AllowedEntry) {
	if key, ok := canonicalIPKey(entry.IP); ok {
		entry.IP = key
	}
	out := state.Allowed[:0]
	written := false
	for _, existing := range state.Allowed {
		if sameIPString(existing.IP, entry.IP) && existing.Source == entry.Source {
			if !written {
				out = append(out, entry)
				written = true
			}
			continue
		}
		out = append(out, existing)
	}
	if !written {
		out = append(out, entry)
	}
	state.Allowed = out
}

func addSubnetEntryIfMissingInState(state *FirewallState, entry SubnetEntry) bool {
	for _, existing := range state.BlockedNet {
		if existing.CIDR == entry.CIDR {
			return false
		}
	}
	state.BlockedNet = append(state.BlockedNet, entry)
	return true
}

func isNftNotFound(err error) bool {
	return errors.Is(err, syscall.ENOENT)
}

func (e *Engine) restoreBlockStateAfterFailureLocked(state FirewallState, ip string) error {
	if err := e.saveState(&state); err != nil {
		fmt.Fprintf(os.Stderr, "firewall: restore state after failed block for %s failed: %v\n", ip, err)
		return err
	}
	return nil
}

func (e *Engine) saveBlockedEntry(entry BlockedEntry) error {
	if entry.Source == "" {
		entry.Source = InferProvenance("block", entry.Reason)
	}
	if key, ok := canonicalIPKey(entry.IP); ok {
		entry.IP = key
	}
	state := e.loadStateFile()
	upsertBlockedEntryInState(&state, entry)
	return e.saveState(&state)
}

func (e *Engine) removeBlockedState(ip string) error {
	state := e.loadStateFile()
	var remaining []BlockedEntry
	for _, entry := range state.Blocked {
		if !sameIPString(entry.IP, ip) {
			remaining = append(remaining, entry)
		}
	}
	state.Blocked = remaining
	return e.saveState(&state)
}

func (e *Engine) saveAllowedEntry(entry AllowedEntry) error {
	if entry.Source == "" {
		entry.Source = InferProvenance("allow", entry.Reason)
	}
	if key, ok := canonicalIPKey(entry.IP); ok {
		entry.IP = key
	}
	state := e.loadStateFile()
	upsertAllowedEntryInState(&state, entry)
	return e.saveState(&state)
}

func (e *Engine) removeAllowedState(ip string) error {
	state := e.loadStateFile()
	var remaining []AllowedEntry
	for _, entry := range state.Allowed {
		if !sameIPString(entry.IP, ip) {
			remaining = append(remaining, entry)
		}
	}
	state.Allowed = remaining
	return e.saveState(&state)
}

// removeAllowedStateBySource reports whether the final source was removed.
func (e *Engine) removeAllowedStateBySource(ip, source string) (bool, error) {
	state := e.loadStateFile()
	found, ipGone := removeAllowedSourceFromState(&state, ip, source)
	if !found {
		return false, nil
	}
	if err := e.saveState(&state); err != nil {
		return false, err
	}
	return ipGone, nil
}

func removeAllowedSourceFromState(state *FirewallState, ip, source string) (found, ipGone bool) {
	remaining := state.Allowed[:0]
	ipGone = true
	for _, entry := range state.Allowed {
		if sameIPString(entry.IP, ip) && entry.Source == source {
			found = true
			continue
		}
		remaining = append(remaining, entry)
		if sameIPString(entry.IP, ip) {
			ipGone = false
		}
	}
	state.Allowed = remaining
	return found, ipGone
}

func (e *Engine) saveSubnetEntry(entry SubnetEntry) error {
	if entry.Source == "" {
		entry.Source = InferProvenance("block_subnet", entry.Reason)
	}
	state := e.loadStateFile()
	if !addSubnetEntryIfMissingInState(&state, entry) {
		return nil
	}
	return e.saveState(&state)
}

func (e *Engine) isSubnetBlockedStateLocked(cidr string) bool {
	e.ensureStateCacheLocked()
	until, ok := e.blockedCIDRIndex[cidr]
	return ok && (until.IsZero() || until.After(e.leaseNowLocked()))
}

func (e *Engine) removeSubnetState(cidr string) error {
	state := e.loadStateFile()
	var remaining []SubnetEntry
	for _, entry := range state.BlockedNet {
		if entry.CIDR != cidr {
			remaining = append(remaining, entry)
		}
	}
	state.BlockedNet = remaining
	return e.saveState(&state)
}

// IP helpers (nextIP, lastIPInRange, fileExistsFirewall) moved to ip_helpers.go (no build tag).
