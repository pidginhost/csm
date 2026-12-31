// Package blockop runs an operator's block or unblock of one address. The
// CLI and the Web UI both come here, so the checks, the firewall change and
// the records that follow it are the same whoever asks. Callers keep what
// belongs to their transport: parsing, permissions, the operator's identity
// in their own audit log, and wording.
//
// Callers differ on purpose in two ways. The Web UI refuses to block a
// private address, which the CLI may block. The Web UI's threat page keeps a
// longer block it finds (KeepLonger), every other caller replaces it.
package blockop

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/attackdb"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/incident"
	"github.com/pidginhost/csm/internal/store"
)

// AuditPendingWarning says a change is live but its audit event is not
// written yet. The change must not be sent again.
const AuditPendingWarning = "applied; its audit record is still pending"

// BatchAuditPendingWarning says so once for a request with many changes.
const BatchAuditPendingWarning = "applied; some audit records are still pending"

var (
	// ErrUnavailable means no firewall engine is running.
	ErrUnavailable = errors.New("firewall engine not available")
	// ErrSelfServiceUnsupported means the firewall cannot tell a
	// self-service unban from an operator's release.
	ErrSelfServiceUnsupported = errors.New("self-service unban is not supported")
)

// InvalidRequestError is a request refused before it reached the firewall.
type InvalidRequestError struct{ Err error }

func (e *InvalidRequestError) Error() string { return e.Err.Error() }
func (e *InvalidRequestError) Unwrap() error { return e.Err }

// Firewall is what every blocker offers. The engine also has the optional
// methods below; a limited blocker may lack them.
type Firewall interface {
	BlockIP(ip, reason string, timeout time.Duration) error
	UnblockIP(ip string) error
}

type (
	// ForceBlocker blocks whatever the automatic dry run says.
	ForceBlocker interface {
		BlockIPForce(ip, reason, source string, timeout time.Duration) error
	}
	// LifetimeKeeper blocks unless the address already has a longer block.
	LifetimeKeeper interface {
		BlockIPForcePreserveLifetime(ip, reason, source string, timeout time.Duration) error
	}
	// CloudflareChecker reports whether the firewall still accepts web traffic.
	CloudflareChecker interface{ CloudflareCovers(ip string) bool }
	selfUnbanner      interface{ UnbanIP(ip string) error }
	undoer            interface {
		UndoJournaled(id string) (firewall.JournalRecord, error)
	}
	subnetCoverer interface {
		BlockedSubnetCovering(ip string) (string, bool)
	}
)

// A renamed engine method fails the build here instead of dropping a step.
var (
	_ Firewall          = (*firewall.Engine)(nil)
	_ checks.IPBlocker  = (*firewall.Engine)(nil)
	_ ForceBlocker      = (*firewall.Engine)(nil)
	_ LifetimeKeeper    = (*firewall.Engine)(nil)
	_ selfUnbanner      = (*firewall.Engine)(nil)
	_ undoer            = (*firewall.Engine)(nil)
	_ CloudflareChecker = (*firewall.Engine)(nil)
	_ subnetCoverer     = (*firewall.Engine)(nil)
)

var actionMu sync.Mutex

// ActionMutex serializes operator decisions about addresses across the CLI
// and the Web UI. Take it after reading the request, and release it before
// slow work that is not part of the decision.
func ActionMutex() *sync.Mutex { return &actionMu }

// Action holds the operator lock from Begin to End.
type Action struct {
	fw        Firewall
	incidents *incident.Correlator
	saves     []func()
	end       sync.Once
}

// Begin waits for its turn. fw is nil while the firewall is off; incidents
// may be nil.
func Begin(fw Firewall, incidents *incident.Correlator) *Action {
	actionMu.Lock()
	return &Action{fw: fw, incidents: incidents}
}

// End lets the next action run before waiting for incident writes. It may
// be called more than once.
func (a *Action) End() {
	a.end.Do(func() {
		actionMu.Unlock()
		// Each save must run in order even if its predecessor panics.
		// Otherwise the correlator's queue would wait forever.
		for _, save := range slices.Backward(a.saves) {
			defer save()
		}
	})
}

// BlockRequest asks for one block. Source is firewall.SourceCLI or
// firewall.SourceWebUI. A zero TTL is permanent.
type BlockRequest struct {
	IP, Reason, Source string
	TTL                time.Duration
	KeepLonger         bool   // refuse to shorten a longer block
	Evidence           bool   // also record the address as an attacker
	IncidentID         string // incident to note the block on, if any
}

// UnblockRequest asks for one release. SelfService is a hosting panel's
// unban: the address keeps its failure history.
type UnblockRequest struct {
	IP, Source  string
	SelfService bool
}

// Result describes a change that is live. Failures are later records that
// could not be written: log them, but do not report the change as failed.
type Result struct {
	IP                             string // canonical spelling
	AuditPending                   firewall.PendingAudit
	CloudflareCovered              bool   // the block does not stop web traffic
	CoveringSubnet                 string // still drops the released address
	ThreatRecorded, AttackRecorded bool
	Failures                       []error
}

// Warnings lists what the operator must know about the change.
func (r Result) Warnings() []string {
	var out []string
	if r.AuditPending {
		out = append(out, AuditPendingWarning)
	}
	if r.CloudflareCovered {
		out = append(out, firewall.CloudflareCoverageWarning)
	}
	if r.CoveringSubnet != "" {
		out = append(out, SubnetWarning(r.CoveringSubnet))
	}
	return out
}

// SubnetWarning explains why a released or allowed address stays
// unreachable: blocked subnets are dropped before allows are accepted.
func SubnetWarning(cidr string) string {
	return fmt.Sprintf("still dropped by blocked subnet %s; unblock that subnet to restore access", cidr)
}

// CoveringSubnet returns the blocked subnet that still covers ip, or "" when
// there is none or fw cannot tell.
func CoveringSubnet(fw Firewall, ip string) string {
	if c, ok := fw.(subnetCoverer); ok {
		if cidr, covered := c.BlockedSubnetCovering(ip); covered {
			return cidr
		}
	}
	return ""
}

// BlockAddress blocks req.IP whatever auto_response.dry_run says: the
// operator decided. An error means the firewall did not apply the block.
func (a *Action) BlockAddress(req BlockRequest) (Result, error) {
	ip, err := target(req.IP, req.Source, true)
	if err != nil {
		return Result{}, err
	}
	if req.TTL < 0 {
		return Result{}, &InvalidRequestError{fmt.Errorf("invalid duration %q", req.TTL)}
	}
	if a.fw == nil {
		return Result{}, ErrUnavailable
	}
	res := Result{IP: ip}
	if err := res.AuditPending.Settle(ForceBlock(a.fw, ip, req.Reason, req.Source, req.TTL, req.KeepLonger)); err != nil {
		return Result{}, err
	}

	if db := store.Global(); db != nil {
		if err := db.InvalidateUndoTargets([]string{ip}); err != nil {
			res.Failures = append(res.Failures, fmt.Errorf("invalidate IP undo: %w", err))
		}
	}
	if req.Evidence {
		if tdb := checks.GetThreatDB(); tdb != nil {
			recorded, saveErr := tdb.RecordOperatorBlock(ip, req.Reason, req.TTL)
			res.ThreatRecorded = recorded
			if saveErr != nil {
				res.Failures = append(res.Failures, fmt.Errorf("save threat record of %s: %w", ip, saveErr))
			}
		}
		if adb := attackdb.Global(); adb != nil {
			res.AttackRecorded = adb.MarkBlocked(ip)
		}
	}
	// A stale incident ID is the operator's page being out of date, not a
	// reason to refuse the block.
	if req.IncidentID != "" && a.incidents != nil {
		save, err := a.incidents.QueueOperatorBlock(req.IncidentID, ip, req.TTL)
		if err != nil {
			res.Failures = append(res.Failures, fmt.Errorf("could not note an operator block on incident %q: %w", req.IncidentID, err))
		} else if save != nil {
			a.saves = append(a.saves, save)
		}
	}
	if c, ok := a.fw.(CloudflareChecker); ok {
		res.CloudflareCovered = c.CloudflareCovers(ip)
	}
	return res, nil
}

// UnblockAddress releases req.IP and drops its automatic threat record. A
// threat record an operator made permanent stays.
func (a *Action) UnblockAddress(req UnblockRequest) (Result, error) {
	ip, err := target(req.IP, req.Source, false)
	if err != nil {
		return Result{}, err
	}
	if a.fw == nil {
		return Result{}, ErrUnavailable
	}
	unblock := a.fw.UnblockIP
	if req.SelfService {
		u, ok := a.fw.(selfUnbanner)
		if !ok {
			return Result{}, ErrSelfServiceUnsupported
		}
		unblock = u.UnbanIP
	}
	res := Result{IP: ip}
	if err := res.AuditPending.Settle(unblock(ip)); err != nil {
		return Result{}, err
	}
	blocker, _ := a.fw.(checks.IPBlocker)
	if err := checks.RemoveAutoBlockThreatRow(ip, blocker); err != nil {
		res.Failures = append(res.Failures, fmt.Errorf("drop automatic threat record of %s: %w", ip, err))
	}
	res.CoveringSubnet = CoveringSubnet(a.fw, ip)
	return res, nil
}

// UndoChange undoes one recorded firewall change and returns the record of
// the undo. An address it unblocks loses its automatic threat record, as
// after any other release.
func (a *Action) UndoChange(id string) (firewall.JournalRecord, Result, error) {
	u, ok := a.fw.(undoer)
	if !ok {
		return firewall.JournalRecord{}, Result{}, ErrUnavailable
	}
	rec, err := u.UndoJournaled(id)
	res := Result{IP: rec.Request.Target}
	if err = res.AuditPending.Settle(err); err != nil {
		return firewall.JournalRecord{}, Result{}, err
	}
	var touched []string
	for _, rows := range []firewall.JournalRows{rec.Before, rec.After} {
		for _, row := range rows.Blocked {
			touched = append(touched, row.IP)
		}
		for _, row := range rows.Allowed {
			touched = append(touched, row.IP)
		}
		for _, row := range rows.PortAllowed {
			touched = append(touched, row.IP)
			res.IP = row.IP
		}
	}
	if db := store.Global(); db != nil && len(touched) > 0 {
		if err := db.InvalidateUndoTargets(touched); err != nil {
			res.Failures = append(res.Failures, fmt.Errorf("invalidate IP undo: %w", err))
		}
	}
	blocker, _ := a.fw.(checks.IPBlocker)
	for _, ip := range rec.ReleasedAddresses() {
		if err := checks.RemoveAutoBlockThreatRow(ip, blocker); err != nil {
			res.Failures = append(res.Failures, fmt.Errorf("drop automatic threat record of %s: %w", ip, err))
		}
	}
	blocked := slices.ContainsFunc(rec.After.Blocked, func(row firewall.BlockedEntry) bool { return row.IP == res.IP })
	if c, ok := a.fw.(CloudflareChecker); ok && blocked {
		res.CloudflareCovered = c.CloudflareCovers(res.IP)
	}
	if len(touched) > 0 && !blocked {
		res.CoveringSubnet = CoveringSubnet(a.fw, res.IP)
	}
	return rec, res, nil
}

// ForceBlock is the bare firewall step for operator actions that keep their
// own records, such as bulk blocks and undo. It counts the attempt. With
// keepLonger, a timed block never shortens a longer one.
func ForceBlock(fw Firewall, ip, reason, source string, ttl time.Duration, keepLonger bool) error {
	var err error
	if keepLonger && ttl > 0 {
		k, ok := fw.(LifetimeKeeper)
		if !ok {
			return errors.New("firewall cannot keep a longer block")
		}
		err = k.BlockIPForcePreserveLifetime(ip, reason, source, ttl)
	} else if f, ok := fw.(ForceBlocker); ok {
		err = f.BlockIPForce(ip, reason, source, ttl)
	} else {
		err = fw.BlockIP(ip, reason, ttl)
	}
	checks.ObserveOperatorBlock(err, source)
	return err
}

// target returns the canonical spelling of an address the caller may name.
func target(raw, source string, block bool) (string, error) {
	var ip net.IP
	var err error
	switch {
	case source != firewall.SourceWebUI:
		if ip = net.ParseIP(raw); ip == nil {
			err = fmt.Errorf("invalid ip: %q", raw)
		}
	case block:
		ip, err = ParseBlockable(raw)
	default:
		ip, err = ParseRecorded(raw)
	}
	if err != nil {
		return "", &InvalidRequestError{err}
	}
	return ip.String(), nil
}

// ParseBlockable is ParseRecorded without private addresses, which are
// internal infrastructure.
func ParseBlockable(s string) (net.IP, error) {
	ip, err := ParseRecorded(s)
	if err != nil {
		return nil, err
	}
	if ip.IsPrivate() {
		return nil, fmt.Errorf("private address not allowed: %s", strings.TrimSpace(s))
	}
	return ip, nil
}

// ParseRecorded accepts any address CSM can record as an attack source or
// list in the firewall: the routable ones ParseBlockable accepts plus
// private addresses, which internal hosts missing from infra_ips get recorded
// under. Actions that only release an address use it.
func ParseRecorded(s string) (net.IP, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("IP address is required")
	}

	ip := net.ParseIP(s)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP address: %s", s)
	}

	if ip.IsLoopback() {
		return nil, fmt.Errorf("loopback address not allowed: %s", s)
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return nil, fmt.Errorf("link-local address not allowed: %s", s)
	}
	if ip.IsMulticast() {
		return nil, fmt.Errorf("multicast address not allowed: %s", s)
	}
	if ip.IsUnspecified() {
		return nil, fmt.Errorf("unspecified address not allowed: %s", s)
	}
	// Broadcast: 255.255.255.255
	if ip.Equal(net.IPv4bcast) {
		return nil, fmt.Errorf("broadcast address not allowed: %s", s)
	}

	return ip, nil
}
