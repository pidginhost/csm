package firewall

import (
	"context"
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// hostHealth tracks per-host resolution state for the re-resolve guard.
type hostHealth struct {
	lastSuccess    time.Time
	firstFailure   time.Time
	findingEmitted bool
}

// DynDNSResolver periodically resolves hostnames and updates the firewall allowed set.
type DynDNSResolver struct {
	mu       sync.Mutex
	hosts    []string
	next     int                 // host the next cycle starts with; only the cycle uses it
	resolved map[string][]string // hostname -> all resolved IPs
	// restored holds the addresses allowed before this start. Each saved
	// allow names one host, although others may have shared the address.
	restored map[string]bool
	// infraHosts is the subset of hosts that also feed the engine's
	// infra-IP guard. When a host appears here, every successful
	// resolution additionally calls engine.UpdateInfraResolved so the
	// hostname stays blockable-refusable even when the IP behind it
	// rotates. Hosts not in this map only feed the allowed-IPs set.
	infraHosts map[string]struct{}
	engine     interface {
		AllowIP(ip, reason, source string) error
		RemoveAllowIPBySource(ip string, source string) error
	}
	// infraEngine receives infra-mode updates. Optional - separate
	// interface so the AllowIP/RemoveAllowIPBySource consumers don't
	// have to grow when an operator does not declare any infra hosts.
	infraEngine interface {
		UpdateInfraResolved(host string, ips []string)
		DropInfraResolved(host string)
	}

	// lookupFn is the context-bound DNS lookup function. Defaults to
	// net.DefaultResolver.LookupHost so callers can bound a stuck
	// resolver by cancelling the parent context. Tests may replace this
	// with a stub.
	lookupFn func(ctx context.Context, host string) ([]string, error)

	// refresh serializes firewall mutations with changes to the host list.
	refresh func(apply func())
	wake    chan struct{} // starts a cycle ahead of the period

	// Guard fields for the DNS re-resolve guard.
	muGuard      sync.RWMutex
	hostHealth   map[string]*hostHealth
	gracePeriod  time.Duration
	unresolvable map[string]struct{}
	findingSink  func(name string)
}

// NewDynDNSResolver creates a resolver for the given hostnames.
func NewDynDNSResolver(hosts []string, engine interface {
	AllowIP(ip, reason, source string) error
	RemoveAllowIPBySource(ip string, source string) error
}) *DynDNSResolver {
	r := &DynDNSResolver{
		hosts:        hosts,
		resolved:     make(map[string][]string),
		engine:       engine,
		hostHealth:   make(map[string]*hostHealth),
		unresolvable: make(map[string]struct{}),
		gracePeriod:  10 * time.Minute,
		wake:         make(chan struct{}, 1),
		refresh:      func(apply func()) { apply() },
	}
	r.lookupFn = net.DefaultResolver.LookupHost
	return r
}

// AddHost appends a hostname to the resolver's host list.
// It is safe to call concurrently. Used in tests to add hosts after construction.
func (d *DynDNSResolver) AddHost(host string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.hosts = append(d.hosts, host)
}

// SetHosts replaces the hosts to resolve; infraHosts are those of them that
// feed the infra guard. A host that left infraHosts loses its guard now. The
// allows of a host that left hosts go at the end of the next cycle, once the
// hosts that may share its addresses have resolved.
func (d *DynDNSResolver) SetHosts(hosts, infraHosts []string) {
	infra := make(map[string]struct{}, len(infraHosts))
	for _, h := range infraHosts {
		infra[h] = struct{}{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for h := range d.infraHosts {
		if _, ok := infra[h]; !ok && d.infraEngine != nil {
			d.infraEngine.DropInfraResolved(h)
		}
	}
	// A promotion should protect the last known address even if the
	// next lookup fails. A continuing host already has its DNS answer,
	// which can be newer than the allows when a firewall write failed.
	for h := range infra {
		if _, ok := d.infraHosts[h]; !ok {
			d.seedInfraLocked(h)
		}
	}
	d.hosts, d.infraHosts = slices.Clone(hosts), infra

	d.muGuard.Lock()
	defer d.muGuard.Unlock()
	maps.DeleteFunc(d.hostHealth, func(h string, _ *hostHealth) bool { return !slices.Contains(hosts, h) })
	maps.DeleteFunc(d.unresolvable, func(h string, _ struct{}) bool { return !slices.Contains(hosts, h) })
}

// SetRefresh installs a callback before Run. It refreshes the hosts and
// calls apply synchronously under the same lock as a firewall restart or
// rollback. It can withhold apply if the restored state is unavailable.
func (d *DynDNSResolver) SetRefresh(fn func(apply func())) { d.refresh = fn }

// Wake starts a cycle without waiting for the period. It never blocks.
func (d *DynDNSResolver) Wake() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// RestoreAllowed makes the saved allows the ones to track, so that addresses a
// host has left since are removed. Rows of hosts no longer listed are tracked
// too. An address without a row is forgotten: its host is allowed again when
// it next resolves. Call it before Run, or from the refresh callback after a
// rollback replaced the rows.
func (d *DynDNSResolver) RestoreAllowed(rows []AllowedEntry) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.restored = make(map[string]bool)
	saved := make(map[string][]string)
	for _, row := range rows {
		host, ok := strings.CutPrefix(row.Reason, dyndnsReasonPrefix)
		if !ok || row.Source != SourceDynDNS {
			continue
		}
		// The engine keys allows by address, even for an older row that
		// spells an IPv4 address as mapped IPv6.
		ip := net.ParseIP(row.IP)
		if ip == nil {
			continue
		}
		key := ip.String()
		saved[host] = append(saved[host], key)
		d.restored[key] = true
	}
	// A row names one host. The others that share its address keep their claim.
	for host, ips := range d.resolved {
		for _, ip := range ips {
			if d.restored[ip] && !slices.Contains(saved[host], ip) {
				saved[host] = append(saved[host], ip)
			}
		}
	}
	d.resolved = saved
	for h := range d.infraHosts {
		d.seedInfraLocked(h)
	}
}

func (d *DynDNSResolver) seedInfraLocked(host string) {
	if ips := d.resolved[host]; len(ips) > 0 && d.infraEngine != nil {
		d.infraEngine.UpdateInfraResolved(host, slices.Clone(ips))
	}
}

// RegisterInfraHost marks host as an infra hostname. Every subsequent
// successful resolution will, in addition to AllowIP, call
// engine.UpdateInfraResolved so the resolved IPs feed the infra-block
// guard. Idempotent. Wire an infra engine via SetInfraEngine before
// the resolver's first tick to make this effective.
func (d *DynDNSResolver) RegisterInfraHost(host string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.infraHosts == nil {
		d.infraHosts = make(map[string]struct{})
	}
	d.infraHosts[host] = struct{}{}
}

// SetInfraEngine wires the engine that receives infra-mode resolution
// updates. Setting it to nil disables infra routing without affecting
// the regular allowed-IPs path.
func (d *DynDNSResolver) SetInfraEngine(eng interface {
	UpdateInfraResolved(host string, ips []string)
	DropInfraResolved(host string)
}) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.infraEngine = eng
}

// markLastSuccess seeds the lastSuccess timestamp for a host to now.
// Used in tests to simulate a prior successful resolution without a real
// DNS lookup.
func (d *DynDNSResolver) markLastSuccess(host string) {
	d.muGuard.Lock()
	defer d.muGuard.Unlock()
	hh := d.hostHealth[host]
	if hh == nil {
		hh = &hostHealth{}
		d.hostHealth[host] = hh
	}
	hh.lastSuccess = time.Now()
}

// SetFindingSink installs the callback invoked when a host has been
// unresolvable for longer than gracePeriod. Called from the daemon at
// startup, after the alert pipeline is wired.
func (d *DynDNSResolver) SetFindingSink(sink func(host string)) {
	d.muGuard.Lock()
	defer d.muGuard.Unlock()
	d.findingSink = sink
}

// UnresolvableHosts lists infra_ips hostnames currently failing to resolve
// beyond the grace period.
func (d *DynDNSResolver) UnresolvableHosts() []string {
	d.muGuard.RLock()
	defer d.muGuard.RUnlock()
	out := make([]string, 0, len(d.unresolvable))
	for h := range d.unresolvable {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// Run starts the periodic resolver. Blocks until stopCh is closed.
func (d *DynDNSResolver) Run(stopCh <-chan struct{}) {
	parent, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()

	done := make(chan struct{})
	go func() {
		select {
		case <-stopCh:
			cancelParent()
		case <-done:
		}
	}()
	defer close(done)

	select {
	case <-stopCh:
		cancelParent()
		return
	default:
	}

	d.runTick(parent)

	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-parent.Done():
			return
		case <-ticker.C:
			d.runTick(parent)
		case <-d.wake:
			d.runTick(parent)
		}
	}
}

// runTick is the periodic Run helper. It bounds a single resolution
// cycle so a stuck DNS server cannot hold the ticker beyond its budget
// and stack late ticks. The per-tick budget is purposely larger than
// the default 30-second per-resolver timeout but smaller than the
// 5-minute ticker period.
func (d *DynDNSResolver) runTick(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, dyndnsTickBudget)
	defer cancel()
	d.tickOnce(ctx)
}

const (
	dyndnsTickBudget   = 60 * time.Second
	dyndnsReasonPrefix = "dyndns: "
)

// tickOnce performs one resolution cycle over all registered hosts.
// The periodic Run loop calls this; tests can call it directly. The
// context bounds the whole cycle so a single stuck DNS server cannot
// hold the tick for the resolver's implicit timeout (~30s) and pile
// late ticks on top of the configured 5-minute period. A cycle that runs out
// of time leaves off where the next one starts, so hosts that hang delay the
// others but never keep them from being looked up.
func (d *DynDNSResolver) tickOnce(ctx context.Context) {
	var pending PendingAudit
	defer func() {
		if pending {
			fmt.Fprintf(os.Stderr, "dyndns: %v\n", ErrActionAuditPending)
		}
	}()
	var hosts []string
	d.refresh(func() { hosts = d.currentHosts() })

	for start, i := d.next, 0; i < len(hosts) && ctx.Err() == nil; i++ {
		at := (start + i) % len(hosts)
		// DNS can take the entire budget. Only the result belongs under
		// the firewall lock, after checking the hosts are still current.
		host := hosts[at]
		ips, err := d.lookupFn(ctx, host)
		if ctx.Err() == context.Canceled {
			return
		}
		if !d.applyIfCurrent(hosts, func() { d.applyAnswer(host, ips, err, &pending) }) {
			return
		}
		d.next = (at + 1) % len(hosts)
	}
	if ctx.Err() == context.Canceled {
		return
	}

	// The hosts can change during the lookups. Allows the new ones need must
	// not go; the cycle that change asked for removes the rest.
	d.applyIfCurrent(hosts, func() { d.removeRetiredHosts(hosts, &pending) })
}

func (d *DynDNSResolver) applyIfCurrent(hosts []string, apply func()) bool {
	current := false
	d.refresh(func() {
		if slices.Equal(d.currentHosts(), hosts) {
			current = true
			apply()
		}
	})
	return current
}

func (d *DynDNSResolver) removeRetiredHosts(hosts []string, pending *PendingAudit) {
	d.mu.Lock()
	left := maps.Clone(d.resolved)
	d.mu.Unlock()
	for host, ips := range left {
		if slices.Contains(hosts, host) {
			continue
		}
		kept := d.dropStale(host, ips, pending)
		d.mu.Lock()
		if d.resolved[host] = kept; len(kept) == 0 {
			delete(d.resolved, host)
		}
		d.mu.Unlock()
	}
}

// SetHosts replaces the slice and AddHost only appends, so the existing
// elements remain stable while a lookup is in flight.
func (d *DynDNSResolver) currentHosts() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.hosts
}

// resolveAll is retained for backward compatibility with existing tests.
func (d *DynDNSResolver) resolveAll() {
	d.tickOnce(context.Background())
}

func (d *DynDNSResolver) applyAnswer(host string, newIPs []string, err error, pending *PendingAudit) {
	if err != nil || len(newIPs) == 0 {
		fmt.Fprintf(os.Stderr, "dyndns: failed to resolve %s: %v\n", host, err)
		d.updateGuardFailure(host)
		return
	}
	for i, ip := range newIPs {
		if addr := net.ParseIP(ip); addr != nil {
			newIPs[i] = addr.String()
		}
	}
	sort.Strings(newIPs)
	newIPs = slices.Compact(newIPs)

	d.mu.Lock()
	oldIPs := d.resolved[host]
	d.mu.Unlock()

	oldSet := make(map[string]bool)
	for _, ip := range oldIPs {
		oldSet[ip] = true
	}
	newSet := make(map[string]bool)
	var infraIPs []string
	for _, ip := range newIPs {
		newSet[ip] = true
		if parsed := net.ParseIP(ip); parsed != nil {
			infraIPs = append(infraIPs, parsed.String())
		}
	}

	stale := slices.DeleteFunc(slices.Clone(oldIPs), func(ip string) bool { return newSet[ip] })
	successIPs := d.dropStale(host, stale, pending)

	// Add new IPs
	reason := dyndnsReasonPrefix + host
	for _, ip := range newIPs {
		if oldSet[ip] {
			successIPs = append(successIPs, ip) // already allowed
			continue
		}
		if err := pending.Settle(d.engine.AllowIP(ip, reason, SourceDynDNS)); err != nil {
			fmt.Fprintf(os.Stderr, "dyndns: error allowing %s (%s): %v\n", ip, host, err)
			// A shared allow already exists. Losing this claim would let
			// the previous host remove it when that host retires.
			if held, _ := d.otherClaims(host, ip); held {
				successIPs = append(successIPs, ip)
			}
			continue
		}
		successIPs = append(successIPs, ip)
		fmt.Fprintf(os.Stderr, "dyndns: %s resolved to %s (added)\n", host, ip)
	}

	// Retain active allows and old addresses whose removal still needs retrying.
	d.mu.Lock()
	d.resolved[host] = successIPs
	isInfra := false
	if _, ok := d.infraHosts[host]; ok {
		isInfra = true
	}
	infraEngine := d.infraEngine
	d.mu.Unlock()

	// Infra mode feeds the block guard from DNS itself, not from the
	// allow-list mutation result. A transient nftables write failure
	// should not make a resolved management hostname blockable.
	if isInfra && infraEngine != nil {
		infraEngine.UpdateInfraResolved(host, infraIPs)
	}

	// Successful resolution: clear any guard state.
	d.updateGuardSuccess(host)
}

// dropStale removes the allows of addresses host has left. It returns those
// to keep tracking, so the next DNS refresh retries them.
func (d *DynDNSResolver) dropStale(host string, ips []string, pending *PendingAudit) []string {
	var kept []string
	for _, ip := range ips {
		held, unknown := d.otherClaims(host, ip)
		if held {
			continue
		}
		if unknown {
			kept = append(kept, ip)
			continue
		}
		if err := pending.Settle(d.engine.RemoveAllowIPBySource(ip, SourceDynDNS)); err != nil {
			kept = append(kept, ip)
			fmt.Fprintf(os.Stderr, "dyndns: error removing %s (%s): %v\n", ip, host, err)
			continue
		}
		fmt.Fprintf(os.Stderr, "dyndns: %s removed %s (no longer resolves)\n", host, ip)
	}
	return kept
}

// otherClaims reports whether another host tracks ip, whose allow they share,
// and whether one that has not resolved since the start may still need it.
func (d *DynDNSResolver) otherClaims(host, ip string) (held, unknown bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for other, ips := range d.resolved {
		if other != host && slices.Contains(ips, ip) {
			return true, false
		}
	}
	if !d.restored[ip] {
		return false, false
	}
	d.muGuard.RLock()
	defer d.muGuard.RUnlock()
	return false, slices.ContainsFunc(d.hosts, func(other string) bool {
		hh := d.hostHealth[other]
		return other != host && (hh == nil || hh.lastSuccess.IsZero())
	})
}

// updateGuardSuccess marks a host as successfully resolved in the guard state.
func (d *DynDNSResolver) updateGuardSuccess(host string) {
	d.muGuard.Lock()
	hh := d.hostHealth[host]
	if hh == nil {
		hh = &hostHealth{}
		d.hostHealth[host] = hh
	}
	hh.lastSuccess = time.Now()
	hh.firstFailure = time.Time{}
	if _, was := d.unresolvable[host]; was {
		delete(d.unresolvable, host)
		fmt.Fprintf(os.Stderr, "dyndns: %s recovered (resolution succeeded)\n", host)
	}
	hh.findingEmitted = false
	d.muGuard.Unlock()
}

// updateGuardFailure updates guard state after a failed resolution for a host.
// If the host has been unresolvable beyond gracePeriod and no finding has been
// emitted yet, it marks the host unresolvable and invokes the finding sink.
func (d *DynDNSResolver) updateGuardFailure(host string) {
	d.muGuard.Lock()
	hh := d.hostHealth[host]
	if hh == nil {
		hh = &hostHealth{}
		d.hostHealth[host] = hh
	}
	now := time.Now()
	if hh.firstFailure.IsZero() {
		hh.firstFailure = now
	}
	since := hh.lastSuccess
	if since.IsZero() {
		since = hh.firstFailure
	}

	var sinkToCall func(string)
	if now.Sub(since) > d.gracePeriod &&
		!hh.findingEmitted {
		d.unresolvable[host] = struct{}{}
		hh.findingEmitted = true
		sinkToCall = d.findingSink
	}
	d.muGuard.Unlock()

	// Invoke sink outside the lock to prevent deadlock if sink calls back in.
	if sinkToCall != nil {
		sinkToCall(host)
	}
}
