package checks

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/config"
)

const (
	proxyNamesMax     = 128
	proxyNameAddrsMax = 256
	// A single name can occur on thousands of different ports.
	proxyTargetsMax   = 2 * proxyNamesMax * proxyNameAddrsMax
	proxyLookupBudget = time.Second
	proxyLookupRetry  = time.Minute
	// A proxy can keep its startup address across rotating DNS answers.
	proxyNameKeep = time.Hour
)

var proxyLookup = net.DefaultResolver.LookupNetIP

type proxyDials struct {
	backends []config.ProxyBackend
	uids     map[uint32]bool
	workers  map[int]time.Duration
	master   string
	anyUID   bool // the caller checked the HAProxy system account
}

func (d proxyDials) from(uid uint32) bool { return d.anyUID || d.uids[uid] }

type proxyName struct{ host, network string }

type proxyAnswer struct {
	seen  map[netip.Addr]time.Time
	retry time.Time
}

// A zero deadline is a literal in the running configuration.
type proxyTargets map[netip.AddrPort]time.Time

func (s proxyTargets) contains(dst netip.AddrPort, now time.Time) bool {
	until, found := s[dst]
	return found && (until.IsZero() || now.Before(until))
}

type proxyBackends struct {
	sync.Mutex
	read    time.Time
	set     proxyTargets
	dials   proxyDials
	refresh sync.Mutex // serializes discovery and protects names
	names   map[proxyName]*proxyAnswer
}

var liveProxyRefreshes sync.WaitGroup

// WaitForProxyRefreshes joins live refreshes once the sole event consumer
// has stopped calling LiveConnections. Periodic scans run independently.
// Even a cache hit can start one without producing a finding to confirm.
func WaitForProxyRefreshes() { liveProxyRefreshes.Wait() }

func (b *proxyBackends) cached(uid uint32, dst netip.AddrPort, live bool) (hit, fresh bool) {
	b.Lock()
	defer b.Unlock()
	now := haproxyClock()
	age := now.Sub(b.read)
	if b.set == nil || age < 0 || age >= time.Minute {
		return false, false
	}
	hit = b.dials.from(uid) && b.set.contains(dst, now)
	// Refresh active live targets before the snapshot expires. Misses
	// can detect a reload sooner, but cannot trigger a scan per event.
	return hit, age < 5*time.Second || hit && (!live || age < 30*time.Second)
}

func (b *proxyBackends) has(uid uint32, ip net.IP, port uint16, read func() (proxyDials, bool), live bool) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	dst := netip.AddrPortFrom(addr.Unmap(), port)
	hit, fresh := b.cached(uid, dst, live)
	if fresh {
		return hit
	}
	// The event consumer must never wait for /proc, configuration or
	// DNS. Only a verified, unexpired snapshot can suppress its finding.
	if live {
		if b.refresh.TryLock() {
			liveProxyRefreshes.Go(func() {
				defer b.refresh.Unlock()
				if _, refreshed := b.cached(uid, dst, true); !refreshed {
					b.reload(read)
				}
			})
		}
		return hit
	}
	b.refresh.Lock()
	defer b.refresh.Unlock()
	if hit, fresh = b.cached(uid, dst, false); fresh {
		return hit
	}
	b.reload(read)
	hit, _ = b.cached(uid, dst, false)
	return hit
}

// Only the refresh owner replaces a snapshot. A pending edit cannot
// authorize any new addresses, even through the previous names.
func (b *proxyBackends) reload(read func() (proxyDials, bool)) {
	dials, known := read()
	sameService := dials.anyUID == b.dials.anyUID && maps.Equal(dials.uids, b.dials.uids) && dials.master == b.dials.master
	if !known && sameService {
		for pid, start := range b.dials.workers {
			if at, ok := dials.workers[pid]; ok && at == start {
				b.Lock()
				b.read = haproxyClock()
				b.Unlock()
				return
			}
		}
	}
	if !known {
		dials = proxyDials{}
	}
	if !sameService || !maps.Equal(dials.workers, b.dials.workers) || !slices.Equal(dials.backends, b.dials.backends) {
		b.names = nil
	}
	set := b.resolve(dials.backends)
	b.Lock()
	b.read, b.set, b.dials = haproxyClock(), set, dials
	b.Unlock()
}

func (b *proxyBackends) resolve(backends []config.ProxyBackend) proxyTargets {
	now := haproxyClock()
	set := make(proxyTargets)
	names := make(map[proxyName]*proxyAnswer)
	ports := make(map[proxyName]map[uint16]bool)
	for _, backend := range backends {
		if backend.Port <= 0 || backend.Port > 65535 {
			continue
		}
		port := uint16(backend.Port)
		if ip, err := netip.ParseAddr(backend.Host); err == nil {
			if ip.Zone() == "" && len(set) < proxyTargetsMax {
				set[netip.AddrPortFrom(ip.Unmap(), port)] = time.Time{}
			}
			continue
		}
		if safeRemotePorts[port] {
			continue
		}
		name := proxyName{backend.Host, backend.Network}
		if names[name] == nil {
			if len(names) == proxyNamesMax {
				continue
			}
			names[name] = b.names[name]
			if names[name] == nil {
				names[name] = &proxyAnswer{}
			}
			ports[name] = make(map[uint16]bool)
		}
		ports[name][port] = true
	}
	b.names = names

	ctx, cancel := context.WithTimeout(context.Background(), proxyLookupBudget)
	defer cancel()
	var lookups sync.WaitGroup
	for name, answer := range names {
		// Expired answers must not consume the target budget, even if a
		// lookup fails or the next retry is still pending.
		maps.DeleteFunc(answer.seen, func(_ netip.Addr, at time.Time) bool {
			return at.After(now) || now.Sub(at) >= proxyNameKeep
		})
		if !now.Before(answer.retry) {
			lookups.Go(func() { answer.lookup(ctx, name, now) })
		}
	}
	lookups.Wait()

	for name, answer := range names {
		for addr, at := range answer.seen {
			until := at.Add(proxyNameKeep)
			for port := range ports[name] {
				if len(set) >= proxyTargetsMax {
					return set
				}
				dst := netip.AddrPortFrom(addr, port)
				if old, ok := set[dst]; !ok || !old.IsZero() && until.After(old) {
					set[dst] = until
				}
			}
		}
	}
	return set
}

func (a *proxyAnswer) lookup(ctx context.Context, name proxyName, now time.Time) {
	network := "ip" + strings.TrimPrefix(name.network, "tcp")
	addrs, err := proxyLookup(ctx, network, name.host)
	fresh := make(map[netip.Addr]time.Time)
	if err == nil && ctx.Err() == nil {
		for _, addr := range addrs[:min(len(addrs), proxyNameAddrsMax)] {
			addr = addr.Unmap()
			if addr.Zone() != "" || !addr.IsGlobalUnicast() ||
				network == "ip4" && !addr.Is4() || network == "ip6" && !addr.Is6() {
				continue
			}
			fresh[addr] = now
		}
	}
	// The proxy keeps the address it resolved, whatever DNS says now, so
	// earlier answers stay until they expire.
	if len(fresh) == 0 {
		a.retry = now.Add(proxyLookupRetry)
		return
	}
	for addr, at := range a.seen {
		if len(fresh) == proxyNameAddrsMax {
			break
		}
		if _, ok := fresh[addr]; !ok {
			fresh[addr] = at
		}
	}
	a.seen, a.retry = fresh, time.Time{}
}
