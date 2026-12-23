package checks

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/config"
)

const (
	// Names past the first proxyNamesMax and addresses past
	// proxyNameAddrsMax are not exempt: root writes the configuration, but
	// whoever runs a name's DNS zone decides how large an answer is.
	proxyNamesMax     = 128
	proxyNameAddrsMax = 256
	// proxyLookupBudget bounds one refresh: the live connection tracker
	// waits for it.
	proxyLookupBudget = time.Second
	proxyLookupRetry  = time.Minute
	// Both proxies resolve a name when they load their configuration and
	// then keep the address, while a zone can hand out another one on every
	// query, so an address outlives the answer that gave it.
	proxyNameKeep = time.Hour
)

// proxyLookup resolves a backend name; a variable for tests.
var proxyLookup = net.DefaultResolver.LookupNetIP

// proxyDials is what a running proxy's configuration makes it connect to and
// the accounts it connects as.
type proxyDials struct {
	backends []config.ProxyBackend
	uids     map[uint32]bool
	anyUID   bool // the caller has judged the account
}

func (d proxyDials) from(uid uint32) bool { return d.anyUID || d.uids[uid] }

type proxyName struct{ host, network string }

type proxyAnswer struct {
	seen  map[netip.Addr]time.Time // when a lookup last returned it
	retry time.Time                // a failed name is not asked again before
}

// proxyBackends caches where one proxy on this host connects to.
type proxyBackends struct {
	sync.Mutex
	read    time.Time
	set     map[netip.AddrPort]bool
	dials   proxyDials
	refresh sync.Mutex // one process scan at a time, cache lock not held
	names   map[proxyName]*proxyAnswer
}

// has reports whether the proxy running as uid is configured to connect to
// ip on port. read returns known false when the running configuration cannot
// be told, and what was read before stands.
func (b *proxyBackends) has(uid uint32, ip net.IP, port uint16, read func() (dials proxyDials, known bool)) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	dst := netip.AddrPortFrom(addr.Unmap(), port)
	// A hit stays usable for a minute. A miss reads the configuration
	// again, since a reload can add a backend, but not for every connection.
	cached := func() (hit, fresh bool) {
		b.Lock()
		defer b.Unlock()
		age := haproxyClock().Sub(b.read)
		hit = b.set[dst] && b.dials.from(uid)
		return hit, b.set != nil && age < time.Minute && (hit || age < 5*time.Second)
	}
	if hit, fresh := cached(); fresh {
		return hit
	}
	b.refresh.Lock()
	defer b.refresh.Unlock()
	// Another caller may have read it while this one waited.
	if hit, fresh := cached(); fresh {
		return hit
	}
	b.Lock()
	dials := b.dials
	b.Unlock()
	if next, known := read(); known {
		dials = next
	}
	set := b.resolve(dials.backends)
	b.Lock()
	b.read, b.set, b.dials = haproxyClock(), set, dials
	b.Unlock()
	return set[dst] && dials.from(uid)
}

// resolve lists the addresses behind backends. A name that does not resolve
// adds none. The caller holds b.refresh.
func (b *proxyBackends) resolve(backends []config.ProxyBackend) map[netip.AddrPort]bool {
	now := haproxyClock()
	set := make(map[netip.AddrPort]bool)
	// Only names still configured are kept, with their addresses.
	names := make(map[proxyName]*proxyAnswer)
	var named []config.ProxyBackend
	for _, backend := range backends {
		if backend.Port <= 0 || backend.Port > 65535 {
			continue
		}
		port := uint16(backend.Port)
		if ip, err := netip.ParseAddr(backend.Host); err == nil {
			if ip.Zone() == "" {
				set[netip.AddrPortFrom(ip.Unmap(), port)] = true
			}
			continue
		}
		// Connections to these ports are never reported, so asking DNS
		// about them would gain nothing.
		if safeRemotePorts[port] {
			continue
		}
		named = append(named, backend)
		name := proxyName{backend.Host, backend.Network}
		if names[name] != nil || len(names) == proxyNamesMax {
			continue
		}
		if names[name] = b.names[name]; names[name] == nil {
			names[name] = &proxyAnswer{}
		}
	}
	b.names = names

	ctx, cancel := context.WithTimeout(context.Background(), proxyLookupBudget)
	defer cancel()
	var lookups sync.WaitGroup
	for name, answer := range names {
		if !now.Before(answer.retry) {
			lookups.Go(func() { answer.lookup(ctx, name, now) })
		}
	}
	lookups.Wait()

	for _, backend := range named {
		answer := names[proxyName{backend.Host, backend.Network}]
		if answer == nil {
			continue
		}
		maps.DeleteFunc(answer.seen, func(_ netip.Addr, at time.Time) bool { return now.Sub(at) > proxyNameKeep })
		for addr := range answer.seen {
			set[netip.AddrPortFrom(addr, uint16(backend.Port))] = true // #nosec G115 -- range checked above.
		}
	}
	return set
}

func (a *proxyAnswer) lookup(ctx context.Context, name proxyName, now time.Time) {
	network := "ip" + strings.TrimPrefix(name.network, "tcp")
	addrs, err := proxyLookup(ctx, network, name.host)
	if err != nil || len(addrs) == 0 {
		a.retry = now.Add(proxyLookupRetry)
		return
	}
	addrs = addrs[:min(len(addrs), proxyNameAddrsMax)]
	if a.seen == nil || len(a.seen)+len(addrs) > proxyNameAddrsMax {
		a.seen = make(map[netip.Addr]time.Time)
	}
	for _, addr := range addrs {
		a.seen[addr.Unmap().WithZone("")] = now
	}
}
