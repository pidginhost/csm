package firewall

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// allowTable is the engine's view: one dyndns allow per address.
type allowTable map[string]string

func (a allowTable) AllowIP(ip, reason, _ string) error       { a[ip] = reason; return nil }
func (a allowTable) RemoveAllowIPBySource(ip, _ string) error { delete(a, ip); return nil }

// answers is a DNS table; a host without an entry fails to resolve.
type answers map[string][]string

func (a answers) lookup(_ context.Context, host string) ([]string, error) {
	if ips := a[host]; len(ips) > 0 {
		return slices.Clone(ips), nil
	}
	return nil, errors.New("no such host")
}

func wantAllowed(t *testing.T, table allowTable, want ...string) {
	t.Helper()
	if got := slices.Sorted(maps.Keys(table)); !slices.Equal(got, want) {
		t.Fatalf("allowed = %v, want %v", got, want)
	}
}

func TestDynDNSKeepsAddressAnotherHostStillUses(t *testing.T) {
	table := allowTable{}
	dns := answers{"a.example": {"192.0.2.1"}, "b.example": {"192.0.2.1"}}
	d := NewDynDNSResolver([]string{"a.example", "b.example"}, table)
	d.lookupFn = dns.lookup
	d.resolveAll()

	dns["a.example"] = []string{"192.0.2.2"}
	d.resolveAll()
	d.resolveAll()
	wantAllowed(t, table, "192.0.2.1", "192.0.2.2")

	dns["b.example"] = []string{"192.0.2.3"}
	d.resolveAll()
	wantAllowed(t, table, "192.0.2.2", "192.0.2.3")
}

func TestDynDNSRemovesSharedAddressWhenEveryHostMoves(t *testing.T) {
	table := allowTable{}
	dns := answers{"a.example": {"192.0.2.1"}, "b.example": {"192.0.2.1"}}
	d := NewDynDNSResolver([]string{"a.example", "b.example"}, table)
	d.lookupFn = dns.lookup
	d.resolveAll()

	dns["a.example"], dns["b.example"] = []string{"192.0.2.2"}, []string{"192.0.2.3"}
	d.resolveAll()
	wantAllowed(t, table, "192.0.2.2", "192.0.2.3")
}

func restarted(table allowTable, dns answers, hosts ...string) *DynDNSResolver {
	d := NewDynDNSResolver(hosts, table)
	d.lookupFn = dns.lookup
	var rows []AllowedEntry
	for ip, reason := range table {
		rows = append(rows, AllowedEntry{IP: ip, Reason: reason, Source: SourceDynDNS})
	}
	d.RestoreAllowed(rows)
	return d
}

func TestDynDNSRemovesAddressesLeftFromBeforeRestart(t *testing.T) {
	table := allowTable{"192.0.2.1": "dyndns: a.example", "192.0.2.9": "dyndns: removed.example"}
	dns := answers{"a.example": {"192.0.2.2"}}
	restarted(table, dns, "a.example").resolveAll()
	wantAllowed(t, table, "192.0.2.2")
}

func TestDynDNSRemovesSavedAddressesWithoutConfiguredHosts(t *testing.T) {
	table := allowTable{"192.0.2.9": "dyndns: removed.example"}
	restarted(table, answers{}).resolveAll()
	wantAllowed(t, table)
}

func TestDynDNSKeepsSavedAddressWhileLookupFails(t *testing.T) {
	table := allowTable{"192.0.2.1": "dyndns: a.example"}
	d := restarted(table, answers{}, "a.example")
	d.gracePeriod = -1
	d.resolveAll()
	d.resolveAll()
	wantAllowed(t, table, "192.0.2.1")
}

// A saved allow names one host even when several shared the address, so it
// waits until every configured host has resolved.
func TestDynDNSKeepsSavedAddressUntilOtherHostsResolve(t *testing.T) {
	for _, owner := range []string{"a.example", "removed.example"} {
		table := allowTable{"192.0.2.1": "dyndns: " + owner}
		dns := answers{"a.example": {"192.0.2.2"}}
		d := restarted(table, dns, "a.example", "b.example")
		d.resolveAll()
		wantAllowed(t, table, "192.0.2.1", "192.0.2.2")

		dns["b.example"] = []string{"192.0.2.1"}
		d.resolveAll()
		d.resolveAll()
		wantAllowed(t, table, "192.0.2.1", "192.0.2.2")

		dns["b.example"] = []string{"192.0.2.3"}
		d.resolveAll()
		wantAllowed(t, table, "192.0.2.2", "192.0.2.3")
	}
}

// A host that never resolves must not keep addresses learned since the start.
func TestDynDNSDeadHostDoesNotHoldNewAddresses(t *testing.T) {
	table := allowTable{}
	dns := answers{"a.example": {"192.0.2.1"}}
	d := restarted(table, dns, "a.example", "dead.example")
	d.resolveAll()
	dns["a.example"] = []string{"192.0.2.2"}
	d.resolveAll()
	wantAllowed(t, table, "192.0.2.2")
}

func TestDynDNSRestoreIgnoresOtherAllows(t *testing.T) {
	d := NewDynDNSResolver(nil, allowTable{})
	d.RestoreAllowed([]AllowedEntry{
		{IP: "192.0.2.1", Reason: "dyndns: a.example", Source: SourceCLI},
		{IP: "192.0.2.2", Reason: "office", Source: SourceDynDNS},
	})
	if len(d.resolved) != 0 {
		t.Fatalf("tracked = %v, want none", d.resolved)
	}
}

// Two hanging lookups use up a round. The hosts behind them are looked up in
// the next one, and a removed host loses its allow all the same.
func TestDynDNSHangingHostsDoNotStarveLaterOnes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		table := allowTable{"192.0.2.9": "dyndns: removed.example"}
		dns := answers{"c.example": {"192.0.2.3"}, "d.example": {"192.0.2.4"}}
		d := restarted(table, dns, "hung-a.example", "hung-b.example", "c.example", "d.example")
		// Every host has resolved before, so none can still need the saved allow.
		for _, host := range d.hosts {
			d.markLastSuccess(host)
		}
		tried := map[string]int{}
		d.lookupFn = func(ctx context.Context, host string) ([]string, error) {
			tried[host]++
			if !strings.HasPrefix(host, "hung-") {
				return dns.lookup(ctx, host)
			}
			select {
			case <-time.After(dyndnsTickBudget/2 + time.Second):
				return nil, errors.New("server misbehaving")
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		d.runTick(t.Context())
		wantAllowed(t, table)
		d.runTick(t.Context())
		wantAllowed(t, table, "192.0.2.3", "192.0.2.4")
		for range 4 {
			d.runTick(t.Context())
		}
		for _, host := range d.hosts {
			if tried[host] < 3 {
				t.Errorf("%s was looked up %d times in 6 rounds", host, tried[host])
			}
		}
	})
}
