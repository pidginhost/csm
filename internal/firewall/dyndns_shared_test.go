package firewall

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"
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
