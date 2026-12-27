package firewall

import (
	"context"
	"reflect"
	"testing"
	"testing/synctest"
	"time"
)

// infraTable is the engine's infra guard: the addresses each host protects.
type infraTable map[string][]string

func (t infraTable) UpdateInfraResolved(host string, ips []string) { t[host] = ips }
func (t infraTable) DropInfraResolved(host string)                 { delete(t, host) }

func hostsResolver(table allowTable, infra infraTable, dns answers) *DynDNSResolver {
	d := NewDynDNSResolver(nil, table)
	d.SetInfraEngine(infra)
	d.lookupFn = dns.lookup
	return d
}

func wantInfra(t *testing.T, got, want infraTable) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("infra guard = %v, want %v", got, want)
	}
}

// Revoked trust must end at once and must not follow the host to a new
// address, while an added host gains its allow and its guard.
func TestDynDNSSetHostsReplacesTheConfiguredHosts(t *testing.T) {
	table, infra := allowTable{}, infraTable{}
	dns := answers{"old.example": {"192.0.2.10"}, "oldinfra.example": {"192.0.2.20"}, "new.example": {"192.0.2.30"}, "kept.example": {"192.0.2.40"}}
	d := hostsResolver(table, infra, dns)
	d.SetHosts([]string{"old.example", "kept.example", "oldinfra.example"}, []string{"oldinfra.example"})
	d.resolveAll()
	wantAllowed(t, table, "192.0.2.10", "192.0.2.20", "192.0.2.40")
	wantInfra(t, infra, infraTable{"oldinfra.example": {"192.0.2.20"}})

	// A host that stays listed keeps its address while its lookup fails.
	delete(dns, "kept.example")
	dns["old.example"], dns["oldinfra.example"] = []string{"192.0.2.11"}, []string{"192.0.2.21"}
	d.SetHosts([]string{"kept.example", "new.example"}, []string{"new.example"})
	wantInfra(t, infra, infraTable{})
	d.resolveAll()
	wantAllowed(t, table, "192.0.2.30", "192.0.2.40")
	wantInfra(t, infra, infraTable{"new.example": {"192.0.2.30"}})
}

// A name moved from infra_ips to dyndns_hosts keeps its allow only.
func TestDynDNSSetHostsMovesInfraHostToDynDNS(t *testing.T) {
	table, infra := allowTable{}, infraTable{}
	d := hostsResolver(table, infra, answers{"a.example": {"192.0.2.1"}})
	d.SetHosts([]string{"a.example"}, []string{"a.example"})
	d.resolveAll()
	d.SetHosts([]string{"a.example"}, nil)
	d.resolveAll()
	wantAllowed(t, table, "192.0.2.1")
	wantInfra(t, infra, infraTable{})
}

// Replacing a name by another for the same address must not drop the allow,
// even for a moment.
func TestDynDNSSetHostsRenameKeepsSharedAddress(t *testing.T) {
	e := &mockEngine{}
	d := NewDynDNSResolver([]string{"old.example"}, e)
	d.lookupFn = answers{"old.example": {"192.0.2.1"}, "new.example": {"192.0.2.1"}}.lookup
	d.resolveAll()
	d.SetHosts([]string{"new.example"}, nil)
	d.resolveAll()
	if len(e.removed) != 0 {
		t.Fatalf("removed %v from under the new name", e.removed)
	}
}

func TestDynDNSSetHostsForgetsUnresolvableHost(t *testing.T) {
	d := NewDynDNSResolver([]string{"dead.example"}, allowTable{})
	d.lookupFn = answers{}.lookup
	d.gracePeriod = -1
	d.resolveAll()
	if got := d.UnresolvableHosts(); len(got) != 1 {
		t.Fatalf("unresolvable = %v, want the dead host", got)
	}
	d.SetHosts(nil, nil)
	if got := d.UnresolvableHosts(); len(got) != 0 {
		t.Fatalf("unresolvable = %v after its removal, want none", got)
	}
}

// A rollback puts back the saved allows of its window's start: the address a
// host moved to inside the window is gone, the one it left is back, and so is
// the allow of a host the window had removed.
func TestDynDNSRestoreAllowedAfterRollback(t *testing.T) {
	dns := answers{"a.example": {"192.0.2.1"}, "b.example": {"192.0.2.5"}, "shared.example": {"192.0.2.5"}}
	table := allowTable{}
	d := NewDynDNSResolver([]string{"a.example", "b.example", "shared.example"}, table)
	d.lookupFn = dns.lookup
	d.resolveAll()
	dns["a.example"] = []string{"192.0.2.2"}
	d.SetHosts([]string{"a.example", "added.example", "shared.example"}, nil)
	dns["added.example"] = []string{"192.0.2.6"}
	d.resolveAll()
	wantAllowed(t, table, "192.0.2.2", "192.0.2.5", "192.0.2.6")

	clear(table)
	table["192.0.2.1"], table["192.0.2.5"] = "dyndns: a.example", "dyndns: b.example"
	d.SetHosts([]string{"a.example", "b.example", "shared.example"}, nil)
	d.RestoreAllowed([]AllowedEntry{
		{IP: "192.0.2.1", Source: SourceDynDNS, Reason: table["192.0.2.1"]},
		{IP: "192.0.2.5", Source: SourceDynDNS, Reason: table["192.0.2.5"]},
	})
	// The name in the saved row moves on while the sharer's lookup fails.
	dns["b.example"] = []string{"192.0.2.7"}
	delete(dns, "shared.example")
	d.resolveAll()
	d.resolveAll()
	wantAllowed(t, table, "192.0.2.2", "192.0.2.5", "192.0.2.7")
}

// A restart can replace the hosts while a cycle waits for DNS. That cycle
// must not remove an allow the new hosts need; the next one decides.
func TestDynDNSHostsReplacedDuringLookupsDelayRemovals(t *testing.T) {
	table := allowTable{}
	dns := answers{"a.example": {"192.0.2.1"}, "b.example": {"192.0.2.2"}}
	d := NewDynDNSResolver([]string{"a.example", "b.example"}, table)
	d.lookupFn = dns.lookup
	d.resolveAll()

	hosts := []string{"b.example"}
	d.SetRefresh(func(apply func()) {
		d.SetHosts(hosts, nil)
		apply()
	})
	d.lookupFn = func(ctx context.Context, host string) ([]string, error) {
		hosts = []string{"a.example", "b.example"} // rolled back meanwhile
		return dns.lookup(ctx, host)
	}
	d.resolveAll()
	wantAllowed(t, table, "192.0.2.1", "192.0.2.2")

	d.lookupFn = dns.lookup
	hosts = []string{"b.example"}
	d.resolveAll()
	wantAllowed(t, table, "192.0.2.2")
}

// A changed configuration is applied right away, not up to a period later.
func TestDynDNSWakeStartsACycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cycles := 0
		d := NewDynDNSResolver(nil, allowTable{})
		d.SetRefresh(func(apply func()) {
			cycles++
			apply()
		})
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() { defer close(done); d.Run(stop) }()
		synctest.Wait()
		before := cycles
		d.Wake()
		d.Wake()
		time.Sleep(time.Second)
		synctest.Wait()
		if cycles == before {
			t.Error("no cycle ran after the wake-up")
		}
		close(stop)
		<-done
	})
}

// A lookup started before a rollback cannot grant a new address or revoke
// the address just restored. Even a temporary allow would remove a block.
func TestDynDNSDiscardsLookupFromReplacedConfiguration(t *testing.T) {
	const home = "192.0.2.1"
	table := allowTable{home: "dyndns: home.example"}
	hosts := []string{"home.example"}
	d := restarted(table, nil, hosts...)
	d.SetRefresh(func(apply func()) {
		d.SetHosts(hosts, nil)
		apply()
	})
	d.lookupFn = func(context.Context, string) ([]string, error) {
		hosts = []string{"office.example"}
		return []string{"192.0.2.2"}, nil
	}
	d.resolveAll()
	wantAllowed(t, table, home)
	d.lookupFn = answers{"office.example": {home}}.lookup
	d.resolveAll()
	wantAllowed(t, table, home)
}

// On rollback the same hostname may still be configured but the saved
// allow has replaced the address learned during the confirmation window.
func TestDynDNSRechecksRestoredRowsBeforeApplyingAnswer(t *testing.T) {
	const host = "home.example"
	table := allowTable{}
	d := NewDynDNSResolver([]string{host}, table)
	d.lookupFn = answers{host: {"192.0.2.2"}}.lookup
	d.resolveAll()
	restored := false
	d.SetRefresh(func(apply func()) {
		if restored {
			d.RestoreAllowed([]AllowedEntry{{IP: "192.0.2.1", Reason: "dyndns: " + host, Source: SourceDynDNS}})
			restored = false
		}
		apply()
	})
	d.lookupFn = func(context.Context, string) ([]string, error) {
		clear(table)
		table["192.0.2.1"] = "dyndns: " + host
		restored = true
		return []string{"192.0.2.2"}, nil
	}
	d.resolveAll()
	wantAllowed(t, table, "192.0.2.2")
}

// A hostname that returns to infra_ips must regain its block protection
// even if DNS is unavailable when the administrator needs access back.
func TestDynDNSRestoresInfraGuardDuringOutage(t *testing.T) {
	const host = "office.example"
	hosts := []string{host}
	table, infra := allowTable{}, infraTable{}
	dns := answers{host: {"192.0.2.1"}}
	d := hostsResolver(table, infra, dns)
	d.SetHosts(hosts, nil)
	d.resolveAll()
	delete(dns, host)
	d.SetHosts(hosts, hosts)
	d.resolveAll()
	wantInfra(t, infra, infraTable{host: {"192.0.2.1"}})

	dns[host] = []string{"192.0.2.2"}
	d.resolveAll()
	wantInfra(t, infra, infraTable{host: {"192.0.2.2"}})
	delete(dns, host)
	delete(table, "192.0.2.2")
	table["192.0.2.1"] = "dyndns: " + host
	d.RestoreAllowed([]AllowedEntry{{IP: "192.0.2.1", Reason: table["192.0.2.1"], Source: SourceDynDNS}})
	d.resolveAll()
	wantInfra(t, infra, infraTable{host: {"192.0.2.1"}})
}
