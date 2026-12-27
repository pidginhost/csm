package firewall

import (
	"errors"
	"net"
	"testing"
)

type canonicalAllows map[string]bool

func (a canonicalAllows) AllowIP(ip, _, _ string) error {
	a[net.ParseIP(ip).String()] = true
	return nil
}
func (a canonicalAllows) RemoveAllowIPBySource(ip, _ string) error {
	delete(a, net.ParseIP(ip).String())
	return nil
}

func TestDynDNSRestoredAliasDoesNotRevokeActiveHost(t *testing.T) {
	for _, pair := range [][2]string{{"::ffff:192.0.2.1", "192.0.2.1"}, {"2001:0db8::1", "2001:db8::1"}} {
		saved, live := pair[0], pair[1]
		table := canonicalAllows{live: true}
		d := NewDynDNSResolver([]string{"office.example"}, table)
		d.RestoreAllowed([]AllowedEntry{{IP: saved, Source: SourceDynDNS, Reason: "dyndns: removed.example"}})
		dns := answers{"office.example": {live}}
		d.lookupFn = dns.lookup
		d.resolveAll()
		d.resolveAll()
		if !table[live] {
			t.Errorf("revoked active address %s while retiring %s", live, saved)
		}
	}
}

type rejectingSharedAllow struct{ allowTable }

func (rejectingSharedAllow) AllowIP(string, string, string) error {
	return errors.New("write failed")
}

func TestDynDNSFailedSharedWriteKeepsSavedAddress(t *testing.T) {
	const ip = "192.0.2.1"
	table := allowTable{ip: "dyndns: removed.example"}
	d := NewDynDNSResolver([]string{"office.example"}, rejectingSharedAllow{table})
	d.RestoreAllowed([]AllowedEntry{{IP: ip, Source: SourceDynDNS, Reason: table[ip]}})
	dns := answers{"office.example": {ip}}
	d.lookupFn = dns.lookup
	d.resolveAll()
	wantAllowed(t, table, ip)
	dns["office.example"] = []string{"192.0.2.2"}
	d.resolveAll()
	wantAllowed(t, table)
}
