package firewall

import (
	"context"
	"fmt"
	"reflect"
	"testing"
)

type lateAuditEngine struct{ mockEngine }

func (e *lateAuditEngine) AllowIP(ip, _, _ string) error {
	e.allowed = append(e.allowed, ip)
	return fmt.Errorf("%w: disk busy", ErrActionAuditPending)
}

func (e *lateAuditEngine) RemoveAllowIPBySource(ip, _ string) error {
	e.removed = append(e.removed, ip)
	return fmt.Errorf("%w: disk busy", ErrActionAuditPending)
}

// The allow is live or gone, so the next refresh must not send it again.
func TestDynDNSDoesNotRepeatALateAudit(t *testing.T) {
	e := &lateAuditEngine{}
	d := NewDynDNSResolver([]string{"panel.example.net"}, e)
	d.resolved["panel.example.net"] = []string{"192.0.2.10"}
	d.lookupFn = func(context.Context, string) ([]string, error) { return []string{"192.0.2.11"}, nil }
	for range 3 {
		d.tickOnce(context.Background())
	}
	if !reflect.DeepEqual(e.allowed, []string{"192.0.2.11"}) || !reflect.DeepEqual(e.removed, []string{"192.0.2.10"}) {
		t.Fatalf("allowed %v, removed %v", e.allowed, e.removed)
	}
}
