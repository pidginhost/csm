//go:build linux

package firewall

import (
	"context"
	"strings"
	"testing"
)

func TestDynDNSReportsLateAuditOncePerRefresh(t *testing.T) {
	e := &lateAuditEngine{}
	d := NewDynDNSResolver([]string{"panel.example.net"}, e)
	d.resolved["retired.example.net"] = []string{"192.0.2.10"}
	d.lookupFn = func(context.Context, string) ([]string, error) { return []string{"192.0.2.11"}, nil }
	for _, want := range []int{1, 0} {
		log := captureStderr(t, func() { d.runTick(context.Background()) })
		if strings.Count(log, ErrActionAuditPending.Error()) != want || strings.Contains(log, "error ") {
			t.Fatalf("want %d warnings, got %q", want, log)
		}
	}
	if len(e.allowed) != 1 || len(e.removed) != 1 || e.removed[0] != "192.0.2.10" {
		t.Fatalf("allowed %v, removed %v", e.allowed, e.removed)
	}
}
