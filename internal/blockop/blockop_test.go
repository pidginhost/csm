package blockop_test

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/blockop/blockoptest"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/incident"
	"github.com/pidginhost/csm/internal/metrics"
	"github.com/pidginhost/csm/internal/store"
)

func closedStore(t *testing.T) {
	t.Helper()
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	previous := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() { store.SetGlobal(previous) })
}

// Callers log what failed after an applied change, so each failure must
// reach them and name its record.
func TestFailedRecordsAreReported(t *testing.T) {
	closedStore(t)
	fw := &blockoptest.Firewall{}
	a := blockop.Begin(fw, incident.NewCorrelator(incident.CorrelatorConfig{}))
	defer a.End()
	res, err := a.BlockAddress(blockop.BlockRequest{IP: "192.0.2.10", Source: firewall.SourceCLI, IncidentID: "inc_gone"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Failures) != 2 || !strings.Contains(res.Failures[0].Error(), "undo") || !errors.Is(res.Failures[1], incident.ErrIncidentNotFound) {
		t.Errorf("block failures = %v, want the undo and incident records", res.Failures)
	}
	res, err = a.UnblockAddress(blockop.UnblockRequest{IP: "192.0.2.10", Source: firewall.SourceCLI})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Failures) != 1 || !strings.Contains(res.Failures[0].Error(), "threat record of 192.0.2.10") {
		t.Errorf("unblock failures = %v, want the threat record", res.Failures)
	}
}

func TestRequestsRefusedBeforeTheFirewall(t *testing.T) {
	fw := &blockoptest.Firewall{}
	a := blockop.Begin(fw, nil)
	defer a.End()
	for name, req := range map[string]blockop.BlockRequest{
		"negative lifetime":        {IP: "192.0.2.10", Source: firewall.SourceCLI, TTL: -time.Second},
		"private from the Web UI":  {IP: "10.1.2.3", Source: firewall.SourceWebUI},
		"loopback from the Web UI": {IP: "127.0.0.1", Source: firewall.SourceWebUI},
	} {
		var invalid *blockop.InvalidRequestError
		if _, err := a.BlockAddress(req); !errors.As(err, &invalid) {
			t.Errorf("%s = %v, want an invalid request", name, err)
		}
	}
	if len(fw.Changes) != 0 {
		t.Fatalf("the firewall saw %+v", fw.Changes)
	}
	// A private address recorded earlier can still be released.
	if _, err := a.UnblockAddress(blockop.UnblockRequest{IP: "10.1.2.3", Source: firewall.SourceWebUI}); err != nil {
		t.Errorf("release of a private address = %v", err)
	}
}

// A firewall that cannot keep the promise must refuse, not fall back to an
// operator release or a shorter block.
func TestMissingFirewallMethodsRefuse(t *testing.T) {
	fw := &blockoptest.Firewall{}
	a := blockop.Begin(fw, nil)
	defer a.End()
	if _, err := a.UnblockAddress(blockop.UnblockRequest{IP: "192.0.2.10", Source: firewall.SourceWebUI, SelfService: true}); !errors.Is(err, blockop.ErrSelfServiceUnsupported) {
		t.Errorf("self-service unban = %v", err)
	}
	if _, err := a.BlockAddress(blockop.BlockRequest{IP: "192.0.2.10", Source: firewall.SourceWebUI, TTL: time.Hour, KeepLonger: true}); err == nil {
		t.Error("a block that must keep a longer one was made without the check")
	}
	if len(fw.Changes) != 0 {
		t.Fatalf("the firewall saw %+v", fw.Changes)
	}
}

func TestBlockWithPendingAuditCountsAsLive(t *testing.T) {
	count := func() string {
		var buf bytes.Buffer
		if err := metrics.WriteOpenMetrics(&buf); err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(buf.String()) {
			if v, ok := strings.CutPrefix(line, `csm_firewall_block_outcome_total{outcome="live",source="cli"} `); ok {
				return strings.TrimSpace(v)
			}
		}
		return "0"
	}
	checks.ObserveOperatorBlock(nil, firewall.SourceCLI)
	before := count()
	fw := &blockoptest.Firewall{Err: fmt.Errorf("%w: disk full", firewall.ErrActionAuditPending)}
	if err := blockop.ForceBlock(fw, "192.0.2.10", "r", firewall.SourceCLI, 0, false); !errors.Is(err, firewall.ErrActionAuditPending) {
		t.Fatalf("ForceBlock = %v, want the pending audit passed on", err)
	}
	if after := count(); after == before {
		t.Fatalf("live blocks stayed at %s", before)
	}
}
