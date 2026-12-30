// Package blockoptest holds the contract every caller of blockop must meet,
// so the CLI and the Web UI prove the same behavior through their own
// request handling.
package blockoptest

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// Firewall records the changes a caller asks for.
type Firewall struct {
	mu         sync.Mutex
	active     int
	Err        error
	Cloudflare bool
	Subnet     string
	Changes    []Change
	Overlapped bool // two changes ran at once
}

// Change is one firewall change. Unblocks leave Source and TTL empty.
type Change struct {
	Op, IP, Source string
	TTL            time.Duration
}

func (f *Firewall) apply(c Change) error {
	f.mu.Lock()
	f.active++
	f.Overlapped = f.Overlapped || f.active > 1
	f.Changes = append(f.Changes, c)
	f.mu.Unlock()
	time.Sleep(time.Millisecond) // leave room for an overlap to show
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active--
	return f.Err
}

func (f *Firewall) BlockIP(string, string, time.Duration) error {
	return errors.New("an operator block must not take the automatic path")
}

func (f *Firewall) BlockIPForce(ip, _, source string, ttl time.Duration) error {
	return f.apply(Change{Op: "block", IP: ip, Source: source, TTL: ttl})
}

func (f *Firewall) UnblockIP(ip string) error { return f.apply(Change{Op: "unblock", IP: ip}) }

func (f *Firewall) CloudflareCovers(string) bool { return f.Cloudflare }

func (f *Firewall) BlockedSubnetCovering(string) (string, bool) { return f.Subnet, f.Subnet != "" }

// Caller sends one request through a real handler and returns the text the
// operator gets, or the refusal.
type Caller struct {
	Source  string
	Block   func(ip string, ttl time.Duration) (string, error)
	Unblock func(ip string) (string, error)
}

// Run checks one caller. attach returns a caller working on fw; a nil fw
// means the firewall is off.
func Run(t *testing.T, attach func(t *testing.T, fw blockop.Firewall) Caller) {
	const ip = "192.0.2.10"
	start := func(t *testing.T, fw *Firewall) Caller {
		t.Helper()
		db, err := store.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		previous := store.Global()
		store.SetGlobal(db)
		t.Cleanup(func() { store.SetGlobal(previous); _ = db.Close() })
		t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
		if fw == nil {
			return attach(t, nil)
		}
		return attach(t, fw)
	}
	want := func(t *testing.T, fw *Firewall, changes ...Change) {
		t.Helper()
		if !slices.Equal(fw.Changes, changes) {
			t.Fatalf("firewall changes = %+v, want %+v", fw.Changes, changes)
		}
	}

	t.Run("permanent and timed block", func(t *testing.T) {
		fw := &Firewall{}
		c := start(t, fw)
		for _, ttl := range []time.Duration{0, 2 * time.Hour} {
			if text, err := c.Block(ip, ttl); err != nil || strings.Contains(text, "warning") {
				t.Fatalf("block for %s = %q, %v", ttl, text, err)
			}
		}
		want(t, fw, Change{"block", ip, c.Source, 0}, Change{"block", ip, c.Source, 2 * time.Hour})
	})

	t.Run("unblock drops the automatic threat record only", func(t *testing.T) {
		fw := &Firewall{}
		c := start(t, fw)
		tdb := checks.GetThreatDB()
		tdb.AddTemporary(ip, "auto", time.Hour)
		tdb.AddPermanent("192.0.2.11", "operator decision")
		for _, addr := range []string{ip, "192.0.2.11"} {
			if _, err := c.Unblock(addr); err != nil {
				t.Fatal(err)
			}
		}
		if _, found := store.Global().GetPermanentBlock(ip); found {
			t.Error("the automatic record survived the unblock")
		}
		if _, found := store.Global().GetPermanentBlock("192.0.2.11"); !found {
			t.Error("the operator's permanent record went with a firewall-only unblock")
		}
		want(t, fw, Change{Op: "unblock", IP: ip}, Change{Op: "unblock", IP: "192.0.2.11"})
	})

	t.Run("firewall off", func(t *testing.T) {
		c := start(t, nil)
		if _, err := c.Block(ip, 0); err == nil {
			t.Error("block reported success")
		}
		if _, err := c.Unblock(ip); err == nil {
			t.Error("unblock reported success")
		}
	})

	t.Run("refusal changes no record", func(t *testing.T) {
		fw := &Firewall{Err: fmt.Errorf("refusing: %w", firewall.ErrIPProtected)}
		c := start(t, fw)
		checks.GetThreatDB().AddTemporary(ip, "auto", time.Hour)
		for name, call := range map[string]func() (string, error){
			"block":   func() (string, error) { return c.Block(ip, 0) },
			"unblock": func() (string, error) { return c.Unblock(ip) },
		} {
			if _, err := call(); err == nil || !strings.Contains(err.Error(), "refusing: ") {
				t.Errorf("%s = %v, want the firewall's reason", name, err)
			}
		}
		if _, found := store.Global().GetPermanentBlock(ip); !found {
			t.Error("a failed unblock dropped the threat record")
		}
	})

	t.Run("invalid address", func(t *testing.T) {
		fw := &Firewall{}
		c := start(t, fw)
		if _, err := c.Block("192.0.2.300", 0); err == nil {
			t.Error("block accepted it")
		}
		if _, err := c.Unblock("192.0.2.300"); err == nil {
			t.Error("unblock accepted it")
		}
		want(t, fw)
	})

	t.Run("repeated request", func(t *testing.T) {
		fw := &Firewall{}
		c := start(t, fw)
		for range 2 {
			if _, err := c.Block(ip, 0); err != nil {
				t.Fatal(err)
			}
		}
		for range 2 {
			if _, err := c.Unblock(ip); err != nil {
				t.Fatal(err)
			}
		}
		block, unblock := Change{"block", ip, c.Source, 0}, Change{Op: "unblock", IP: ip}
		want(t, fw, block, block, unblock, unblock)
	})

	t.Run("one spelling per address", func(t *testing.T) {
		fw := &Firewall{}
		c := start(t, fw)
		if _, err := c.Block("::ffff:192.0.2.10", 0); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Unblock("2001:DB8:0::1"); err != nil {
			t.Fatal(err)
		}
		want(t, fw, Change{"block", ip, c.Source, 0}, Change{Op: "unblock", IP: "2001:db8::1"})
	})

	t.Run("only applied changes invalidate undo", func(t *testing.T) {
		fw := &Firewall{}
		c := start(t, fw)
		db := store.Global()
		queue := func(target string) store.UndoEntry {
			t.Helper()
			entry, err := db.AppendUndoEntry("operator", store.UndoEntry{Targets: []string{target}, Inverse: "restore"})
			if err != nil {
				t.Fatal(err)
			}
			return entry
		}
		other := queue("192.0.2.11")
		const mapped = "::ffff:192.0.2.10"
		for _, cause := range []error{nil, firewall.ErrActionAuditPending, firewall.ErrIPProtected} {
			fw.Err = cause
			for name, call := range map[string]func() (string, error){
				"block":   func() (string, error) { return c.Block(mapped, 0) },
				"unblock": func() (string, error) { return c.Unblock(mapped) },
			} {
				prior := queue(ip)
				_, err := call()
				refused := cause == firewall.ErrIPProtected
				if (err != nil) != refused {
					t.Fatalf("%s with %v returned %v", name, cause, err)
				}
				expected := other
				if refused {
					expected = prior
				}
				got, ok, err := db.LatestUndoEntry("operator")
				if err != nil || !ok || got.ID != expected.ID {
					t.Fatalf("%s with %v left undo %q, %t, %v, want %q", name, cause, got.ID, ok, err, expected.ID)
				}
			}
		}
	})

	// The firewall change stands: reporting an error would invite a retry.
	t.Run("failed records do not fail an applied change", func(t *testing.T) {
		fw := &Firewall{}
		c := start(t, fw)
		if err := store.Global().Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Block(ip, 0); err != nil {
			t.Errorf("block = %v", err)
		}
		if _, err := c.Unblock(ip); err != nil {
			t.Errorf("unblock = %v", err)
		}
		want(t, fw, Change{"block", ip, c.Source, 0}, Change{Op: "unblock", IP: ip})
	})

	t.Run("pending audit is a warning", func(t *testing.T) {
		fw := &Firewall{Err: fmt.Errorf("%w: disk full", firewall.ErrActionAuditPending)}
		c := start(t, fw)
		checks.GetThreatDB().AddTemporary(ip, "auto", time.Hour)
		for name, call := range map[string]func() (string, error){
			"block":   func() (string, error) { return c.Block(ip, 0) },
			"unblock": func() (string, error) { return c.Unblock(ip) },
		} {
			if text, err := call(); err != nil || !strings.Contains(text, blockop.AuditPendingWarning) {
				t.Errorf("%s = %q, %v; want the pending audit named", name, text, err)
			}
		}
		if _, found := store.Global().GetPermanentBlock(ip); found {
			t.Error("the applied unblock left the threat record")
		}
	})

	t.Run("still reachable or still dropped", func(t *testing.T) {
		fw := &Firewall{Cloudflare: true, Subnet: "192.0.2.0/24"}
		c := start(t, fw)
		if text, err := c.Block(ip, 0); err != nil || !strings.Contains(text, firewall.CloudflareCoverageWarning) {
			t.Errorf("block = %q, %v; want the Cloudflare warning", text, err)
		}
		if text, err := c.Unblock(ip); err != nil || !strings.Contains(text, blockop.SubnetWarning(fw.Subnet)) {
			t.Errorf("unblock = %q, %v; want the covering subnet named", text, err)
		}
	})

	t.Run("one change at a time", func(t *testing.T) {
		fw := &Firewall{}
		c := start(t, fw)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				if _, err := c.Block(ip, 0); err != nil {
					t.Error(err)
				}
			})
			wg.Go(func() {
				if _, err := c.Unblock(ip); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if fw.Overlapped || len(fw.Changes) != 16 {
			t.Fatalf("overlapped = %v, changes = %d; want 16 in turn", fw.Overlapped, len(fw.Changes))
		}
	})

	t.Run("waits for other operator actions", func(t *testing.T) {
		fw := &Firewall{}
		c := start(t, fw)
		blockop.ActionMutex().Lock()
		var finished atomic.Bool
		var wg sync.WaitGroup
		wg.Go(func() { _, _ = c.Block(ip, 0); finished.Store(true) })
		time.Sleep(50 * time.Millisecond)
		if finished.Load() {
			t.Error("the block ran while another action held the lock")
		}
		blockop.ActionMutex().Unlock()
		wg.Wait()
		want(t, fw, Change{"block", ip, c.Source, 0})
	})
}
