//go:build integration

package e2e

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

func TestNFTablesEngineLifecycle(t *testing.T) {
	cfg := &firewall.FirewallConfig{
		Enabled: true,
		TCPIn:   []int{22, 80, 443, 9443},
	}
	statePath := t.TempDir()

	engine, err := firewall.NewEngine(cfg, statePath, openRows(t, statePath))
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	if err := engine.Apply(); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	t.Run("BlockUnblock", func(t *testing.T) {
		err := engine.BlockIP("192.0.2.1", "integration-test", 5*time.Minute)
		if err != nil {
			t.Fatalf("BlockIP: %v", err)
		}
		if !engine.IsBlocked("192.0.2.1") {
			t.Error("IP should be blocked after BlockIP")
		}

		err = engine.UnblockIP("192.0.2.1")
		if err != nil {
			t.Fatalf("UnblockIP: %v", err)
		}
		if engine.IsBlocked("192.0.2.1") {
			t.Error("IP should not be blocked after UnblockIP")
		}
	})

	t.Run("PermanentBlock", func(t *testing.T) {
		err := engine.BlockIP("192.0.2.2", "permanent-test", 0)
		if err != nil {
			t.Fatalf("BlockIP permanent: %v", err)
		}
		if !engine.IsBlocked("192.0.2.2") {
			t.Error("permanent block should show as blocked")
		}
		_ = engine.UnblockIP("192.0.2.2")
	})

	t.Run("AllowRemove", func(t *testing.T) {
		err := engine.AllowIP("10.99.99.1", "integration-test", firewall.SourceCLI)
		if err != nil {
			t.Fatalf("AllowIP: %v", err)
		}
		err = engine.RemoveAllowIP("10.99.99.1")
		if err != nil {
			t.Fatalf("RemoveAllowIP: %v", err)
		}
	})

	t.Run("TempAllow", func(t *testing.T) {
		err := engine.TempAllowIP("10.99.99.2", "temp-test", firewall.SourceCLI, 5*time.Minute)
		if err != nil {
			t.Fatalf("TempAllowIP: %v", err)
		}
		cleaned := engine.CleanExpiredAllows()
		if cleaned != 0 {
			t.Fatalf("fresh temporary allow was cleaned early: %d", cleaned)
		}
	})

	t.Run("BlockSubnet", func(t *testing.T) {
		err := engine.BlockSubnet("192.0.2.0/24", "subnet-test", 5*time.Minute)
		if err != nil {
			t.Fatalf("BlockSubnet: %v", err)
		}
		err = engine.UnblockSubnet("192.0.2.0/24")
		if err != nil {
			t.Fatalf("UnblockSubnet: %v", err)
		}
	})

	t.Run("AllowIPPort", func(t *testing.T) {
		err := engine.AllowIPPort("10.99.99.3", 3306, "tcp", "mysql-test", firewall.SourceCLI)
		if err != nil {
			t.Fatalf("AllowIPPort: %v", err)
		}
		err = engine.RemoveAllowIPPort("10.99.99.3", 3306, "tcp")
		if err != nil {
			t.Fatalf("RemoveAllowIPPort: %v", err)
		}
	})

	t.Run("Status", func(t *testing.T) {
		status := engine.Status()
		if status == nil {
			t.Fatal("Status should not be nil")
		}
	})

	t.Run("FlushBlocked", func(t *testing.T) {
		_ = engine.BlockIP("192.0.2.10", "flush-test", 0)
		_ = engine.BlockIP("192.0.2.11", "flush-test", 0)
		err := engine.FlushBlocked()
		if err != nil {
			t.Fatalf("FlushBlocked: %v", err)
		}
	})
}

func TestNFTablesEngineRestart(t *testing.T) {
	cfg := &firewall.FirewallConfig{
		Enabled: true,
		TCPIn:   []int{22, 80, 443},
	}
	statePath := t.TempDir()

	rows := openRows(t, statePath)
	engine1, err := firewall.NewEngine(cfg, statePath, rows)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if err = engine1.Apply(); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	const ip = "192.0.2.50"
	if err = engine1.BlockIPForce(ip, "restart-test", firewall.SourceCLI, 0); err != nil {
		t.Fatalf("BlockIPForce: %v", err)
	}
	if blocked, liveErr := engine1.IsBlockedLive(ip); liveErr != nil || !blocked {
		t.Fatalf("live block before restart = %v, %v; want true, nil", blocked, liveErr)
	}

	// A new daemon rebuilds the ruleset from persisted state on startup.
	if err = rows.Close(); err != nil {
		t.Fatal(err)
	}
	engine2, err := firewall.NewEngine(cfg, statePath, openRows(t, statePath))
	if err != nil {
		t.Fatalf("NewEngine after restart: %v", err)
	}
	if err = engine2.Apply(); err != nil {
		t.Fatalf("Apply after restart: %v", err)
	}
	if !engine2.IsBlocked(ip) {
		t.Fatal("persisted block missing after restart")
	}
	if blocked, liveErr := engine2.IsBlockedLive(ip); liveErr != nil || !blocked {
		t.Fatalf("live block after restart = %v, %v; want true, nil", blocked, liveErr)
	}
	if err = engine2.UnblockIP(ip); err != nil {
		t.Fatalf("UnblockIP after restart: %v", err)
	}
	if engine2.IsBlocked(ip) {
		t.Fatal("persisted block survived unblock after restart")
	}
	if blocked, liveErr := engine2.IsBlockedLive(ip); liveErr != nil || blocked {
		t.Fatalf("live block after unblock = %v, %v; want false, nil", blocked, liveErr)
	}
}

func openRows(t *testing.T, statePath string) *store.FirewallDB {
	t.Helper()
	db, _, err := store.OpenFirewall(statePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
