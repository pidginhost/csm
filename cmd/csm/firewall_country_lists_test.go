package main

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/geoip"
)

func TestUpdateCountryLists(t *testing.T) {
	var commands []string
	defer fakeDaemon(t, func(req control.Request) control.Response {
		commands = append(commands, req.Cmd)
		return control.Response{OK: true}
	})()
	cfg := &config.Config{StatePath: t.TempDir(), Firewall: &firewall.FirewallConfig{Enabled: true, CountryBlock: []string{"RO"}}}
	cfg.GeoIP.Editions = []string{"GeoLite2-ASN"}
	dir := filepath.Join(cfg.StatePath, "geoip")
	list := filepath.Join(dir, "RO.cidr")

	noDownload := func(string, string, string, []string) []geoip.EditionResult {
		t.Error("download without credentials")
		return nil
	}
	read := func(context.Context, *os.File, []string) (geoip.CountryRanges, error) {
		return geoip.CountryRanges{Built: time.Unix(1_790_000_000, 0), Ranges: map[string][]netip.Prefix{"RO": {netip.MustParsePrefix("192.0.2.0/24")}}}, nil
	}

	err := updateCountryLists(cfg, noDownload, read)
	if err == nil || !strings.Contains(err.Error(), "geoip.account_id") || !strings.Contains(err.Error(), dir) {
		t.Fatalf("no credentials and no database: %v", err)
	}
	if len(commands) != 0 {
		t.Errorf("daemon reloaded without new lists: %v", commands)
	}

	cfg.GeoIP.AccountID, cfg.GeoIP.LicenseKey = "1", "x"
	var asked []string
	download := func(dbDir, _, _ string, editions []string) []geoip.EditionResult {
		asked = editions
		if err := os.MkdirAll(dbDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dbDir, "GeoLite2-Country.mmdb"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		return []geoip.EditionResult{{Edition: "GeoLite2-Country", Status: "updated"}}
	}
	if err := updateCountryLists(cfg, download, read); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(asked, "GeoLite2-Country") {
		t.Errorf("downloaded %v, none of which knows countries", asked)
	}
	if got, err := os.ReadFile(list); err != nil || string(got) != "192.0.2.0/24\n" {
		t.Errorf("list = %q, %v", got, err)
	}
	if !slices.Equal(commands, []string{control.CmdGeoIPReload}) {
		t.Errorf("daemon got %v", commands)
	}

	// A failed download is an error, but the installed database is still used.
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}
	failed := func(string, string, string, []string) []geoip.EditionResult {
		return []geoip.EditionResult{{Edition: "GeoLite2-Country", Status: "error", Err: errors.New("invalid MaxMind credentials")}}
	}
	if err := updateCountryLists(cfg, failed, read); err == nil || !strings.Contains(err.Error(), "invalid MaxMind credentials") {
		t.Errorf("failed download: %v", err)
	}
	if _, err := os.Stat(list); err != nil {
		t.Errorf("list not written from the installed database: %v", err)
	}

	broken := func(context.Context, *os.File, []string) (geoip.CountryRanges, error) {
		return geoip.CountryRanges{}, errors.New("no worker")
	}
	commands = nil
	if err := updateCountryLists(cfg, failed, broken); err == nil || !strings.Contains(err.Error(), "no worker") {
		t.Errorf("unreadable database: %v", err)
	}
	if len(commands) != 0 {
		t.Errorf("daemon reloaded without anything new: %v", commands)
	}
	// A new database is the daemon's to load, whatever became of the lists.
	if err := updateCountryLists(cfg, download, broken); err == nil || len(commands) != 1 {
		t.Errorf("new database, no lists: %v, daemon got %v", err, commands)
	}
}
