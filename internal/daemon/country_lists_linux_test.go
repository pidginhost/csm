package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/geoip/geoiptest"
	"github.com/pidginhost/csm/internal/parseworker"
	"github.com/pidginhost/csm/internal/workerproc"
)

// TestCountryListWorkerHelper is not a real test: it is the worker process.
func TestCountryListWorkerHelper(t *testing.T) {
	if os.Getenv("CSM_TEST_COUNTRY_LIST_WORKER") != "1" {
		return
	}
	conn, err := workerproc.ChildConn()
	if err != nil {
		os.Exit(2)
	}
	if err := parseworker.Serve(context.Background(), conn); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func countryListDaemon(t *testing.T) (*Daemon, *config.Config, *string) {
	t.Helper()
	launched := new(string)
	real := parseWorkerLauncher
	parseWorkerLauncher = func(unit workerproc.UnitConfig) workerproc.Launcher {
		*launched = unit.Prefix
		return workerproc.ExecLauncher(os.Args[0], []string{"-test.run=^TestCountryListWorkerHelper$"}, append(os.Environ(), "CSM_TEST_COUNTRY_LIST_WORKER=1"))
	}
	t.Cleanup(func() { parseWorkerLauncher = real })
	cfg := &config.Config{StatePath: t.TempDir(), Firewall: &firewall.FirewallConfig{Enabled: true, CountryBlock: []string{"RO"}}}
	if err := os.Mkdir(filepath.Join(cfg.StatePath, "geoip"), 0o700); err != nil {
		t.Fatal(err)
	}
	d := New(cfg, nil, nil, "/opt/csm/csm")
	d.geoipReader = geoip.InProcess{}
	return d, cfg, launched
}

func TestDaemonUpdatesCountryLists(t *testing.T) {
	d, cfg, launched := countryListDaemon(t)
	dir := filepath.Join(cfg.StatePath, "geoip")
	d.updateCountryLists(cfg, []string{"GeoLite2-City"})
	if *launched != "" {
		t.Error("a worker was started without a database")
	}
	db := geoiptest.Database(t, map[string][]string{"RO": {"192.0.2.0/24", "2001:db8:1::/48"}, "DE": {"198.51.100.0/24"}})
	if err := os.WriteFile(filepath.Join(dir, "GeoLite2-City.mmdb"), db, 0o600); err != nil {
		t.Fatal(err)
	}
	d.updateCountryLists(cfg, []string{"GeoLite2-City"})
	if !strings.HasPrefix(*launched, parseWorkerUnitPrefix) {
		t.Errorf("worker unit %q", *launched)
	}
	for name, want := range map[string]string{"RO.cidr": "192.0.2.0/24\n", "RO.cidr6": "2001:db8:1::/48\n"} {
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(got) != want {
			t.Errorf("%s = %q, %v", name, got, err)
		}
	}
}

// Lists in a folder of the operator's own are not the daemon's to replace.
func TestDaemonManagesOnlyItsOwnCountryLists(t *testing.T) {
	const state = "/var/lib/csm/state"
	for name, tc := range map[string]struct {
		fw   *firewall.FirewallConfig
		want bool
	}{
		"no firewall":    {nil, false},
		"firewall off":   {&firewall.FirewallConfig{CountryBlock: []string{"RO"}}, false},
		"no countries":   {&firewall.FirewallConfig{Enabled: true}, false},
		"default folder": {&firewall.FirewallConfig{Enabled: true, CountryBlock: []string{"RO"}}, true},
		"named default":  {&firewall.FirewallConfig{Enabled: true, CountryBlock: []string{"RO"}, CountryDBPath: state + "/geoip/"}, false},
		"own folder":     {&firewall.FirewallConfig{Enabled: true, CountryBlock: []string{"RO"}, CountryDBPath: "/srv/lists"}, false},
	} {
		if got := managesCountryLists(&config.Config{StatePath: state, Firewall: tc.fw}); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The update asks for a database that knows countries, also when the operator
// configured only the network one.
func TestGeoIPUpdateFetchesACountryDatabase(t *testing.T) {
	d, cfg, _ := countryListDaemon(t)
	cfg.GeoIP.AccountID, cfg.GeoIP.LicenseKey = "test-account", "x"
	cfg.GeoIP.Editions = []string{"GeoLite2-ASN"}
	requests := failUpdateRequests(t, "HEAD")
	d.doGeoIPUpdate()
	if got := requests.Load(); got != 2 {
		t.Errorf("asked for %d databases, want the network and the country one", got)
	}
	cfg.Firewall.CountryBlock = nil
	d.doGeoIPUpdate()
	if got := requests.Load(); got != 3 {
		t.Errorf("without country blocking asked for %d databases, want 1", got-2)
	}
}

func TestCountryListsAfterFirewallRestart(t *testing.T) {
	d, cfg, _ := countryListDaemon(t)
	cfg.GeoIP.AccountID, cfg.GeoIP.LicenseKey = "1", "x"
	cfg.GeoIP.Editions = []string{"GeoLite2-ASN"}
	requests := failUpdateRequests(t, "HEAD")
	dir := filepath.Join(cfg.StatePath, "geoip")
	db := geoiptest.Database(t, map[string][]string{"RO": {"192.0.2.0/24"}, "DE": {"198.51.100.0/24"}})
	if err := os.WriteFile(filepath.Join(dir, "GeoLite2-Country.mmdb"), db, 0o600); err != nil {
		t.Fatal(err)
	}
	engine, err := firewall.NewEngine(&firewall.FirewallConfig{Enabled: true, CountryBlock: []string{"DE"}}, cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	d.fwEngine = engine
	d.doGeoIPUpdate()
	if data, err := os.ReadFile(filepath.Join(dir, "DE.cidr")); err != nil || string(data) != "198.51.100.0/24\n" {
		t.Errorf("list for running firewall = %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "RO.cidr")); !os.IsNotExist(err) {
		t.Errorf("wrote list from stale configuration: %v", err)
	}
	engine.SetConfig(&firewall.FirewallConfig{Enabled: true, CountryBlock: []string{"DE"}, CountryDBPath: t.TempDir()})
	d.doGeoIPUpdate()
	if got := requests.Load(); got != 3 {
		t.Errorf("requested %d databases, want only ASN after switching to operator lists", got)
	}
}

func TestCountryRefreshRespectsPendingConfirmation(t *testing.T) {
	d, cfg, _ := countryListDaemon(t)
	engine, err := firewall.NewEngine(cfg.Firewall, cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	d.fwEngine = engine
	file, _, _ := firewallRollbackFiles(cfg.StatePath)
	if err := os.WriteFile(file, []byte("pending"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.refreshCountrySets(); err == nil || !strings.Contains(err.Error(), "confirmation") {
		t.Errorf("refresh during pending rollback window: %v", err)
	}
}

func TestCountryListsLeaveExplicitPathAlone(t *testing.T) {
	d, cfg, launched := countryListDaemon(t)
	cfg.GeoIP.AccountID, cfg.GeoIP.LicenseKey = "1", "x"
	cfg.GeoIP.Editions = []string{"GeoLite2-Country"}
	failUpdateRequests(t, "HEAD")
	dir := filepath.Join(cfg.StatePath, "geoip")
	cfg.Firewall.CountryDBPath = dir + "/"
	db := geoiptest.Database(t, map[string][]string{"RO": {"192.0.2.0/24"}})
	if err := os.WriteFile(filepath.Join(dir, "GeoLite2-Country.mmdb"), db, 0o600); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(dir, "RO.cidr")
	const own = "198.51.100.0/24\n"
	if err := os.WriteFile(list, []byte(own), 0o600); err != nil {
		t.Fatal(err)
	}
	d.doGeoIPUpdate()
	if data, err := os.ReadFile(list); err != nil || string(data) != own || *launched != "" {
		t.Errorf("operator list = %q, err = %v, worker = %q", data, err, *launched)
	}
}

func TestCountryListsRestartDuringWorker(t *testing.T) {
	d, cfg, _ := countryListDaemon(t)
	dir := filepath.Join(cfg.StatePath, "geoip")
	db := geoiptest.Database(t, map[string][]string{"RO": {"192.0.2.0/24"}})
	if err := os.WriteFile(filepath.Join(dir, "GeoLite2-Country.mmdb"), db, 0o600); err != nil {
		t.Fatal(err)
	}
	engine, err := firewall.NewEngine(cfg.Firewall, cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	d.fwEngine = engine
	launch := parseWorkerLauncher
	parseWorkerLauncher = func(unit workerproc.UnitConfig) workerproc.Launcher {
		engine.SetConfig(&firewall.FirewallConfig{Enabled: true, CountryBlock: []string{"RO"}, CountryDBPath: dir})
		return launch(unit)
	}
	d.updateCountryLists(d.countryListConfig(), []string{"GeoLite2-Country"})
	if _, err := os.Stat(filepath.Join(dir, "RO.cidr")); !os.IsNotExist(err) {
		t.Fatalf("wrote to operator folder after restart: %v", err)
	}
}
