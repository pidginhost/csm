package firewall

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func countryFixture(t *testing.T, v4, v6 string) *subnetFixture {
	t.Helper()
	f := newSubnetFixture(t, FirewallState{})
	e := f.e
	e.listTables = func() ([]*nftables.Table, error) { return nil, nil }
	e.cfg.CountryBlock = []string{"RO"}
	e.cfg.CountryDBPath = t.TempDir()
	for name, body := range map[string]string{"RO.cidr": v4, "RO.cidr6": v6} {
		if err := os.WriteFile(filepath.Join(e.cfg.CountryDBPath, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func TestCountryFailureCannotRejectRuleset(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "")
	f.onFlush = func() {
		f.reply = func([]netlink.Message) ([]netlink.Message, error) { return nil, syscall.ENOBUFS }
	}
	if err := f.e.Apply(); err != nil {
		t.Fatal(err)
	}
	if f.sends != 2 || !sentNames(f.sent, newElemMsg, "country_blocked") {
		t.Fatalf("want one ruleset and one independent country transaction, got %d sends", f.sends)
	}
}

// The count is how an operator sees that country blocking is in force.
func TestCountryLoadIsLogged(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n198.51.100.0/24\n", "2001:db8::/32\n")
	apply := func() string {
		return captureStderr(t, func() {
			if err := f.e.Apply(); err != nil {
				t.Fatal(err)
			}
		})
	}
	const want = "loaded 2 IPv4 and 1 IPv6 country block ranges for [RO]"
	if log := apply(); !strings.Contains(log, want) {
		t.Errorf("log = %q, want %q", log, want)
	}
	f.onFlush = func() {
		f.reply = func([]netlink.Message) ([]netlink.Message, error) { return nil, syscall.ENOBUFS }
	}
	if log := apply(); strings.Contains(log, "loaded") {
		t.Errorf("a failed load reads as done: %q", log)
	}
}

func TestCountryRefreshDiscardsUnsentBatch(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "2001:db8::/32\n")
	if err := f.e.Apply(); err != nil {
		t.Fatal(err)
	}
	f.sent = nil
	f.e.setCountry.Anonymous = true // SetAddElements refuses the queued update.
	if err := f.e.RefreshCountrySets(); err == nil {
		t.Fatal("wanted a queue error")
	}
	f.e.conn.FlushSet(f.e.setBlocked)
	if err := f.e.conn.Flush(); err != nil {
		t.Fatal(err)
	}
	if sentNames(f.sent, 0, "country_blocked") || sentNames(f.sent, 0, "country_blocked6") || !sentNames(f.sent, 0, "blocked_ips") {
		t.Fatal("unrelated flush picked up a discarded country change")
	}
}

// An IPv4 interval through the last address has no end boundary. It must
// never leave an odd number of slots for the IPv6 pairs.
func TestCountryTransactionsKeepPairs(t *testing.T) {
	var v6 strings.Builder
	const ranges = 50001
	for i := range ranges {
		fmt.Fprintf(&v6, "2001:db8:%x::/64\n", i)
	}
	f := countryFixture(t, "192.0.2.0/0\n", v6.String())
	e := f.e
	const batches = (ranges + countryBatchRanges) / countryBatchRanges
	for _, tc := range []struct {
		name  string
		load  func() error
		sends int
	}{
		{"first load", e.Apply, 1 + batches},
		{"refresh", e.RefreshCountrySets, 1},
		{"refresh over the socket limit", func() error {
			f.reply = func([]netlink.Message) ([]netlink.Message, error) {
				f.reply, f.sent = nil, nil
				return nil, os.NewSyscallError("sendmsg", syscall.EMSGSIZE)
			}
			return e.RefreshCountrySets()
		}, 1 + batches},
	} {
		f.sent, f.sends = nil, 0
		if err := tc.load(); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if total := countryPairs(t, f.sent); total != 2*ranges || f.sends != tc.sends {
			t.Errorf("%s: %d boundaries in %d transactions, want %d", tc.name, total, f.sends, tc.sends)
		}
	}
}

func countryPairs(t *testing.T, sent []netlink.Message) int {
	t.Helper()
	total := 0
	for _, msg := range sent {
		if msg.Header.Type != newElemMsg || !sentNames([]netlink.Message{msg}, newElemMsg, "country_blocked6") {
			continue
		}
		attrs, err := netlink.UnmarshalAttributes(msg.Data[4:])
		if err != nil {
			t.Fatal(err)
		}
		for _, attr := range attrs {
			if attr.Type&0x3fff != unix.NFTA_SET_ELEM_LIST_ELEMENTS {
				continue
			}
			elems, err := netlink.UnmarshalAttributes(attr.Data)
			if err != nil || len(elems)%2 != 0 {
				t.Fatalf("IPv6 message with %d boundaries: %v", len(elems), err)
			}
			total += len(elems)
		}
	}
	return total
}

func TestChangedCountryRefresh(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "2001:db8::/32\n")
	e := f.e
	list := filepath.Join(e.cfg.CountryDBPath, "RO.cidr")
	refresh := func(why string, wantSends int, wantErr bool) {
		t.Helper()
		f.sends = 0
		if err := e.RefreshChangedCountrySets(); (err != nil) != wantErr || f.sends != wantSends {
			t.Errorf("%s: %d transactions, want %d, err = %v", why, f.sends, wantSends, err)
		}
	}
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(list, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fail := func(err error) {
		f.reply = func([]netlink.Message) ([]netlink.Message, error) { return nil, err }
	}
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	refresh("same lists", 0, false)
	write("198.51.100.0/24\n")
	refresh("new list", 1, false)
	refresh("new list again", 0, false)

	f.sends = 0
	if err := e.RefreshCountrySets(); err != nil || f.sends != 1 {
		t.Errorf("a requested refresh must always load: %d transactions, %v", f.sends, err)
	}

	// After a lost reply nobody knows which list is in force.
	write("203.0.113.0/24\n")
	fail(os.ErrDeadlineExceeded)
	refresh("lost reply", 1, true)
	f.reply = nil
	write("198.51.100.0/24\n")
	refresh("old list after a lost reply", 1, false)

	// A firewall restart starts with empty sets.
	f.onFlush = func() { fail(syscall.ENOBUFS) }
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	f.reply, f.onFlush = nil, nil
	refresh("failed load after a restart", 1, false)
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	refresh("restart", 0, false)

	// A durable replacement loads its lists only after its verification.
	if err := e.applyRulesetLocked("csm_action_fixture"); err != nil {
		t.Fatal(err)
	}
	refresh("table replaced without its lists", 1, false)
}

func TestCountrySetsFollowRollback(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		engine := func(on bool) (*Engine, []netlink.Message) {
			cfg := gateTestConfig(false, true)
			if on {
				cfg.CountryBlock = []string{"RO"}
			}
			e, messages := gateTestEngine(t, cfg)
			return e, applyCaptured(t, e, messages)
		}
		_, restored := engine(enabled)
		e, _ := engine(!enabled)
		e.countryLoaded[0] = 1
		e.conn = chainListing(t, restored, nil)
		if err := e.resyncMutableSetsLocked(); err != nil {
			t.Fatal(err)
		}
		for name, set := range map[string]*nftables.Set{"country_blocked": e.setCountry, "country_blocked6": e.setCountry6} {
			if (set != nil) != enabled || enabled && set.Name != name {
				t.Errorf("restored country blocking = %t, %s = %+v", enabled, name, set)
			}
		}
		if e.countryLoaded != [sha256.Size]byte{} {
			t.Error("restored rules may hold older country lists")
		}
	}
}

func TestCountryRefreshKeepsSetsOnReadFailure(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "2001:db8::/32\n")
	if err := f.e.Apply(); err != nil {
		t.Fatal(err)
	}
	f.sends = 0
	path := filepath.Join(f.e.cfg.CountryDBPath, "RO.cidr6")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := f.e.RefreshCountrySets(); err == nil || f.sends != 0 {
		t.Fatalf("read failure sent %d transactions, err = %v", f.sends, err)
	}
}

func TestCountryRefreshKeepsPreviouslyLoadedLists(t *testing.T) {
	for _, file := range []string{"RO.cidr", "RO.cidr6"} {
		t.Run(file, func(t *testing.T) {
			f := countryFixture(t, "192.0.2.0/24\n", "2001:db8:1::/48\n")
			e := f.e
			e.cfg.CountryBlock = append(e.cfg.CountryBlock, "DE")
			if err := e.Apply(); err != nil {
				t.Fatal(err)
			}
			dir := e.cfg.CountryDBPath
			if err := os.WriteFile(filepath.Join(dir, "DE.cidr"), []byte("198.51.100.0/24\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			// DE has never had IPv6. Its absence cannot hold back IPv4.
			f.sends = 0
			if err := e.RefreshCountrySets(); err != nil || f.sends != 1 {
				t.Fatalf("adding DE: %d sends, %v", f.sends, err)
			}
			path := filepath.Join(dir, file)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			for _, body := range []string{"", "# no usable prefixes\njunk\n"} {
				if body != "" {
					if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				f.sends = 0
				if err := e.RefreshCountrySets(); err == nil || !strings.Contains(err.Error(), file) || f.sends != 0 {
					t.Errorf("lost %s: %d sends, %v", file, f.sends, err)
				}
			}
		})
	}
}

func TestCountryListsRejectSpecialFiles(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "")
	e := f.e
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	dir := e.cfg.CountryDBPath
	path := filepath.Join(dir, "RO.cidr")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(os.DevNull, path); err != nil {
		t.Fatal(err)
	}
	f.sends = 0
	if err := e.RefreshCountrySets(); err == nil || f.sends != 0 {
		t.Errorf("device used as a list: %d sends, %v", f.sends, err)
	}
	db, read := countryDatabase(t, map[string][]string{"RO": {"198.51.100.0/24"}})
	changed, _, err := UpdateCountryLists(t.Context(), dir, []string{"RO"}, db, read)
	if err == nil || len(changed) != 0 {
		t.Errorf("replaced device link: %v, %v", changed, err)
	}
}

func TestCountryRefreshBothFamiliesTogether(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "2001:db8::/32\n")
	if err := f.e.Apply(); err != nil {
		t.Fatal(err)
	}
	f.sends, f.sent = 0, nil
	if err := f.e.RefreshCountrySets(); err != nil {
		t.Fatal(err)
	}
	if f.sends != 1 || !sentNames(f.sent, newElemMsg, "country_blocked") || !sentNames(f.sent, newElemMsg, "country_blocked6") {
		t.Fatalf("want both families in one transaction, got %d sends", f.sends)
	}
}

func TestCountryRefreshAfterPartialLoad(t *testing.T) {
	var v6 strings.Builder
	for i := range countryBatchRanges + 1 {
		fmt.Fprintf(&v6, "2001:db8:%x::/64\n", i)
	}
	f := countryFixture(t, "192.0.2.0/24\n", v6.String())
	f.onFlush = func() {
		if f.sends == 2 {
			f.reply = func([]netlink.Message) ([]netlink.Message, error) { return nil, syscall.ENOBUFS }
		}
	}
	if err := f.e.Apply(); err != nil || f.sends != 3 {
		t.Fatalf("partial load: %d sends, %v", f.sends, err)
	}
	f.sends, f.reply, f.onFlush = 0, nil, nil
	if err := os.Remove(filepath.Join(f.e.cfg.CountryDBPath, "RO.cidr6")); err != nil {
		t.Fatal(err)
	}
	if err := f.e.RefreshCountrySets(); err == nil || f.sends != 0 {
		t.Fatalf("lost partially loaded list: %d sends, %v", f.sends, err)
	}
}

func TestDurableCountryApplyCommitsOneGeneration(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "2001:db8::/32\n")
	if err := f.e.applyRulesetLocked("csm_action_fixture"); err != nil {
		t.Fatal(err)
	}
	if f.sends != 1 || !sentNames(f.sent, newChainMsg, "csm_action_fixture") || sentNames(f.sent, newElemMsg, "country_blocked") {
		t.Fatal("country work must wait for ruleset verification")
	}
}

// Collect the wire representation for the single-file reader tests.
func loadCountryCIDRs(dir, code string) []nftables.SetElement {
	return countryFileElements(dir, code, false)
}

func loadCountryCIDRs6(dir, code string) []nftables.SetElement {
	return countryFileElements(dir, code, true)
}

func countryFileElements(dir, code string, ipv6 bool) []nftables.SetElement {
	e := Engine{cfg: &FirewallConfig{CountryDBPath: dir, CountryBlock: []string{code}}}
	if ipv6 {
		e.setCountry6 = &nftables.Set{}
	}
	fills, _, err := e.readCountryLists()
	if err != nil {
		panic(err)
	}
	f := fills[len(fills)-1]
	return f.take(len(f.prefixes))
}

func TestCountryMissingOperatorListWarning(t *testing.T) {
	f := countryFixture(t, "", "2001:db8::/32\n")
	log := captureStderr(t, func() {
		if err := f.e.Apply(); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(log, "RO") || !strings.Contains(log, f.e.cfg.CountryDBPath) || strings.Contains(log, "update-geoip") {
		t.Errorf("missing list should name the operator's folder without suggesting overwriting their lists: %s", log)
	}
	if !sentNames(f.sent, newElemMsg, "country_blocked6") {
		t.Fatal("missing IPv4 list held back IPv6")
	}
}

func TestCountryListsWithBaseRulesAfterReboot(t *testing.T) {
	dir := t.TempDir()
	e, sent := stateAsideEngine(t, dir)
	e.listTables = func() ([]*nftables.Table, error) { return nil, nil }
	e.cfg.CountryBlock = []string{"RO"}
	e.cfg.CountryDBPath = dir
	if err := os.WriteFile(filepath.Join(dir, "RO.cidr"), []byte("192.0.2.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("state.json", filepath.Join(dir, "state.json")); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply(); !errors.Is(err, ErrStateNotKeptAside) || !sentNames(*sent, newElemMsg, "country_blocked") {
		t.Fatalf("want country blocks installed despite startup refusal, got %v and %d messages", err, len(*sent))
	}
}
