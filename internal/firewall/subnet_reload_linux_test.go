//go:build linux

package firewall

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"

	"github.com/pidginhost/csm/internal/actionlog"
)

func TestIPv6ReloadPreservesInstalledSets(t *testing.T) {
	f := newSubnetFixture(t, FirewallState{})
	e := f.e
	e.listTables = func() ([]*nftables.Table, error) { return nil, nil }
	e.cfg.CountryBlock = []string{"ZZ"}
	e.cfg.SYNFloodProtection = true
	e.cfg.ConnRateLimit = 1
	e.cfg.UDPFlood, e.cfg.UDPFloodRate = true, 1
	pf := PortFloodRule{Port: 25, Proto: "tcp", Hits: 3, Seconds: 1}
	e.cfg.PortFlood = []PortFloodRule{pf}
	e.cfg.BlockForwarded = true
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	sets := func() []*nftables.Set {
		return []*nftables.Set{e.setBlocked6, e.setBlockedNet6, e.setAllowed6, e.setInfra6, e.setCountry6,
			e.setDOSExempt6, e.meterSYN6, e.meterConn6, e.meterUDP6, e.meterPortFlood6[portFloodMeterName(pf, portFloodIPv6)]}
	}
	installed := sets()
	if slices.Contains(installed, nil) {
		t.Fatal("incomplete initial IPv6 sets")
	}
	off := *e.cfg
	off.IPv6 = false
	e.SetConfig(&off)
	f.reply = func([]netlink.Message) ([]netlink.Message, error) { return nil, syscall.ENOMEM }
	if err := e.Apply(); err == nil || !slices.Equal(sets(), installed) {
		t.Errorf("rejected reload changed the installed IPv6 sets, err = %v", err)
	}
	f.reply, f.sent = nil, nil
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	for i, set := range sets() {
		if set != nil || sentNames(f.sent, 0, installed[i].Name) {
			t.Errorf("IPv6-off reload retained %s", installed[i].Name)
		}
	}
}

// Turning country blocking off drops its set the same way. A refused
// reload keeps the installed set; an applied one names it nowhere.
func TestCountryOffReloadDropsCountrySet(t *testing.T) {
	f := newSubnetFixture(t, FirewallState{})
	e := f.e
	e.listTables = func() ([]*nftables.Table, error) { return nil, nil }
	e.cfg.CountryBlock = []string{"ZZ"}
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	installed := e.setCountry
	if installed == nil {
		t.Fatal("no country set installed")
	}
	off := *e.cfg
	off.CountryBlock = nil
	e.SetConfig(&off)
	f.reply = func([]netlink.Message) ([]netlink.Message, error) { return nil, syscall.ENOMEM }
	if err := e.Apply(); err == nil || e.setCountry != installed {
		t.Errorf("refused reload = %v; want an error and the country set kept", err)
	}
	f.reply, f.sent = nil, nil
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	if e.setCountry != nil || sentNames(f.sent, 0, installed.Name) {
		t.Errorf("country-off reload retained %s", installed.Name)
	}
}

func TestIPv6OffRejectsSavedSubnetTakeover(t *testing.T) {
	row := SubnetEntry{CIDR: "2001:db8:1::/64", ActionID: "act_v6"}
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{row}})
	f.e.cfg.IPv6 = false
	f.e.setBlockedNet6 = nil
	if err := f.e.ValidateSubnetBlock(row.CIDR); err == nil {
		t.Error("preflight accepted a range without an installed set")
	}
	if err := f.e.BlockSubnet(row.CIDR, "operator", 0); err == nil {
		t.Error("reported an IPv6 block while filtering is off")
	}
	if got := f.storedNets(t); !slices.Equal(got, []SubnetEntry{row}) || f.sends != 0 {
		t.Fatalf("disabled family changed state or kernel: %+v, sends = %d", got, f.sends)
	}
}

func TestSubnetTakeoverUsesRemainingLease(t *testing.T) {
	const cidr = "198.51.100.0/24"
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	lease := at.Add(3 * time.Hour)
	admission := SubnetEntry{CIDR: cidr, ActionID: "act_range", ExpiresAt: lease.Add(time.Hour)}
	legacy := SubnetEntry{CIDR: cidr, Automatic: true, ExpiresAt: at.Add(30 * time.Minute)}
	pending := SubnetEntry{CIDR: cidr, ActionID: "act_pending", Unverified: true}
	for _, ttl := range []time.Duration{time.Minute, 2 * time.Hour} {
		t.Run(ttl.String(), func(t *testing.T) {
			prior := []SubnetEntry{legacy, admission, pending}
			f := newSubnetFixture(t, FirewallState{BlockedNet: prior})
			f.e.SetLeaseFloor(lease)
			f.reply = func([]netlink.Message) ([]netlink.Message, error) { return nil, syscall.ENOMEM }
			if err := f.e.BlockSubnet(cidr, "operator", ttl); err == nil || !slices.Equal(f.storedNets(t), prior) {
				t.Fatalf("failed takeover did not restore the rows: %v", err)
			}
			f.reply = nil
			f.followRows(t)
			if err := f.e.BlockSubnet(cidr, "operator", ttl); err != nil {
				t.Fatal(err)
			}
			until := at.Add(max(ttl, time.Hour))
			got := f.storedNets(t)
			if len(got) != 2 || got[0] != pending || got[1].ConfirmedAutomatic() || got[1].Unverified || got[1].Reason != "operator" || !got[1].ExpiresAt.Equal(until) {
				t.Fatalf("rows = %+v, want pending and operator until %v", got, until)
			}
			if !f.e.IsSubnetBlocked(cidr) || len(f.nets) != 1 || f.nets[0].String() != cidr {
				t.Fatalf("operator block missing before retirement, kernel holds %v", f.nets)
			}
			if clear, err := f.e.RetireBlockActions([]BlockAction{subnetAction(admission)}); err != nil || !slices.Equal(clear, []bool{true}) || !slices.Equal(f.storedNets(t), got) {
				t.Fatalf("retire = %v, %v, want clear with operator and pending rows intact", clear, err)
			}
			f.at = until
			if f.e.IsSubnetBlocked(cidr) {
				t.Fatal("operator block outlived both requests")
			}
		})
	}
}

// A takeover audits the lifetime the operator's row keeps, not the one
// the request asked for. A permanent row audits without a duration.
func TestSubnetTakeoverAuditsItsLifetime(t *testing.T) {
	const cidr = "198.51.100.0/24"
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		expires time.Time
		want    string
	}{
		{"longer", at.Add(2 * time.Hour), "2h0m0s"},
		{"permanent", time.Time{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auto := SubnetEntry{CIDR: cidr, Reason: "auto-netblock", Source: SourceAutoResponse, Automatic: true, BlockedAt: at, ExpiresAt: tc.expires}
			f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{auto}})
			sink := withActionSink(t)
			if err := f.e.BlockSubnet(cidr, "manual", time.Hour); err != nil {
				t.Fatal(err)
			}
			if rows := f.storedNets(t); len(rows) != 1 || rows[0].Automatic || !rows[0].ExpiresAt.Equal(tc.expires) {
				t.Fatalf("rows = %+v; want one operator row until %v", rows, tc.expires)
			}
			var entry AuditEntry
			data, err := os.ReadFile(filepath.Join(f.e.statePath, "audit.jsonl"))
			if err == nil {
				err = json.Unmarshal(data, &entry)
			}
			if err != nil || entry.Action != "block_subnet" || entry.Duration != tc.want {
				t.Fatalf("audit = %+v, %v; want block_subnet lasting %q", entry, err, tc.want)
			}
			detail := ""
			if tc.want != "" {
				detail = "expires in " + tc.want
			}
			if len(sink.records) != 1 || sink.records[0].ActorDetail != detail {
				t.Fatalf("action records = %+v; want one with detail %q", sink.records, detail)
			}
		})
	}
}

// A failed sync and rollback can leave the operator row on disk before
// the kernel change. Only the successful retry gets the retained lifetime.
func TestSubnetTakeoverAuditAfterFailedSync(t *testing.T) {
	const cidr = "198.51.100.0/24"
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		expires time.Time
		want    string
		detail  string
	}{
		{"timed", at.Add(2 * time.Hour), "1h30m0s", "expires in 1h30m0s"},
		{"permanent", time.Time{}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auto := SubnetEntry{CIDR: cidr, Automatic: true, BlockedAt: at, ExpiresAt: tc.expires}
			f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{auto}})
			sink := withActionSink(t)
			write := writeFirewallStateJSON
			t.Cleanup(func() { writeFirewallStateJSON = write })
			writes := 0
			writeFirewallStateJSON = func(path string, perm os.FileMode, state any) error {
				writes++
				if writes == 2 {
					return syscall.EACCES
				}
				if err := write(path, perm, state); err != nil {
					return err
				}
				return syscall.EIO
			}
			err := f.e.BlockSubnet(cidr, "manual", time.Hour)
			writeFirewallStateJSON = write
			if !errors.Is(err, syscall.EIO) || !errors.Is(err, syscall.EACCES) || f.sends != 0 {
				t.Fatalf("takeover = %v, sends = %d, want failed sync and rollback before kernel update", err, f.sends)
			}
			assertNoMutationAudit(t, f.e.statePath)
			if len(sink.records) != 1 || sink.records[0].Result != actionlog.Failed || sink.records[0].ActorDetail != "expires in 1h0m0s" {
				t.Errorf("failure = %+v, want the requested hour", sink.records)
			}
			f.at = at.Add(30 * time.Minute)
			if err = f.e.BlockSubnet(cidr, "manual", time.Hour); err != nil {
				t.Fatal(err)
			}
			if rows := f.storedNets(t); len(rows) != 1 || rows[0].Automatic || !rows[0].ExpiresAt.Equal(tc.expires) || f.sends != 1 {
				t.Fatalf("retry rows = %+v, sends = %d, want original operator expiry and one kernel update", rows, f.sends)
			}
			var entry AuditEntry
			data, err := os.ReadFile(filepath.Join(f.e.statePath, "audit.jsonl"))
			if err == nil {
				err = json.Unmarshal(data, &entry)
			}
			if err != nil || entry.Action != "block_subnet" || entry.Duration != tc.want {
				t.Errorf("retry audit = %+v, %v, want duration %q", entry, err, tc.want)
			}
			if len(sink.records) != 2 || sink.records[1].Result != actionlog.Applied || sink.records[1].ActorDetail != tc.detail {
				t.Errorf("retry actions = %+v, want applied with detail %q", sink.records, tc.detail)
			}
		})
	}
}

func TestConditionalSubnetRemovalConsumesOneRow(t *testing.T) {
	row := SubnetEntry{CIDR: "198.51.100.0/24", Automatic: true}
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{row, row}})
	if err := f.e.UnblockSubnetIfUnchanged(row); err != nil {
		t.Fatal(err)
	}
	if got := f.storedNets(t); !slices.Equal(got, []SubnetEntry{row}) {
		t.Fatalf("rows = %+v, want the second row", got)
	}
	if err := f.e.UnblockSubnetIfUnchanged(row); err != nil {
		t.Fatal(err)
	}
	if err := f.e.UnblockSubnetIfUnchanged(row); !errors.Is(err, ErrBlockChanged) {
		t.Fatalf("missing row: %v", err)
	}
}

func TestRollbackFollowsRestoredIPv6Sets(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		src, messages := gateTestEngine(t, gateTestConfig(false, enabled))
		restored := applyCaptured(t, src, messages)
		e, captured := gateTestEngine(t, gateTestConfig(false, !enabled))
		applyCaptured(t, e, captured)
		e.conn = chainListing(t, restored, nil)
		e.readRuleset = func() (string, error) { return "restored", nil }
		if err, monitorErr := e.RestoreRuleset("restored", func() error { return nil }); err != nil || monitorErr != nil {
			t.Fatalf("restore = %v, monitor = %v", err, monitorErr)
		}
		for name, set := range map[string]*nftables.Set{
			"blocked_ips6": e.setBlocked6, "allowed_ips6": e.setAllowed6,
			"blocked_nets6": e.setBlockedNet6, "dos_exempt_nets6": e.setDOSExempt6,
		} {
			if (set != nil) != enabled || (enabled && set.Name != name) {
				t.Errorf("restored IPv6 = %t, %s = %+v", enabled, name, set)
			}
		}
	}
}

func TestRollbackCannotUseCandidateSetsAfterFailedListing(t *testing.T) {
	e, captured := gateTestEngine(t, gateTestConfig(false, true))
	applyCaptured(t, e, captured)
	e.conn = chainListing(t, nil, syscall.ENOMEM)
	e.readRuleset = func() (string, error) { return "restored", nil }
	if err, monitorErr := e.RestoreRuleset("restored", func() error { return nil }); err != nil || monitorErr == nil {
		t.Fatalf("restore = %v, monitor = %v", err, monitorErr)
	}
	if e.setBlocked6 != nil || e.setBlockedNet6 != nil || e.setAllowed6 != nil || e.setDOSExempt6 != nil {
		t.Fatal("an unverified candidate set is still available for live updates")
	}
}
