package firewall

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"golang.org/x/sys/unix"
)

func writeRefreshList(t *testing.T, e *Engine, name, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(e.cfg.CountryDBPath, name), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCountryRefreshEquivalentRanges(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "2001:db8::/32\n")
	e := f.e
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	writeRefreshList(t, e, "RO.cidr", "192.0.2.128/25\n192.0.2.0/25\n192.0.2.64/26\n")
	f.sends = 0
	if err := e.RefreshChangedCountrySets(); err != nil || f.sends != 0 {
		t.Fatalf("same coverage sent %d transactions: %v", f.sends, err)
	}

	off := *e.Config()
	off.IPv6 = false
	e.SetConfig(&off)
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	f.sends, f.sent = 0, nil
	writeRefreshList(t, e, "RO.cidr6", "2001:db8:1::/48\n")
	if err := e.RefreshChangedCountrySets(); err != nil || f.sends != 0 {
		t.Fatalf("disabled family sent %d transactions: %v", f.sends, err)
	}
	writeRefreshList(t, e, "RO.cidr", "198.51.100.0/24\n")
	if err := e.RefreshChangedCountrySets(); err != nil || f.sends != 1 || sentNames(f.sent, 0, "country_blocked6") {
		t.Fatalf("IPv4-only refresh sent %d transactions: %v", f.sends, err)
	}
}

func TestCountryRefreshAfterUncertainRestore(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "")
	if err := f.e.Apply(); err != nil {
		t.Fatal(err)
	}
	countrySetListing(t, f.e, f.sent)
	if err, _ := f.e.RestoreRuleset("", func() error { return os.ErrDeadlineExceeded }); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	f.sends = 0
	restoredIPv6 := true
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		if restoredIPv6 && set == f.e.setCountry6 {
			return []nftables.SetElement{{Key: netip.MustParseAddr("2001:db8::").AsSlice()}}, nil
		}
		return nil, nil
	}
	if err := f.e.RefreshChangedCountrySets(); err == nil || f.sends != 0 {
		t.Errorf("missing file after uncertain restore: %d sends, %v", f.sends, err)
	}
	restoredIPv6 = false
	if err := f.e.RefreshChangedCountrySets(); err != nil || f.sends != 1 {
		t.Fatalf("lost restore reply left the candidate cached: %d sends, %v", f.sends, err)
	}
}

func TestCountryLostReplyProtectsNewFile(t *testing.T) {
	for _, initial := range []bool{false, true} {
		f := countryFixture(t, "192.0.2.0/24\n", "")
		e := f.e
		fail := func() {
			f.reply = func([]netlink.Message) ([]netlink.Message, error) { return nil, os.ErrDeadlineExceeded }
		}
		if initial {
			writeRefreshList(t, e, "RO.cidr6", "2001:db8::/32\n")
			f.onFlush = fail
		}
		if err := e.Apply(); err != nil {
			t.Fatal(err)
		}
		if !initial {
			writeRefreshList(t, e, "RO.cidr6", "2001:db8::/32\n")
			fail()
			if err := e.RefreshChangedCountrySets(); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal(err)
			}
		}
		f.sends, f.reply, f.onFlush = 0, nil, nil
		writeRefreshList(t, e, "RO.cidr6", "")
		if err := e.RefreshChangedCountrySets(); err == nil || f.sends != 0 {
			t.Errorf("initial=%t: dropped a possibly live list: %d sends, %v", initial, f.sends, err)
		}
	}
}

func TestCountryInitialReadFailureDoesNotHoldBackOtherCountries(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "")
	e := f.e
	e.cfg.CountryBlock = []string{"DE", "RO"}
	if err := os.Mkdir(filepath.Join(e.cfg.CountryDBPath, "DE.cidr"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply(); err != nil || f.sends != 2 || !sentNames(f.sent, newElemMsg, "country_blocked") {
		t.Fatalf("usable list missing after apply: %d sends, %v", f.sends, err)
	}
	if e.countryLoaded != [sha256.Size]byte{} {
		t.Fatal("incomplete load recorded as complete")
	}
}

func TestCountryOversizeRefreshKeepsOldRanges(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "2001:db8::/64\n")
	e := f.e
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	v4, v6 := loadCountryCIDRs(e.cfg.CountryDBPath, "RO"), loadCountryCIDRs6(e.cfg.CountryDBPath, "RO")
	e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		if set == e.setCountry {
			return v4, nil
		}
		return v6, nil
	}
	var list strings.Builder
	for i := range countryBatchRanges + 2 {
		fmt.Fprintf(&list, "2001:db8:%x::/64\n", i)
	}
	writeRefreshList(t, e, "RO.cidr6", list.String())
	f.sends = 0
	f.reply = func([]netlink.Message) ([]netlink.Message, error) {
		f.sent, f.reply = nil, nil
		f.onFlush = func() {
			f.onFlush = nil
			f.reply = func(req []netlink.Message) ([]netlink.Message, error) {
				f.reply = nil
				return nltest.Error(int(syscall.EPERM), req[1:])
			}
		}
		return nil, os.NewSyscallError("sendmsg", syscall.EMSGSIZE)
	}
	if err := e.RefreshChangedCountrySets(); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("want refusal of later batch, got %v", err)
	}
	if got := setChanges(t, f.sent, "country_blocked"); len(got) != 0 {
		t.Errorf("fallback touched unchanged IPv4 list: %v", got)
	}
	got := strings.Join(setChanges(t, f.sent, "country_blocked6"), ",")
	if f.sends != 4 || strings.Contains(got, "flush") || countryPairs(t, f.sent) != 2*(countryBatchRanges+1) {
		t.Fatalf("fallback must undo only new intervals: %d sends, %s", f.sends, got)
	}
	var accepted [][]byte
	for _, msg := range f.sent {
		switch msg.Header.Type {
		case newElemMsg:
			accepted = append(accepted, msg.Data)
		case unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_DELSETELEM:
			if !bytes.Equal(accepted[0], msg.Data) {
				t.Fatal("undo changed the boundaries of an accepted batch")
			}
			accepted = accepted[1:]
		}
	}
	if len(accepted) != 1 {
		t.Fatalf("want only the refused interval left, got %d messages", len(accepted))
	}
	f.reply = func([]netlink.Message) ([]netlink.Message, error) {
		f.reply = nil
		return nil, os.NewSyscallError("sendmsg", syscall.EMSGSIZE)
	}
	log := captureStderr(t, func() {
		if err := e.RefreshChangedCountrySets(); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(log, fmt.Sprintf("loaded 1 IPv4 and %d IPv6", countryBatchRanges+2)) {
		t.Errorf("missing counts on successful retry: %s", log)
	}
}

func TestCountryVerifiedApplyAfterLostReply(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "2001:db8::/32\n")
	e := f.e
	e.lifecycle = &Lifecycle{Store: replayLifecycleStore{}}
	f.reply = func([]netlink.Message) ([]netlink.Message, error) { return nil, os.ErrDeadlineExceeded }
	if err := e.applyRulesetLocked("csm_action_fixture"); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	// The durable marker and generation can prove the new table was
	// installed even when Apply did not receive its acknowledgement.
	f.sent, f.sends, f.reply = nil, 0, nil
	e.loadInitialCountrySetsLocked()
	if f.sends != 1 || !sentNames(f.sent, newElemMsg, "country_blocked") || !sentNames(f.sent, newElemMsg, "country_blocked6") {
		t.Fatalf("verified replacement lost its country sets: %d sends", f.sends)
	}
}

func TestCountryRefreshMissingListAfterRollback(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "2001:db8::/32\n")
	e := f.e
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	conn := e.conn
	e.conn = chainListing(t, f.sent, nil)
	if err := e.resyncMutableSetsLocked(); err != nil {
		t.Fatal(err)
	}
	e.conn = conn
	countrySetListing(t, e, f.sent)
	v6 := loadCountryCIDRs6(e.cfg.CountryDBPath, "RO")
	e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		if set == e.setCountry6 {
			return v6, nil
		}
		return nil, nil
	}
	writeRefreshList(t, e, "RO.cidr6", "")
	f.sends = 0
	if err := e.RefreshChangedCountrySets(); err == nil || f.sends != 0 {
		t.Fatalf("missing list would clear restored IPv6 ranges: %d sends, %v", f.sends, err)
	}
}

func TestCountryKernelRefusalDoesNotRetryOrForgetLiveList(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "")
	e := f.e
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	writeRefreshList(t, e, "RO.cidr", "198.51.100.0/24\n")
	f.sends = 0
	f.reply = func(req []netlink.Message) ([]netlink.Message, error) {
		f.reply = nil
		return nltest.Error(int(syscall.EMSGSIZE), req[1:])
	}
	if err := e.RefreshChangedCountrySets(); !errors.Is(err, syscall.EMSGSIZE) || f.sends != 1 {
		t.Errorf("a kernel refusal triggered a second request: %d sends, %v", f.sends, err)
	}
	writeRefreshList(t, e, "RO.cidr", "192.0.2.0/24\n")
	f.sends = 0
	if err := e.RefreshChangedCountrySets(); err != nil || f.sends != 0 {
		t.Errorf("reloaded unchanged ranges after refusal: %d sends, %v", f.sends, err)
	}
}

// Only a restart can load a change that does not fit, so say so.
func TestCountryChangeOverSocketLimitNamesTheWayOut(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "")
	e := f.e
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	live := loadCountryCIDRs(e.cfg.CountryDBPath, "RO")
	e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		if set == e.setCountry {
			return live, nil
		}
		return nil, nil
	}
	writeRefreshList(t, e, "RO.cidr", "198.51.100.0/24\n")
	f.sends = 0
	f.reply = func([]netlink.Message) ([]netlink.Message, error) {
		return nil, os.NewSyscallError("sendmsg", syscall.EMSGSIZE)
	}
	err := e.RefreshCountrySets()
	if !errors.Is(err, syscall.EMSGSIZE) || !strings.Contains(err.Error(), "csm firewall restart") || f.sends != 2 {
		t.Fatalf("%d sends, %v", f.sends, err)
	}
}
