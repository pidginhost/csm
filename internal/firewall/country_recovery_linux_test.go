package firewall

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"golang.org/x/sys/unix"
)

func TestCountryRetryIgnoresUnsentFiles(t *testing.T) {
	var list strings.Builder
	for i := range countryBatchRanges + 1 {
		fmt.Fprintf(&list, "2001:db8:%x::/64\n", i)
	}
	f := countryFixture(t, "", list.String())
	e := f.e
	e.cfg.CountryBlock = []string{"RO", "DE"}
	writeRefreshList(t, e, "DE.cidr6", "2001:db8:ffff::/64\n")
	f.onFlush = func() {
		if f.sends == 2 {
			f.reply = func(req []netlink.Message) ([]netlink.Message, error) {
				return nltest.Error(int(syscall.EPERM), req[1:])
			}
		}
	}
	if err := e.Apply(); err != nil || f.sends != 3 {
		t.Fatalf("initial load sent %d transactions: %v", f.sends, err)
	}
	f.onFlush, f.reply, f.sends, f.sent = nil, nil, 0, nil
	writeRefreshList(t, e, "DE.cidr6", "")
	if err := e.RefreshChangedCountrySets(); err != nil || f.sends != 1 || countryPairs(t, f.sent) != 2*(countryBatchRanges+1) {
		t.Fatalf("an uninstalled file held back the retry: %d sends, %v", f.sends, err)
	}
}

func TestCountryRefreshAfterEmptyTableSwap(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "2001:db8::/64\n")
	e := f.e
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	// The new table committed but its first country load was refused.
	f.sends = 0
	f.onFlush = func() {
		if f.sends == 1 {
			f.reply = func(req []netlink.Message) ([]netlink.Message, error) {
				return nltest.Error(int(syscall.EPERM), req[1:])
			}
		}
	}
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	f.onFlush, f.reply = nil, nil
	writeRefreshList(t, e, "RO.cidr6", "")
	f.sends, f.sent = 0, nil
	if err := e.RefreshChangedCountrySets(); err != nil || f.sends != 1 || !sentNames(f.sent, newElemMsg, "country_blocked") {
		t.Fatalf("empty table retained old file requirements: %d sends, %v", f.sends, err)
	}
}

func TestCountryRefusedApplyKeepsDigest(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "")
	if err := f.e.Apply(); err != nil {
		t.Fatal(err)
	}
	f.reply = func(req []netlink.Message) ([]netlink.Message, error) {
		return nltest.Error(int(syscall.EPERM), req[1:])
	}
	if err := f.e.Apply(); !errors.Is(err, syscall.EPERM) {
		t.Fatal(err)
	}
	f.reply, f.sends = nil, 0
	if err := f.e.RefreshChangedCountrySets(); err != nil || f.sends != 0 {
		t.Fatalf("refused apply discarded live digest: %d sends, %v", f.sends, err)
	}
}

func TestCountryReceiveSizeErrorIsUncertain(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "")
	if err := f.e.Apply(); err != nil {
		t.Fatal(err)
	}
	writeRefreshList(t, f.e, "RO.cidr", "198.51.100.0/24\n")
	f.sends = 0
	f.reply = func([]netlink.Message) ([]netlink.Message, error) {
		f.reply = nil
		return nil, os.NewSyscallError("recvmsg", syscall.EMSGSIZE)
	}
	if err := f.e.RefreshChangedCountrySets(); !errors.Is(err, syscall.EMSGSIZE) || f.sends != 1 {
		t.Fatalf("retried after losing reply: %d sends, %v", f.sends, err)
	}
	writeRefreshList(t, f.e, "RO.cidr", "192.0.2.0/24\n")
	f.sends = 0
	if err := f.e.RefreshChangedCountrySets(); err != nil || f.sends != 1 {
		t.Fatalf("trusted uncertain contents: %d sends, %v", f.sends, err)
	}
}

func TestCountryUndoAfterLostBatchReply(t *testing.T) {
	for _, undoFails := range []bool{false, true} {
		f := countryFixture(t, "192.0.2.0/24\n", "")
		e := f.e
		if err := e.Apply(); err != nil {
			t.Fatal(err)
		}
		countrySetListing(t, e, f.sent)
		live := loadCountryCIDRs(e.cfg.CountryDBPath, "RO")
		e.liveBlockedDump = func(s *nftables.Set) ([]nftables.SetElement, error) {
			if s == e.setCountry {
				return live, nil
			}
			return nil, nil
		}
		var list strings.Builder
		for i := range countryBatchRanges + 1 {
			fmt.Fprintf(&list, "2001:db8:%x::/64\n", i)
		}
		writeRefreshList(t, e, "RO.cidr6", list.String())
		f.sends = 0
		f.onFlush = func() {
			// Lose the reply to the second batch, after one accepted batch.
			f.onFlush = nil
			f.reply = func([]netlink.Message) ([]netlink.Message, error) {
				f.reply = nil
				if undoFails {
					f.reply = func(req []netlink.Message) ([]netlink.Message, error) {
						f.reply = nil
						return nltest.Error(int(syscall.EPERM), req[1:])
					}
				}
				return nil, os.ErrDeadlineExceeded
			}
		}
		f.reply = func([]netlink.Message) ([]netlink.Message, error) {
			f.sent, f.reply = nil, nil
			return nil, os.NewSyscallError("sendmsg", syscall.EMSGSIZE)
		}
		err := e.RefreshChangedCountrySets()
		if !errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, syscall.EPERM) != undoFails || f.sends != 5 {
			t.Fatalf("undo failure=%t: %d sends, %v", undoFails, f.sends, err)
		}
		var adds, deletes [][]byte
		for _, m := range f.sent {
			switch m.Header.Type {
			case newElemMsg:
				adds = append(adds, m.Data)
			case unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_DELSETELEM:
				deletes = append(deletes, m.Data)
			}
		}
		if countryPairs(t, f.sent) != 2*(countryBatchRanges+1) || len(deletes) != len(adds) || len(setChanges(t, f.sent, "country_blocked")) != 0 {
			t.Fatalf("unexpected undo: %d adds, %d deletes", len(adds), len(deletes))
		}
		// The unanswered batch is undone first, followed by the accepted one.
		if !bytes.Equal(deletes[0], adds[len(adds)-1]) || !slices.EqualFunc(deletes[1:], adds[:len(adds)-1], bytes.Equal) {
			t.Fatal("undo changed the boundaries")
		}
		writeRefreshList(t, e, "RO.cidr6", "")
		f.sends = 0
		want := 0
		if undoFails {
			want = 1
		}
		if err := e.RefreshChangedCountrySets(); err != nil || f.sends != want {
			t.Errorf("undo failure=%t: reloading old list took %d sends, %v", undoFails, f.sends, err)
		}
	}
}

func TestCountryRecoveryUsesLiveFamilies(t *testing.T) {
	for _, restore := range []bool{false, true} {
		f := countryFixture(t, "192.0.2.0/24\n", "2001:db8::/64\n")
		e := f.e
		both := *e.Config()
		e.cfg.IPv6 = false
		if err := e.Apply(); err != nil {
			t.Fatal(err)
		}
		e.SetConfig(&both)
		if restore {
			if err, _ := e.RestoreRuleset("", func() error { return os.ErrDeadlineExceeded }); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal(err)
			}
		} else {
			f.reply = func([]netlink.Message) ([]netlink.Message, error) { return nil, os.ErrDeadlineExceeded }
			if err := e.Apply(); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal(err)
			}
		}
		live := countryFixture(t, "", "")
		if err := live.e.Apply(); err != nil {
			t.Fatal(err)
		}
		countrySetListing(t, e, live.sent)
		f.reply, f.sends, f.sent = nil, 0, nil
		if err := e.RefreshChangedCountrySets(); err != nil || f.sends != 1 || !sentNames(f.sent, newElemMsg, "country_blocked6") {
			t.Errorf("restore=%t: live IPv6 ignored after lost reply: %d sends, %v", restore, f.sends, err)
		}
	}
}

// Serve set metadata separately from the transactions counted by the fixture.
func countrySetListing(t *testing.T, e *Engine, live []netlink.Message) {
	t.Helper()
	listing := chainListing(t, live, nil)
	send := e.conn.TestDial
	e.conn.TestDial = func(req []netlink.Message) ([]netlink.Message, error) {
		if len(req) > 0 && req[0].Header.Type == unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_GETSET {
			return listing.TestDial(req)
		}
		return send(req)
	}
}

func TestCountryPendingDisableKeepsLiveRanges(t *testing.T) {
	f := countryFixture(t, "192.0.2.0/24\n", "")
	if err := f.e.Apply(); err != nil {
		t.Fatal(err)
	}
	off := *f.e.Config()
	off.CountryBlock = nil
	f.e.SetConfig(&off)
	f.sends = 0
	if err := f.e.RefreshChangedCountrySets(); err != nil || f.sends != 0 {
		t.Fatalf("cleared running sets before Apply: %d sends, %v", f.sends, err)
	}
}
