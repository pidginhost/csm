//go:build linux

package challenge

import (
	"net"
	"net/netip"
	"testing"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// A fresh install must never commit a delete on its own. On a port
// change the previous gate must survive until the main rules change.
func TestPortGateReplacementKeepsProtection(t *testing.T) {
	var installed string
	for _, port := range []int{8439, 8439, 8440} {
		var deleted, added bool
		conn, err := nftables.New(nftables.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
			var acks []netlink.Message
			for _, m := range req {
				switch m.Header.Type {
				case unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_GETTABLE:
					if m.Header.Flags&netlink.Dump != 0 || m.Data[0] != unix.NFPROTO_INET {
						t.Fatal("an interrupted table dump cannot prove a gate is absent")
					}
					attrs, err := netlink.UnmarshalAttributes(m.Data[4:])
					if err != nil || len(attrs) != 1 || attrs[0].Type != unix.NFTA_TABLE_NAME {
						t.Fatalf("table lookup: %v, %v", attrs, err)
					}
					if string(attrs[0].Data) != installed+"\x00" {
						return nil, unix.ENOENT
					}
					data, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NFTA_TABLE_NAME, Data: []byte(installed + "\x00")}})
					if err != nil {
						return nil, err
					}
					m.Header.Type = unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWTABLE
					m.Data = append([]byte{unix.NFPROTO_INET, 0, 0, 0}, data...)
					return []netlink.Message{m}, nil
				case unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_GETCHAIN:
					m.Header.Type = unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWCHAIN
					return []netlink.Message{m}, nil
				case unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_DELTABLE:
					deleted = true
				case unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWTABLE:
					added = true
				}
				if m.Header.Flags&netlink.Acknowledge != 0 {
					acks = append(acks, netlink.Message{Header: netlink.Header{Type: netlink.Error, Sequence: m.Header.Sequence, PID: m.Header.PID}, Data: make([]byte, 4)})
				}
			}
			if deleted && !added {
				t.Error("removed the gate in a separate transaction")
			}
			return acks, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		g := &linuxPortGate{conn: conn, cfg: PortGateConfig{ListenPort: port}, family: portGateFamily{v4: true}}
		if err := g.install(); err != nil {
			t.Fatal(err)
		}
		if !added || deleted != (installed != "" && port == 8439) {
			t.Errorf("port %d: added %v, deleted previous gate %v", port, added, deleted)
		}
		installed = g.table.Name
	}
}

// Both generations may be present. Even after finding the current table,
// failing to read the former gate must leave both untouched.
func TestPortGateFormerReadFailure(t *testing.T) {
	for _, failure := range []netlink.HeaderType{unix.NFT_MSG_GETTABLE, unix.NFT_MSG_GETCHAIN, unix.NFT_MSG_GETRULE} {
		failed := false
		conn, err := nftables.New(nftables.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
			if len(req) != 1 {
				t.Fatal("sent a transaction despite a failed lookup")
			}
			m := req[0]
			op := m.Header.Type & 0xff
			attrs, err := netlink.UnmarshalAttributes(m.Data[4:])
			if err != nil || len(attrs) == 0 {
				t.Fatalf("expected a named lookup: %v, %v", attrs, err)
			}
			if string(attrs[0].Data) == "csm_chal\x00" && op == failure {
				failed = true
				return nil, unix.EIO
			}
			switch op {
			case unix.NFT_MSG_GETTABLE:
				m.Header.Type = unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWTABLE
			case unix.NFT_MSG_GETCHAIN:
				m.Header.Type = unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWCHAIN
			default:
				t.Fatalf("unexpected operation %d", op)
			}
			return []netlink.Message{m}, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		g := &linuxPortGate{conn: conn, cfg: PortGateConfig{ListenPort: 8439}, family: portGateFamily{v4: true}}
		if err := g.install(); err == nil || !failed {
			t.Fatalf("operation %d: failed lookup %v, install error %v", failure, failed, err)
		}
		// An aborted read must not leave a deletion in the next batch.
		if err := conn.Flush(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMappedGateInfraUsesIPv4PrefixLength(t *testing.T) {
	got := infraElementsV4([]string{"::ffff:192.0.2.128/122"})
	if len(got) != 2 || !net.IP(got[0].Key).Equal(net.ParseIP("192.0.2.128")) || !got[1].IntervalEnd || !net.IP(got[1].Key).Equal(net.ParseIP("192.0.2.192")) {
		t.Fatalf("mapped range has incorrect boundaries: %v", got)
	}
}

// Go's tcp wildcard listener can bind both families even for the IPv4
// wildcard. Exercise the same network and address as Server.Listen.
func TestGateCoversWildcardListenerFamilies(t *testing.T) {
	addr := net.IPv4zero.String()
	l, err := net.Listen("tcp", net.JoinHostPort(addr, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if l.Addr().(*net.TCPAddr).IP.To4() == nil && !familyForListenAddr(addr).v6 {
		t.Errorf("listener %s accepts IPv6 but its gate does not", l.Addr())
	}
	if fam := familyForListenAddr(netip.IPv6Unspecified().StringExpanded()); !fam.v4 || !fam.v6 {
		t.Errorf("expanded IPv6 wildcard must match both families: %+v", fam)
	}
}

func TestRetireOnlyOldChallengeGates(t *testing.T) {
	for _, tc := range []struct {
		name   string
		retire bool
	}{
		{"csm_chal", true},
		{"csm_chal_8439", false},
		{"csm_chal_8440", true},
		{"csm_chal_08440", false},
		{"csm_chal_8440_backup", false},
		{"csm_chal_65536", false},
		{"csm", false},
	} {
		table := &nftables.Table{Family: nftables.TableFamilyINet, Name: tc.name}
		if retireGate(table, 8439) != tc.retire {
			t.Errorf("wrong retirement decision for %s", tc.name)
		}
		table.Family = nftables.TableFamilyIPv4
		if retireGate(table, 8439) {
			t.Errorf("retiring unrelated IPv4 table %s", tc.name)
		}
	}
}
