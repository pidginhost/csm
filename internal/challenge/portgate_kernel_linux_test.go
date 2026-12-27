//go:build linux && nftkernel

package challenge

import (
	"net"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

func isolatedNetns(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	fd, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		_ = unix.Close(fd)
		runtime.UnlockOSThread()
		t.Fatalf("kernel port gate tests require CAP_SYS_ADMIN and CAP_NET_ADMIN: %v", err)
	}
	t.Cleanup(func() {
		err := unix.Setns(fd, unix.CLONE_NEWNET)
		_ = unix.Close(fd)
		if err != nil {
			t.Fatalf("restore network namespace: %v", err)
		}
		runtime.UnlockOSThread()
	})
}

func TestKernelPortGateRestartRetiresOnlyOldPorts(t *testing.T) {
	isolatedNetns(t)
	var g *linuxPortGate
	for _, port := range []int{8439, 8439, 8440} {
		gate, err := NewPortGate(PortGateConfig{ListenAddr: "::", ListenPort: port})
		if err != nil {
			t.Fatalf("install gate for %d: %v", port, err)
		}
		g = gate.(*linuxPortGate)
	}
	checkTables := func(want ...string) {
		t.Helper()
		tables, err := g.conn.ListTables()
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, table := range tables {
			got = append(got, table.Name)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("tables %v, want %v", got, want)
		}
	}
	checkTables("csm_chal_8439", "csm_chal_8440")
	if err := RetirePortGates(8440); err != nil {
		t.Fatal(err)
	}
	checkTables("csm_chal_8440")
	if err := RetirePortGates(0); err != nil {
		t.Fatal(err)
	}
	checkTables()
}

// infra_ips may name a range and an address inside it. The gate must install
// all the same: the kernel refuses overlapping intervals.
func TestKernelPortGateInstallsWithNestedInfraEntries(t *testing.T) {
	for name, infra := range map[string][]string{
		"control":       {"203.0.113.0/24", "198.51.100.5"},
		"v4 net first":  {"203.0.113.0/24", "203.0.113.5"},
		"v4 host first": {"203.0.113.5", "203.0.113.0/24"},
		"v6":            {"2001:db8::/32", "2001:db8::5"},
		"everything":    {"0.0.0.0/0", "::/0", "203.0.113.5"},
	} {
		t.Run(name, func(t *testing.T) {
			isolatedNetns(t)
			gate, err := NewPortGate(PortGateConfig{ListenAddr: "::", ListenPort: 8439, InfraCIDRs: infra})
			if err != nil {
				t.Fatalf("gate not installed: %v", err)
			}
			if err := gate.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Extending a challenge must extend the opening for the visitor too. Kernels
// before the element update support keep the old timeout on a plain re-add.
func TestKernelPortGateAllowExtendsTimeout(t *testing.T) {
	for _, ip := range []string{"198.51.100.7", "2001:db8:1::7"} {
		t.Run(ip, func(t *testing.T) {
			isolatedNetns(t)
			gate, err := NewPortGate(PortGateConfig{ListenAddr: "::", ListenPort: 8439})
			if err != nil {
				t.Fatal(err)
			}
			list := NewIPList(t.TempDir() + "/map")
			list.SetPortGate(gate)
			list.AddCentral(ip, "central-intel", time.Minute)
			list.AddCentral(ip, "central-intel", time.Hour)
			g := gate.(*linuxPortGate)
			set := g.setChalIPs
			if net.ParseIP(ip).To4() == nil {
				set = g.setChalIPs6
			}
			elems, err := g.conn.GetSetElements(set)
			if err != nil {
				t.Fatal(err)
			}
			if len(elems) != 1 || elems[0].Timeout != time.Hour {
				t.Fatalf("gate elements %+v, want one that closes with the extended challenge", elems)
			}
		})
	}
}

// The released version kept one table. Its drop rule outlives the accept rules
// of a new table, so a challenged visitor of the same port would stay locked
// out. A table for another port still guards that port until it is retired.
func TestKernelPortGateReplacesFormerTable(t *testing.T) {
	for _, tc := range []struct {
		former int
		want   []string
	}{
		{0, []string{"csm_chal"}}, // No readable destination port.
		{8439, []string{"csm_chal_8439"}},
		{8440, []string{"csm_chal", "csm_chal_8439"}},
	} {
		isolatedNetns(t)
		conn, err := nftables.New()
		if err != nil {
			t.Fatal(err)
		}
		g := &linuxPortGate{conn: conn}
		g.table = conn.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "csm_chal"})
		chain := conn.AddChain(&nftables.Chain{Name: "challenge_gate", Table: g.table})
		// Keep the released rule independent of how new gates are built.
		drop := func(offset uint32, port uint16) {
			g.addRule(chain, []expr.Any{
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: offset, Len: 2},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(port)},
				&expr.Verdict{Kind: expr.VerdictDrop},
			})
		}
		drop(0, 8439) // A source port is not evidence of the listening port.
		if tc.former != 0 {
			drop(2, portU16(tc.former))
		}
		if err = conn.Flush(); err != nil {
			t.Fatal(err)
		}
		_, err = NewPortGate(PortGateConfig{ListenAddr: "0.0.0.0", ListenPort: 8439})
		if (err != nil) != (tc.former == 0) {
			t.Errorf("former port %d: unexpected installation result: %v", tc.former, err)
		}
		tables, err := conn.ListTables()
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, table := range tables {
			got = append(got, table.Name)
		}
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("former table for %d: tables %v, want %v", tc.former, got, tc.want)
		}
	}
}
