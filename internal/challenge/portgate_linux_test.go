//go:build linux

package challenge

import (
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"golang.org/x/sys/unix"
)

// nftConnErr returns an nftables.Conn whose every netlink exchange fails with
// errno, so Flush surfaces that error to the caller under test.
func nftConnErr(t *testing.T, errno syscall.Errno) *nftables.Conn {
	t.Helper()
	conn, err := nftables.New(nftables.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
		return nltest.Error(int(errno), req)
	}))
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func newTestPortGate(conn *nftables.Conn) *linuxPortGate {
	tbl := &nftables.Table{Name: "csm_chal", Family: nftables.TableFamilyINet}
	return &linuxPortGate{
		conn:       conn,
		family:     portGateFamily{v4: true},
		setChalIPs: &nftables.Set{Table: tbl, Name: "chal_ips", KeyType: nftables.TypeIPAddr},
	}
}

// TestRevokeTreatsMissingElementAsSuccess locks the second layer of the
// port-gate ENOENT fix: gate elements carry a TTL and the kernel may auto-expire
// one before Revoke runs, so deleting an already-absent element (ENOENT) is a
// successful no-op, not an error worth logging.
func TestRevokeTreatsMissingElementAsSuccess(t *testing.T) {
	g := newTestPortGate(nftConnErr(t, syscall.ENOENT))
	if err := g.Revoke("203.0.113.5"); err != nil {
		t.Fatalf("Revoke must treat a missing element (ENOENT) as success, got: %v", err)
	}
}

// TestRevokeSurfacesRealErrors ensures only ENOENT is swallowed; other netlink
// failures still propagate so genuine problems are not hidden.
func TestRevokeSurfacesRealErrors(t *testing.T) {
	g := newTestPortGate(nftConnErr(t, syscall.EPERM))
	if err := g.Revoke("203.0.113.5"); err == nil {
		t.Fatal("Revoke must surface non-ENOENT netlink errors")
	}
}

// TestRevokeSurfacesSetDeleteErrorsBeforeFlush ensures the ENOENT swallow only
// applies to Flush errors from the kernel. Local SetDeleteElements failures
// happen before Flush and must still be returned.
func TestRevokeSurfacesSetDeleteErrorsBeforeFlush(t *testing.T) {
	g := newTestPortGate(nftConnErr(t, syscall.ENOENT))
	g.setChalIPs.Anonymous = true

	err := g.Revoke("203.0.113.5")
	if err == nil {
		t.Fatal("Revoke must surface SetDeleteElements errors")
	}
	if !strings.Contains(err.Error(), "anonymous sets cannot be updated") {
		t.Fatalf("Revoke error = %q, want SetDeleteElements failure", err)
	}
}

// Older kernels acknowledge a re-added element but keep its old timeout, so a
// longer challenge has to replace the element. The leading add keeps the
// delete from failing the batch when the element has just expired.
func TestAllowReplacesTheElementInOneBatch(t *testing.T) {
	for _, ip := range []string{"198.51.100.7", "2001:db8:1::7"} {
		t.Run(ip, func(t *testing.T) {
			var sends [][]string
			conn, err := nftables.New(nftables.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
				var ops []string
				for _, m := range req {
					switch m.Header.Type {
					case unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWSETELEM:
						ops = append(ops, "add")
					case unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_DELSETELEM:
						ops = append(ops, "delete")
					}
				}
				if len(ops) > 0 {
					sends = append(sends, ops)
				}
				acks := make([]netlink.Message, 0, len(req))
				for _, m := range req {
					if m.Header.Flags&netlink.Acknowledge != 0 {
						acks = append(acks, netlink.Message{Header: netlink.Header{Type: netlink.Error, Sequence: m.Header.Sequence, PID: m.Header.PID}, Data: make([]byte, 4)})
					}
				}
				return acks, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			g := newTestPortGate(conn)
			g.family.v6 = true
			g.setChalIPs6 = &nftables.Set{Table: g.setChalIPs.Table, Name: "chal_ips6", KeyType: nftables.TypeIP6Addr}
			if err := g.Allow(ip, time.Hour); err != nil {
				t.Fatal(err)
			}
			if len(sends) != 1 || !slices.Equal(sends[0], []string{"add", "delete", "add"}) {
				t.Fatalf("element updates %v, want one add, delete, add batch", sends)
			}
		})
	}
}
