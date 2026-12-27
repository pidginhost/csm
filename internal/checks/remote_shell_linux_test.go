//go:build linux

package checks

import (
	"encoding/binary"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestRemoteShellListenerEvidence(t *testing.T) {
	listener := func(inode uint32, flag byte) netlink.Message {
		data := make([]byte, 72)
		data[0], data[1] = unix.AF_INET6, 10
		binary.NativeEndian.PutUint32(data[68:], inode)
		ae := netlink.NewAttributeEncoder()
		ae.Uint8(11, flag)
		attrs, err := ae.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return netlink.Message{Header: netlink.Header{Type: unix.SOCK_DIAG_BY_FAMILY}, Data: append(data, attrs...)}
	}
	missing := listener(11, 1)
	missing.Data = missing.Data[:72]
	truncated := listener(12, 1)
	truncated.Data = truncated.Data[:74]
	short := listener(13, 1)
	short.Data = short.Data[:60]
	got := ipv6OnlyListeners([]netlink.Message{listener(0, 1), listener(9, 0), listener(10, 1), missing, truncated, short})
	if len(got) != 1 || !got["10"] {
		t.Fatalf("IPv6-only listeners = %v, want only inode 10", got)
	}
}
