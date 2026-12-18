//go:build linux

package checks

import (
	"encoding/binary"
	"maps"
	"slices"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestLocalBridges(t *testing.T) {
	link := func(index, master uint32, name, kind string, nsid int32) netlink.Message {
		ae := netlink.NewAttributeEncoder()
		ae.String(unix.IFLA_IFNAME, name)
		ae.Uint32(unix.IFLA_MASTER, master)
		ae.Nested(unix.IFLA_LINKINFO, func(info *netlink.AttributeEncoder) error {
			info.String(unix.IFLA_INFO_KIND, kind)
			return nil
		})
		ae.Int32(unix.IFLA_LINK_NETNSID, nsid)
		attrs, err := ae.Encode()
		if err != nil {
			t.Fatal(err)
		}
		data := make([]byte, unix.SizeofIfInfomsg)
		binary.NativeEndian.PutUint32(data[4:], index)
		return netlink.Message{Header: netlink.Header{Type: unix.RTM_NEWLINK}, Data: append(data, attrs...)}
	}
	br := link(1, 0, "br0", "bridge", -1)
	first := link(2, 1, "side1", "veth", 0)
	second := link(3, 1, "side2", "veth", 5)
	for _, tc := range []struct {
		name  string
		links []netlink.Message
		want  []string
	}{
		{"containers only", []netlink.Message{second, br, first}, []string{"br0"}},
		{"one container", []netlink.Message{br, first}, []string{"br0"}},
		{"no ports", []netlink.Message{br}, nil},
		{"port without a peer namespace", []netlink.Message{br, first, link(5, 1, "side4", "veth", -1)}, nil},
		{"tunnel port", []netlink.Message{br, first, second, link(4, 1, "side3", "vxlan", -1)}, nil},
		{"physical port", []netlink.Message{br, first, link(4, 1, "eth1", "", -1)}, nil},
		{"ports of something that is not a bridge", []netlink.Message{link(1, 0, "bond0", "bond", -1), first}, nil},
		{"bridge that is itself a port", []netlink.Message{link(1, 9, "br0", "bridge", -1), first}, nil},
		{"only the clean bridge of two", []netlink.Message{br, first, link(7, 0, "br1", "bridge", -1), link(8, 7, "side5", "veth", 2), link(9, 7, "eth2", "", -1)}, []string{"br0"}},
		{"incomplete dump", []netlink.Message{br, first, second, {}}, nil},
	} {
		got := slices.Sorted(maps.Keys(localBridges(tc.links)))
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
