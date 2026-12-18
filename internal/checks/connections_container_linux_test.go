//go:build linux

package checks

import (
	"encoding/binary"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestContainerBridgeTopology(t *testing.T) {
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
	attached := link(2, 1, "side1", "veth", 0)
	other := link(3, 1, "side2", "veth", 5)
	mixed := link(4, 1, "side3", "vxlan", -1)
	for _, tc := range []struct {
		name  string
		links []netlink.Message
		want  bool
	}{
		{"local bridge", []netlink.Message{other, br, attached}, true},
		{"no peer", []netlink.Message{br, attached}, false},
		{"unknown peer", []netlink.Message{br, attached, link(5, 1, "side4", "veth", -1)}, false},
		{"uplink", []netlink.Message{br, attached, other, mixed}, false},
		{"wrong namespace", []netlink.Message{br, other}, false},
		{"wrong bridge", []netlink.Message{attached, other}, false},
		{"incomplete", []netlink.Message{br, attached, other, {}}, false},
	} {
		if got := localBridge(tc.links, "br0", 0); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
