//go:build linux

package checks

import (
	"encoding/binary"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nlenc"
	"golang.org/x/sys/unix"
)

// Ask the host kernel which namespace each bridge port leads to. No
// namespace switch is needed, even under systemd RestrictNamespaces.
var containerBridge = func(pid uint32, bridge string) bool {
	conn, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	if conn.SetDeadline(time.Now().Add(100*time.Millisecond)) != nil {
		return false
	}
	links, err := conn.Execute(netlink.Message{
		Header: netlink.Header{Type: unix.RTM_GETLINK, Flags: netlink.Request | netlink.Dump},
		Data:   make([]byte, unix.SizeofIfInfomsg),
	})
	if err != nil {
		return false
	}
	attr, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NETNSA_PID, Data: nlenc.Uint32Bytes(pid)}})
	if err != nil {
		return false
	}
	replies, err := conn.Execute(netlink.Message{
		Header: netlink.Header{Type: unix.RTM_GETNSID, Flags: netlink.Request},
		Data:   append([]byte{unix.AF_UNSPEC, 0, 0, 0}, attr...),
	})
	if err != nil || len(replies) != 1 || replies[0].Header.Type != unix.RTM_NEWNSID || len(replies[0].Data) < 4 {
		return false
	}
	ad, err := netlink.NewAttributeDecoder(replies[0].Data[4:])
	if err != nil {
		return false
	}
	id := int32(-1)
	for ad.Next() {
		if ad.Type() == unix.NETNSA_NSID {
			id = ad.Int32()
		}
	}
	return ad.Err() == nil && id >= 0 && localBridge(links, bridge, id)
}

func localBridge(links []netlink.Message, bridge string, id int32) bool {
	type ports struct{ attached, neighbour, uplink bool }
	members := make(map[uint32]ports)
	var index uint32
	for _, msg := range links {
		if msg.Header.Type != unix.RTM_NEWLINK || msg.Header.Flags&netlink.DumpInterrupted != 0 || len(msg.Data) < unix.SizeofIfInfomsg {
			return false
		}
		ad, err := netlink.NewAttributeDecoder(msg.Data[unix.SizeofIfInfomsg:])
		if err != nil {
			return false
		}
		var name, kind string
		var master uint32
		peer := int32(-1)
		for ad.Next() {
			switch ad.Type() {
			case unix.IFLA_IFNAME:
				name = ad.String()
			case unix.IFLA_MASTER:
				master = ad.Uint32()
			case unix.IFLA_LINK_NETNSID:
				peer = ad.Int32()
			case unix.IFLA_LINKINFO:
				ad.Nested(func(info *netlink.AttributeDecoder) error {
					for info.Next() {
						if info.Type() == unix.IFLA_INFO_KIND {
							kind = info.String()
						}
					}
					return info.Err()
				})
			}
		}
		if ad.Err() != nil {
			return false
		}
		if name == bridge && kind == "bridge" && master == 0 {
			index = binary.NativeEndian.Uint32(msg.Data[4:8])
		}
		if master != 0 {
			p := members[master]
			p.uplink = p.uplink || kind != "veth" || peer < 0
			p.attached = p.attached || peer == id
			p.neighbour = p.neighbour || peer != id
			members[master] = p
		}
	}
	p := members[index]
	return index != 0 && p.attached && p.neighbour && !p.uplink
}
