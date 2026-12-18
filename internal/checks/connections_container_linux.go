//go:build linux

package checks

import (
	"encoding/binary"
	"sync"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// The periodic scan asks once per open socket, so one link dump serves a
// few seconds of questions.
var bridgeCache struct {
	sync.Mutex
	read  time.Time
	names map[string]bool
}

// containerBridge reports whether the named interface is a bridge that
// connects containers and nothing else.
var containerBridge = func(bridge string) bool {
	c := &bridgeCache
	c.Lock()
	defer c.Unlock()
	if time.Since(c.read) > 5*time.Second {
		c.names, c.read = readLocalBridges(), time.Now()
	}
	return c.names[bridge]
}

func readLocalBridges() map[string]bool {
	conn, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	if conn.SetDeadline(time.Now().Add(100*time.Millisecond)) != nil {
		return nil
	}
	links, err := conn.Execute(netlink.Message{
		Header: netlink.Header{Type: unix.RTM_GETLINK, Flags: netlink.Request | netlink.Dump},
		Data:   make([]byte, unix.SizeofIfInfomsg),
	})
	if err != nil {
		return nil
	}
	return localBridges(links)
}

// localBridges names the bridges whose every port is a virtual Ethernet
// pair with its other end in another namespace. A physical or tunnel port,
// or a pair that stays in this namespace, could carry the traffic elsewhere.
func localBridges(links []netlink.Message) map[string]bool {
	type ports struct{ any, elsewhere bool }
	members := make(map[uint32]ports)
	bridges := make(map[uint32]string)
	for _, msg := range links {
		if msg.Header.Type != unix.RTM_NEWLINK || msg.Header.Flags&netlink.DumpInterrupted != 0 || len(msg.Data) < unix.SizeofIfInfomsg {
			return nil
		}
		ad, err := netlink.NewAttributeDecoder(msg.Data[unix.SizeofIfInfomsg:])
		if err != nil {
			return nil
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
			return nil
		}
		if master == 0 {
			if kind == "bridge" {
				bridges[binary.NativeEndian.Uint32(msg.Data[4:8])] = name
			}
			continue
		}
		p := members[master]
		p.any = true
		p.elsewhere = p.elsewhere || kind != "veth" || peer < 0
		members[master] = p
	}
	local := make(map[string]bool)
	for index, name := range bridges {
		if p := members[index]; p.any && !p.elsewhere {
			local[name] = true
		}
	}
	return local
}
