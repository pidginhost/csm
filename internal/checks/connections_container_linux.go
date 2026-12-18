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
	request, err := conn.Send(netlink.Message{
		Header: netlink.Header{Type: unix.RTM_GETLINK, Flags: netlink.Request | netlink.Dump},
		Data:   make([]byte, unix.SizeofIfInfomsg),
	})
	if err != nil {
		return nil
	}
	// Conn.Receive strips NLMSG_DONE, which can carry the only indication
	// that the dump was interrupted. Keep the socket deadline and check
	// the terminal message before trusting any of the links.
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil
	}
	links := linkDump(request, func() []byte {
		buf := make([]byte, 64<<10)
		var n, flags int
		var from unix.Sockaddr
		var recvErr error
		err := raw.Read(func(fd uintptr) bool {
			n, _, flags, from, recvErr = unix.Recvmsg(int(fd), buf, nil, 0)
			return recvErr != unix.EAGAIN
		})
		sender, ok := from.(*unix.SockaddrNetlink)
		if err != nil || recvErr != nil || !ok || sender.Pid != 0 || flags&unix.MSG_TRUNC != 0 {
			return nil
		}
		return buf[:n]
	})
	if links == nil {
		return nil
	}
	return localBridges(links)
}

func linkDump(request netlink.Message, receive func() []byte) []netlink.Message {
	var links []netlink.Message
	for packet := receive(); len(packet) > 0; packet = receive() {
		for len(packet) > 0 {
			var msg netlink.Message
			if msg.UnmarshalBinary(packet) != nil || netlink.Validate(request, []netlink.Message{msg}) != nil ||
				msg.Header.Flags&(netlink.Multi|netlink.DumpInterrupted) != netlink.Multi {
				return nil
			}
			packet = packet[msg.Header.Length:]
			switch msg.Header.Type {
			case unix.RTM_NEWLINK:
				links = append(links, msg)
			case netlink.Done:
				if len(packet) != 0 || len(msg.Data) != 4 || binary.NativeEndian.Uint32(msg.Data) != 0 {
					return nil
				}
				return links
			default:
				return nil
			}
		}
	}
	return nil
}

// localBridges names the bridges whose every port is a virtual Ethernet
// pair with its other end in another namespace. A physical or tunnel port,
// or a pair that stays in this namespace, could carry the traffic elsewhere.
func localBridges(links []netlink.Message) map[string]bool {
	type ports struct{ any, elsewhere bool }
	members := make(map[uint32]ports)
	bridges := make(map[uint32]string)
	indices := make(map[uint32]bool)
	names := make(map[string]bool)
	for _, msg := range links {
		if msg.Header.Type != unix.RTM_NEWLINK || msg.Header.Flags&netlink.DumpInterrupted != 0 || len(msg.Data) < unix.SizeofIfInfomsg {
			return nil
		}
		index := binary.NativeEndian.Uint32(msg.Data[4:8])
		if index == 0 || indices[index] {
			return nil
		}
		indices[index] = true
		ad, err := netlink.NewAttributeDecoder(msg.Data[unix.SizeofIfInfomsg:])
		if err != nil {
			return nil
		}
		var name, kind string
		var master uint32
		peer := int32(-1)
		seen := make(map[uint16]bool)
		for ad.Next() {
			attr := ad.Type()
			switch attr {
			case unix.IFLA_IFNAME, unix.IFLA_MASTER, unix.IFLA_LINK_NETNSID, unix.IFLA_LINKINFO:
				if seen[attr] {
					return nil
				}
				seen[attr] = true
			default:
				continue
			}
			switch attr {
			case unix.IFLA_IFNAME:
				name = ad.String()
			case unix.IFLA_MASTER:
				master = ad.Uint32()
			case unix.IFLA_LINK_NETNSID:
				peer = ad.Int32()
			case unix.IFLA_LINKINFO:
				seenKind := false
				ad.Nested(func(info *netlink.AttributeDecoder) error {
					for info.Next() {
						if info.Type() == unix.IFLA_INFO_KIND {
							if seenKind {
								return unix.EINVAL
							}
							seenKind = true
							kind = info.String()
						}
					}
					return info.Err()
				})
			}
		}
		if ad.Err() != nil || name == "" || names[name] {
			return nil
		}
		names[name] = true
		if master == 0 {
			if kind == "bridge" {
				bridges[index] = name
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
