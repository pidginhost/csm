//go:build linux

package checks

import (
	"encoding/binary"
	"strconv"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const tcpListenState = 10

// /proc/net/tcp6 omits IPV6_V6ONLY. A missing reply or attribute cannot
// rule out a dual-stack service, so only a positive flag counts.
func readIPv6OnlyListeners() map[string]bool {
	conn, err := netlink.Dial(unix.NETLINK_SOCK_DIAG, nil)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	if conn.SetDeadline(time.Now().Add(100*time.Millisecond)) != nil {
		return nil
	}
	req := make([]byte, 56) // struct inet_diag_req_v2
	req[0], req[1] = unix.AF_INET6, unix.IPPROTO_TCP
	binary.NativeEndian.PutUint32(req[4:], 1<<tcpListenState)
	replies, err := conn.Execute(netlink.Message{
		Header: netlink.Header{Type: unix.SOCK_DIAG_BY_FAMILY, Flags: netlink.Request | netlink.Dump},
		Data:   req,
	})
	if err != nil {
		return nil
	}
	return ipv6OnlyListeners(replies)
}

func ipv6OnlyListeners(replies []netlink.Message) map[string]bool {
	const (
		diagSize = 72 // struct inet_diag_msg
		skV6Only = 11 // INET_DIAG_SKV6ONLY
	)
	only := make(map[string]bool)
	for _, msg := range replies {
		data := msg.Data
		if msg.Header.Type != unix.SOCK_DIAG_BY_FAMILY || len(data) < diagSize ||
			data[0] != unix.AF_INET6 || data[1] != tcpListenState {
			continue
		}
		ad, err := netlink.NewAttributeDecoder(data[diagSize:])
		if err != nil {
			continue
		}
		v6only := false
		for ad.Next() {
			if ad.Type() == skV6Only {
				v6only = ad.Uint8() == 1
			}
		}
		// Inode zero cannot identify the listener in the procfs snapshot.
		inode := binary.NativeEndian.Uint32(data[68:diagSize])
		if inode != 0 && v6only && ad.Err() == nil {
			only[strconv.FormatUint(uint64(inode), 10)] = true
		}
	}
	return only
}
