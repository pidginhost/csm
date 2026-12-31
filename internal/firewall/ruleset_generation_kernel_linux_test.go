//go:build linux && nftkernel

package firewall

import (
	"encoding/binary"
	"errors"

	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"golang.org/x/sys/unix"
)

// rulesetGeneration advances by one for each committed nftables
// transaction in the namespace.
func (e *Engine) rulesetGeneration() (uint32, error) {
	var socket *netlink.Conn
	if e.conn.TestDial != nil {
		socket = nltest.Dial(e.conn.TestDial)
	} else {
		var err error
		socket, err = netlink.Dial(unix.NETLINK_NETFILTER, &netlink.Config{NetNS: e.conn.NetNS})
		if err != nil {
			return 0, err
		}
		if err = applyLifecycleSocketDeadline(socket); err != nil {
			return 0, err
		}
	}
	defer func() { _ = socket.Close() }()
	messages, err := socket.Execute(netlink.Message{Header: netlink.Header{Type: netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_GETGEN), Flags: netlink.Request}, Data: []byte{unix.AF_UNSPEC, 0, 0, 0}})
	if err != nil {
		return 0, err
	}
	for _, message := range messages {
		if len(message.Data) < 4 {
			continue
		}
		attrs, decodeErr := netlink.UnmarshalAttributes(message.Data[4:])
		if decodeErr != nil {
			return 0, decodeErr
		}
		for _, attr := range attrs {
			if attr.Type&0x3fff == unix.NFTA_GEN_ID && len(attr.Data) == 4 {
				return binary.BigEndian.Uint32(attr.Data), nil
			}
		}
	}
	return 0, errors.New("missing nftables generation evidence")
}
