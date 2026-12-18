//go:build linux

package checks

import (
	"encoding/binary"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestLocalBridges(t *testing.T) {
	link := func(index, master uint32, name, kind string, nsid int32) netlink.Message {
		ae := netlink.NewAttributeEncoder()
		ae.String(unix.IFLA_IFNAME, name)
		if master != 0 {
			ae.Uint32(unix.IFLA_MASTER, master)
		}
		if kind != "" {
			ae.Nested(unix.IFLA_LINKINFO, func(info *netlink.AttributeEncoder) error {
				info.String(unix.IFLA_INFO_KIND, kind)
				return nil
			})
		}
		if nsid >= 0 {
			ae.Int32(unix.IFLA_LINK_NETNSID, nsid)
		}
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
	interrupted := second
	interrupted.Header.Flags |= netlink.DumpInterrupted
	duplicateMaster := link(4, 1, "eth0", "", -1)
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.IFLA_MASTER, Data: binary.NativeEndian.AppendUint32(nil, 9)}})
	if err != nil {
		t.Fatal(err)
	}
	duplicateMaster.Data = append(duplicateMaster.Data, attrs...)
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
		{"interrupted dump", []netlink.Message{br, first, interrupted}, nil},
		{"missing interface name", []netlink.Message{br, first, link(4, 0, "", "", -1)}, nil},
		{"conflicting master", []netlink.Message{br, first, duplicateMaster}, nil},
		{"duplicate interface index", []netlink.Message{br, first, link(2, 0, "eth0", "", -1)}, nil},
		{"nested bridges", []netlink.Message{br, first, link(4, 1, "br1", "bridge", -1), link(5, 4, "side4", "veth", 2)}, nil},
		{"non-veth with peer namespace", []netlink.Message{br, first, link(4, 1, "side4", "macvlan", 2)}, nil},
		{"incomplete dump", []netlink.Message{br, first, second, {}}, nil},
	} {
		got := slices.Sorted(maps.Keys(localBridges(tc.links)))
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestLocalBridgeCacheConcurrent(t *testing.T) {
	c := &bridgeCache
	c.Lock()
	oldRead, oldNames := c.read, c.names
	c.read, c.names = time.Now(), map[string]bool{"br0": true}
	c.Unlock()
	t.Cleanup(func() { c.Lock(); c.read, c.names = oldRead, oldNames; c.Unlock() })
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if !containerBridge("br0") || containerBridge("br1") {
				t.Error("wrong cached bridge membership")
			}
		})
	}
	wg.Wait()
}

func TestLinkDumpCompletion(t *testing.T) {
	request := netlink.Message{Header: netlink.Header{Sequence: 4, PID: 5}}
	encode := func(kind netlink.HeaderType, flags netlink.HeaderFlags, status uint32) []byte {
		header := request.Header
		header.Type, header.Flags, header.Length = kind, flags, unix.NLMSG_HDRLEN+4
		b, err := (netlink.Message{Header: header, Data: binary.NativeEndian.AppendUint32(nil, status)}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	link := encode(unix.RTM_NEWLINK, netlink.Multi, 0)
	done := encode(netlink.Done, netlink.Multi, 0)
	for _, tc := range []struct {
		name string
		last []byte
		want int
	}{
		{"complete", done, 1},
		{"missing completion", nil, 0},
		{"truncated completion", done[:len(done)-1], 0},
		{"interrupted at completion", encode(netlink.Done, netlink.Multi|netlink.DumpInterrupted, 0), 0},
		{"error at completion", encode(netlink.Done, netlink.Multi, 1), 0},
		{"non-multipart reply", encode(netlink.Done, 0, 0), 0},
	} {
		packets := [][]byte{link, tc.last}
		got := linkDump(request, func() []byte {
			if len(packets) == 0 {
				return nil
			}
			p := packets[0]
			packets = packets[1:]
			return p
		})
		if len(got) != tc.want {
			t.Errorf("%s: got %d links, want %d", tc.name, len(got), tc.want)
		}
	}
}

func TestReadLocalBridgesKernel(t *testing.T) {
	if readLocalBridges() == nil {
		t.Fatal("could not decode the host link dump")
	}
}
