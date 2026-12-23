//go:build linux

package firewall

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func useKernelFiles(t *testing.T, modules, config string) {
	t.Helper()
	oldModules, oldConfig := procModulesPath, kernelConfigPath
	t.Cleanup(func() { procModulesPath, kernelConfigPath = oldModules, oldConfig })
	dir := t.TempDir()
	procModulesPath, kernelConfigPath = filepath.Join(dir, "modules"), func() string { return filepath.Join(dir, "config") }
	for name, body := range map[string]string{"modules": modules, "config": config} {
		if body == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func tableReply(t *testing.T, family byte, name string) netlink.Message {
	t.Helper()
	data, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NFTA_TABLE_NAME, Data: []byte(name + "\x00")}, {Type: unix.NFTA_TABLE_FLAGS, Data: make([]byte, 4)}})
	if err != nil {
		t.Fatal(err)
	}
	return netlink.Message{
		Header: netlink.Header{Type: netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWTABLE)},
		Data:   append([]byte{family, unix.NFNETLINK_V0, 0, 0}, data...),
	}
}

func TestTablePresent(t *testing.T) {
	const loaded = "nf_tables 401408 0 - Live 0x0\n"
	const other = "ip_tables 401408 0 - Live 0x0\n"
	inet, ip := byte(nftables.TableFamilyINet), byte(nftables.TableFamilyIPv4)
	for name, tc := range map[string]struct {
		modules, config string
		tables          []netlink.Message
		listErr         error
		want            bool
		wantErr         string
		noQuery         bool
	}{
		"left behind":              {modules: loaded, tables: []netlink.Message{tableReply(t, inet, "other"), tableReply(t, inet, "csm")}, want: true},
		"none":                     {modules: loaded},
		"other tables":             {modules: loaded, tables: []netlink.Message{tableReply(t, inet, "csm_chal"), tableReply(t, ip, "csm")}},
		"no permission":            {modules: loaded, listErr: syscall.EPERM, wantErr: "operation not permitted"},
		"nftables not loaded":      {modules: other, config: "CONFIG_NF_TABLES=m\n", noQuery: true},
		"nftables not supported":   {modules: other, config: "# CONFIG_NF_TABLES is not set\n", noQuery: true},
		"nftables built in":        {modules: other, config: "CONFIG_X=m\nCONFIG_NF_TABLES=y\n", tables: []netlink.Message{tableReply(t, inet, "csm")}, want: true},
		"kernel config unreadable": {modules: other, noQuery: true, wantErr: "kernel configuration"},
		"module list unreadable":   {config: "CONFIG_NF_TABLES=m\n", tables: []netlink.Message{tableReply(t, inet, "csm")}, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			useKernelFiles(t, tc.modules, tc.config)
			queries := 0
			got, err := tablePresent(nftables.WithTestDial(func(request []netlink.Message) ([]netlink.Message, error) {
				queries++
				for i := range tc.tables {
					tc.tables[i].Header.Sequence, tc.tables[i].Header.PID = request[0].Header.Sequence, request[0].Header.PID
				}
				return tc.tables, tc.listErr
			}))
			if got != tc.want || (err == nil) != (tc.wantErr == "") || err != nil && !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("tablePresent = %t, %v; want %t, error %q", got, err, tc.want, tc.wantErr)
			}
			// A query would load the module on a host that does not use it.
			if (queries == 0) != tc.noQuery {
				t.Fatalf("sent %d nftables queries, want none: %t", queries, tc.noQuery)
			}
		})
	}
}
