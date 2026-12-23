//go:build linux

package firewall

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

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
		"left behind":              {modules: loaded, tables: []netlink.Message{tableReply(t, inet, "csm")}, want: true},
		"none":                     {modules: loaded, listErr: syscall.ENOENT},
		"empty reply":              {modules: loaded, listErr: io.EOF, wantErr: "expected table count"},
		"wrong name":               {modules: loaded, tables: []netlink.Message{tableReply(t, inet, "csm_chal")}, wantErr: "unexpected table"},
		"wrong family":             {modules: loaded, tables: []netlink.Message{tableReply(t, ip, "csm")}, wantErr: "unexpected table"},
		"no permission":            {modules: loaded, listErr: syscall.EPERM, wantErr: "operation not permitted"},
		"nftables not loaded":      {modules: other, config: "CONFIG_NF_TABLES=m\n", noQuery: true},
		"nftables not supported":   {modules: other, config: "# CONFIG_NF_TABLES is not set\n", noQuery: true},
		"nftables built in":        {modules: other, config: "CONFIG_X=m\nCONFIG_NF_TABLES=y\n", tables: []netlink.Message{tableReply(t, inet, "csm")}, want: true},
		"kernel config unreadable": {modules: other, noQuery: true, wantErr: "kernel configuration"},
		"module list unreadable":   {config: "CONFIG_NF_TABLES=m\n", noQuery: true, wantErr: "module list"},
		"no kernel evidence":       {noQuery: true, wantErr: "kernel configuration"},
		"incomplete config":        {modules: other, config: "CONFIG_X=m\n", noQuery: true, wantErr: "kernel configuration"},
		"built in first line":      {modules: other, config: "CONFIG_NF_TABLES=y\nCONFIG_X=m\n", tables: []netlink.Message{tableReply(t, inet, "csm")}, want: true},
		"built in no module list":  {config: "CONFIG_NF_TABLES=y", tables: []netlink.Message{tableReply(t, inet, "csm")}, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			useKernelFiles(t, tc.modules, tc.config)
			queries := 0
			got, err := tablePresent(nftables.WithTestDial(func(request []netlink.Message) ([]netlink.Message, error) {
				queries++
				if len(request) != 1 || request[0].Header.Type != unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_GETTABLE || request[0].Header.Flags != netlink.Request || request[0].Data[0] != inet {
					t.Fatalf("want a single read of the inet table, got %+v", request)
				}
				attrs, err := netlink.UnmarshalAttributes(request[0].Data[4:])
				if err != nil || len(attrs) != 1 || attrs[0].Type != unix.NFTA_TABLE_NAME || string(attrs[0].Data) != "csm\x00" {
					t.Fatalf("want the csm table, got %+v, %v", attrs, err)
				}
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

// An enabled restart must replace the old table and reseed its blocks
// in the same transaction. applyKillKernel checks the batch and hooks.
func TestTablePresentEnabledRestartKeepsBlocks(t *testing.T) {
	const ip = "192.0.2.89"
	cfg := DefaultConfig()
	cfg.Enabled, cfg.IPv6 = true, true
	e := &Engine{cfg: cfg, statePath: t.TempDir()}
	writeRawFirewallState(t, e, FirewallState{Blocked: []BlockedEntry{{IP: ip}}})
	kernel := map[string]time.Duration{ip: 0, "192.0.2.90": 0}
	applyKillKernel(t, e, kernel)
	if ttl, ok := kernel[ip]; !ok || ttl != 0 || len(kernel) != 1 {
		t.Fatalf("restart did not replace the table with the saved block: %v", kernel)
	}
}
