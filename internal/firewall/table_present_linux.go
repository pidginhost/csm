//go:build linux

package firewall

import (
	"bytes"
	"fmt"
	"os"
	"slices"

	"github.com/google/nftables"
	"golang.org/x/sys/unix"
)

// kernelConfigPath names the running kernel's build configuration.
var kernelConfigPath = func() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return ""
	}
	return "/boot/config-" + unix.ByteSliceToString(u.Release[:])
}

// TablePresent reports whether the kernel holds CSM's firewall table, whether
// or not this process put it there. An error means it could not tell.
func TablePresent() (bool, error) {
	return tablePresent(nftables.WithSockOptions(applyLifecycleSocketDeadline))
}

func tablePresent(options ...nftables.ConnOption) (bool, error) {
	// Any query loads nf_tables on a host that does not use it. Without the
	// module there is no table, unless the kernel has nftables built in.
	if modules := loadedModules(); modules != nil && !modules["nf_tables"] {
		config, err := os.ReadFile(kernelConfigPath()) // #nosec G304 -- fixed name under /boot, replaced only by tests
		if err != nil {
			return false, fmt.Errorf("nf_tables is not a loaded module and the kernel configuration cannot be read: %w", err)
		}
		if !bytes.Contains(config, []byte("\nCONFIG_NF_TABLES=y\n")) {
			return false, nil
		}
	}
	conn, err := nftables.New(options...)
	if err != nil {
		return false, fmt.Errorf("nftables connection: %w", err)
	}
	tables, err := conn.ListTables()
	if err != nil {
		return false, fmt.Errorf("%w: %w", errTableListing, err)
	}
	return slices.ContainsFunc(tables, func(t *nftables.Table) bool {
		return t.Name == "csm" && t.Family == nftables.TableFamilyINet
	}), nil
}
