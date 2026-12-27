//go:build linux

package firewall

import (
	"bytes"
	"errors"
	"fmt"
	"os"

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

// TablesPossible reports whether the kernel can hold nftables tables now. Any
// query loads nf_tables on a host that does not use it. Without the module
// there is no table, unless the kernel has nftables built in.
func TablesPossible() (bool, error) {
	if modules := loadedModules(); !modules["nf_tables"] {
		config, err := os.ReadFile(kernelConfigPath()) // #nosec G304 -- fixed name under /boot, replaced only by tests
		if err != nil {
			return false, fmt.Errorf("cannot confirm nf_tables is loaded and the kernel configuration cannot be read: %w", err)
		}
		// Match whole lines, including the first and an unterminated last line.
		config = append(append([]byte{'\n'}, config...), '\n')
		switch {
		case bytes.Contains(config, []byte("\nCONFIG_NF_TABLES=y\n")):
			// Built in, even on kernels without /proc/modules.
		case bytes.Contains(config, []byte("\nCONFIG_NF_TABLES=m\n")):
			if modules == nil {
				return false, errors.New("cannot read the kernel module list")
			}
			return false, nil
		case bytes.Contains(config, []byte("\n# CONFIG_NF_TABLES is not set\n")):
			return false, nil
		default:
			return false, errors.New("kernel configuration does not specify CONFIG_NF_TABLES")
		}
	}
	return true, nil
}

func tablePresent(options ...nftables.ConnOption) (bool, error) {
	if possible, err := TablesPossible(); !possible {
		return false, err
	}
	conn, err := nftables.New(options...)
	if err != nil {
		return false, fmt.Errorf("nftables connection: %w", err)
	}
	// A table dump can be interrupted by unrelated ruleset changes. Only
	// ENOENT on the exact lookup establishes absence.
	table, err := conn.ListTableOfFamily("csm", nftables.TableFamilyINet)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: %w", errTableListing, err)
	}
	if table.Name != "csm" || table.Family != nftables.TableFamilyINet {
		return false, fmt.Errorf("%w: unexpected table in reply", errTableListing)
	}
	return true, nil
}
