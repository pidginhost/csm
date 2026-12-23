package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/platform"
)

// accountSuspended reports whether cPanel has suspended an account. cPanel
// locks the account's database users at suspension, so every query against its
// installs fails with an access error; scanning one produces no coverage, only
// a gap that no operator action can clear. A name that is not a single path
// element is rejected rather than resolved, so it cannot escape the directory.
func accountSuspended(account string) bool {
	if account == "" || account == "." || account == ".." || strings.ContainsAny(account, `/\`) {
		return false
	}
	_, err := osFS.Stat(filepath.Join("/var/cpanel/suspended", account))
	return err == nil
}

// EnumerateScanAccounts returns the sorted account names a server-wide scan
// covers.
//
// On a panel host the source of truth is the cPanel user registry intersected
// with present account homes, including registered sibling partitions. Without
// a registry it is the directories under the account roots. A hard read error
// returns a nil list. An empty registry returns ([]string{}, nil).
//
// On a host without a panel it is the homes and the owners of found sites. A
// failed home read returns that error with a non-nil list of the accounts
// found anyway.
func EnumerateScanAccounts(ctx context.Context, cfg *config.Config) ([]string, error) {
	if platform.Detect().Panel == platform.PanelNone {
		homes, err := readPlatformHomes(accountHomeRoots())
		names := homeNames(homes)
		for _, site := range siteRootsFrom(ctx, cfg).Roots {
			names = append(names, site.Account)
		}
		return scanAccountNames(names), err
	}

	registryEntries, err := osFS.ReadDir("/var/cpanel/users")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	if errors.Is(err, os.ErrNotExist) {
		// Non-cPanel platform: fall back to /home subdirectories.
		return enumerateFromHome()
	}

	// Build a set of names present under the account roots for the
	// intersection step.
	homes, err := readAccountHomes()
	if err != nil {
		return nil, err
	}
	homeSet := make(map[string]struct{}, len(homes))
	for _, h := range homes {
		homeSet[h.Name()] = struct{}{}
	}

	var names []string
	for _, e := range registryEntries {
		if _, inHome := homeSet[e.Name()]; inHome {
			names = append(names, e.Name())
		}
	}
	return scanAccountNames(names), nil
}

// scanAccountNames returns the valid names, sorted and once each.
func scanAccountNames(names []string) []string {
	accounts := []string{}
	for _, name := range names {
		if control.ValidScanAccountTarget(name) {
			accounts = append(accounts, name)
		}
	}
	slices.Sort(accounts)
	return slices.Compact(accounts)
}

func homeNames(homes []accountHome) []string {
	names := make([]string, len(homes))
	for i, home := range homes {
		names[i] = home.Name()
	}
	return names
}

// enumerateFromHome lists /home subdirectory names that pass name validation.
// Used when the cPanel registry is absent. Because /home is the sole source of
// truth in this path, a hard read error (anything other than os.ErrNotExist) is
// propagated so callers can distinguish a broken enumeration from an empty host.
func enumerateFromHome() ([]string, error) {
	homes, err := readPlatformHomes(accountHomeRoots())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return scanAccountNames(homeNames(homes)), nil
}
