package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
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

// EnumerateScanAccounts returns the sorted list of cPanel account usernames
// eligible for a server-wide scan. Source of truth: the cPanel user registry
// intersected with present account homes, including registered sibling partitions.
//
// Fallback: when /var/cpanel/users is absent (non-cPanel platform), the
// function falls back to enumerating /home subdirectories whose names pass
// name validation. This makes the function usable on generic Linux hosts.
//
// A hard FS error reading the registry (not os.ErrNotExist) is propagated as
// an error. An empty registry returns ([]string{}, nil).
func EnumerateScanAccounts(_ context.Context, _ *config.Config) ([]string, error) {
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

	seen := make(map[string]struct{}, len(registryEntries))
	var accounts []string
	for _, e := range registryEntries {
		name := e.Name()
		if !control.ValidScanAccountTarget(name) {
			continue
		}
		if _, inHome := homeSet[name]; !inHome {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		accounts = append(accounts, name)
	}

	sort.Strings(accounts)
	if accounts == nil {
		accounts = []string{}
	}
	return accounts, nil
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
	seen := make(map[string]struct{}, len(homes))
	var accounts []string
	for _, h := range homes {
		name := h.Name()
		if !control.ValidScanAccountTarget(name) {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		accounts = append(accounts, name)
	}

	sort.Strings(accounts)
	if accounts == nil {
		accounts = []string{}
	}
	return accounts, nil
}
