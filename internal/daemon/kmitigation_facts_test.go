//go:build linux

package daemon

import (
	"fmt"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/kmitigation/catalog/afalgblock"
)

// The daemon decides whether to run the AF_ALG monitor from the catalog
// entry, while csm harden and the hardening audit use the checks state. Both
// must agree on every kernel the host can report.
func TestAFAlgEntryApplicabilityMatchesCheckState(t *testing.T) {
	configs := []struct {
		name     string
		text     string
		readable bool
	}{
		{"built in", "CONFIG_CRYPTO_USER_API_AEAD=y\n", true},
		{"module", "CONFIG_CRYPTO_USER_API_AEAD=m\n", true},
		{"not set", "# CONFIG_CRYPTO_USER_API_AEAD is not set\n", true},
		{"unreadable", "", false},
		{"padded module", "  CONFIG_CRYPTO_USER_API_AEAD=m  \n", true},
		{"other value", "CONFIG_CRYPTO_USER_API_AEAD=n\n", true},
	}
	kcare := []string{"kpatch-cve: CVE-2026-31431\n", "kpatch-cve: CVE-2026-0001\n", "kpatch-cve: CVE-2026-314310\n", ""}
	for _, c := range configs {
		for _, info := range kcare {
			t.Run(fmt.Sprintf("%s/%q", c.name, info), func(t *testing.T) {
				facts := kmitigation.HostFacts{KernelConfig: c.text, KernelConfigReadable: c.readable, KernelCarePatchInfo: info}
				state := checks.AFAlgKernelStateFrom(c.text, c.readable, info)
				got := kmitigation.Applicable(afalgblock.Entry, facts).Applicable
				if want := state.IsCopyFailExploitable(); got != want {
					t.Fatalf("entry applicable = %v, check state exploitable = %v", got, want)
				}
			})
		}
	}
}
