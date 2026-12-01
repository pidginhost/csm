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
	}
	kcare := []string{"kpatch-cve: CVE-2026-31431\n", "kpatch-cve: CVE-2026-0001\n", ""}
	for _, c := range configs {
		for _, info := range kcare {
			t.Run(fmt.Sprintf("%s/%q", c.name, info), func(t *testing.T) {
				facts := kmitigation.HostFacts{KernelConfig: c.text, KernelConfigReadable: c.readable, KernelCarePatchInfo: info}
				state := checks.AFAlgKernelState{
					BuiltIn:         c.readable && c.text == "CONFIG_CRYPTO_USER_API_AEAD=y\n",
					Modular:         c.readable && c.text == "CONFIG_CRYPTO_USER_API_AEAD=m\n",
					ConfigReadable:  c.readable,
					LivepatchActive: info == "kpatch-cve: CVE-2026-31431\n",
				}
				got := kmitigation.Applicable(afalgblock.Entry, facts).Applicable
				if want := state.IsCopyFailExploitable(); got != want {
					t.Fatalf("entry applicable = %v, check state exploitable = %v", got, want)
				}
			})
		}
	}
}
