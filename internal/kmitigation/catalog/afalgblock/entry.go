package afalgblock

import "github.com/pidginhost/csm/internal/kmitigation"

// Entry is the catalog descriptor. Its mode is governed by
// detection.af_alg_backend through the AF_ALG live monitor.
var Entry = kmitigation.Entry{
	Owner:       "detection.af_alg_backend",
	ID:          "cve-2026-31431-af-alg-block",
	CVEs:        []string{"CVE-2026-31431"},
	Summary:     "Refuses AF_ALG sockets from non-root users (Copy Fail)",
	Kind:        kmitigation.KindBlock,
	DefaultMode: kmitigation.ModeBlock,
	Selector: kmitigation.Selector{KernelConfig: map[string][]string{
		"CONFIG_CRYPTO_USER_API_AEAD": {"y", "m"},
	}},
	Needs: kmitigation.Needs{LSMAttach: true, Ringbuf: true},
}
