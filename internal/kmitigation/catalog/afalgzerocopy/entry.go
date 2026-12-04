package afalgzerocopy

import "github.com/pidginhost/csm/internal/kmitigation"

// Entry is the catalog descriptor. It ships report-only: zero-copy writes
// into AF_ALG sockets have rare legitimate users and no soak data yet.
var Entry = kmitigation.Entry{
	ID:          "cve-2026-31431-af-alg-zerocopy",
	CVEs:        []string{"CVE-2026-31431"},
	Summary:     "Reports writes into AF_ALG sockets from nonzero host UIDs and refuses them in block mode (Copy Fail)",
	Kind:        kmitigation.KindBlock,
	DefaultMode: kmitigation.ModeDetect,
	Selector: kmitigation.Selector{KernelConfig: map[string][]string{
		"CONFIG_CRYPTO_USER_API_AEAD": {"y", "m"},
	}},
	Needs: kmitigation.Needs{LSMAttach: true, Ringbuf: true},
}
