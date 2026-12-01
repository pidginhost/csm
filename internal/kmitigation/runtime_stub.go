//go:build !(linux && bpf)

package kmitigation

import (
	"github.com/cilium/ebpf"

	"github.com/pidginhost/csm/internal/bpf"
)

// Built reports whether this binary carries the BPF runtime.
const Built = false

// Start reports the missing runtime without reading the entry's program.
func Start(Mode, func() (*ebpf.CollectionSpec, error)) (*Handle, error) {
	return nil, bpf.ErrNotBuilt
}
