//go:build !(linux && bpf)

package daemon

import (
	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/kmitigation"
)

// startUnexplainedRootBPF is the no-tag fallback. Resolve already turns the
// entry off in a build without the BPF runtime.
func startUnexplainedRootBPF() (*kmitigation.Handle, string, error) {
	return nil, "", bpf.ErrNotBuilt
}
