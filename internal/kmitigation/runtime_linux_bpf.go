//go:build linux && bpf

package kmitigation

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/pidginhost/csm/internal/bpf"
)

// Built reports whether this binary carries the BPF runtime.
const Built = true

const modeVariable = "csm_kmit_mode"

// Start loads the entry spec from load with its mode fixed, attaches every
// program and opens a reader on its events ring. Only LSM programs attach
// today; any other program type fails with bpf.ErrUnsupported before the
// kernel sees the spec.
func Start(mode Mode, load func() (*ebpf.CollectionSpec, error)) (*Handle, error) {
	var value uint32
	switch mode {
	case ModeDetect:
		value = 1
	case ModeBlock:
		value = 2
	default:
		return nil, fmt.Errorf("kernel mitigation: cannot start in mode %q", mode)
	}
	spec, err := load()
	if err != nil {
		return nil, fmt.Errorf("load kernel mitigation spec: %w", err)
	}
	variable := spec.Variables[modeVariable]
	if variable == nil {
		return nil, fmt.Errorf("kernel mitigation spec has no %s variable", modeVariable)
	}
	if !variable.Constant() {
		return nil, fmt.Errorf("kernel mitigation %s must be a load-time constant", modeVariable)
	}
	if len(spec.Programs) == 0 {
		return nil, errors.New("kernel mitigation spec has no programs")
	}
	for name, prog := range spec.Programs {
		if prog.Type != ebpf.LSM || prog.AttachType != ebpf.AttachLSMMac {
			return nil, fmt.Errorf("program %s has unsupported type %s or attach type %s: %w", name, prog.Type, prog.AttachType, bpf.ErrUnsupported)
		}
	}
	if err = variable.Set(value); err != nil {
		return nil, fmt.Errorf("set %s: %w", modeVariable, err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load kernel mitigation: %w", err)
	}
	h := &Handle{coll: coll}
	for name, prog := range coll.Programs {
		l, attachErr := link.AttachLSM(link.LSMOptions{Program: prog})
		if attachErr != nil {
			_ = h.Detach()
			h.Close()
			return nil, fmt.Errorf("attach %s: %w", name, attachErr)
		}
		h.links = append(h.links, l)
	}
	h.Reader, err = bpf.NewReader(coll.Maps["events"], coll.Maps["queue_stats"], DecodeEvent)
	if err != nil {
		_ = h.Detach()
		h.Close()
		return nil, fmt.Errorf("kernel mitigation reader: %w", err)
	}
	return h, nil
}
