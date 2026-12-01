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

// Handle is one loaded and attached entry. Its owner starts Reader, and on
// shutdown calls Detach, stops the reader, then Close.
type Handle struct {
	Reader *Reader
	coll   *ebpf.Collection
	links  []link.Link
}

// Reader delivers an entry's decoded events.
type Reader = bpf.Reader[Event]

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
	for name, prog := range spec.Programs {
		if prog.Type != ebpf.LSM {
			return nil, fmt.Errorf("program %s is %s: %w", name, prog.Type, bpf.ErrUnsupported)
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

// Detach removes the entry's programs from their hooks.
func (h *Handle) Detach() error {
	var errs []error
	for _, l := range h.links {
		errs = append(errs, l.Close())
	}
	h.links = nil
	return errors.Join(errs...)
}

// Close releases the loaded programs and maps.
func (h *Handle) Close() { h.coll.Close() }
