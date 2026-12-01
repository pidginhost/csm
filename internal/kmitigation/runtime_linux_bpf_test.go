//go:build linux && bpf

package kmitigation_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/kmitigation/catalog/afalgblock"
)

func TestStartRejectsOffMode(t *testing.T) {
	called := false
	_, err := kmitigation.Start(kmitigation.ModeOff, func() (*ebpf.CollectionSpec, error) {
		called = true
		return afalgblock.LoadAFAlgBlock()
	})
	if err == nil {
		t.Fatal("Start(off) succeeded")
	}
	if called {
		t.Fatal("Start(off) loaded the spec")
	}
}

func TestStartRequiresModeVariable(t *testing.T) {
	spec := &ebpf.CollectionSpec{
		Programs: map[string]*ebpf.ProgramSpec{"p": {
			Type:         ebpf.LSM,
			AttachType:   ebpf.AttachLSMMac,
			AttachTo:     "socket_create",
			License:      "GPL",
			Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
		}},
		Maps:      map[string]*ebpf.MapSpec{},
		Variables: map[string]*ebpf.VariableSpec{},
	}
	_, err := kmitigation.Start(kmitigation.ModeBlock, func() (*ebpf.CollectionSpec, error) { return spec, nil })
	if err == nil || !strings.Contains(err.Error(), "csm_kmit_mode") {
		t.Fatalf("Start without the mode variable: err=%v, want one naming csm_kmit_mode", err)
	}
}

func TestStartRejectsNonLSMProgram(t *testing.T) {
	spec, err := afalgblock.LoadAFAlgBlock()
	if err != nil {
		t.Fatal(err)
	}
	spec.Programs["extra"] = &ebpf.ProgramSpec{
		Type:         ebpf.Kprobe,
		AttachTo:     "do_sys_open",
		License:      "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
	}
	_, err = kmitigation.Start(kmitigation.ModeDetect, func() (*ebpf.CollectionSpec, error) { return spec, nil })
	if !errors.Is(err, bpf.ErrUnsupported) {
		t.Fatalf("Start with a kprobe program: err=%v, want bpf.ErrUnsupported", err)
	}
}

func TestStartPropagatesLoadError(t *testing.T) {
	boom := errors.New("boom")
	_, err := kmitigation.Start(kmitigation.ModeDetect, func() (*ebpf.CollectionSpec, error) { return nil, boom })
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want wrapped load error", err)
	}
}

func TestStartRequiresAttachableProgramsAndFixedMode(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		edit         func(*ebpf.CollectionSpec)
	}{
		{"empty", "no programs", func(s *ebpf.CollectionSpec) { clear(s.Programs) }},
		{"mutable mode", "constant", func(s *ebpf.CollectionSpec) { s.Variables["csm_kmit_mode"].SectionName = ".data" }},
		{"cgroup LSM", "unsupported", func(s *ebpf.CollectionSpec) { s.Programs["csm_block_af_alg"].AttachType = ebpf.AttachLSMCgroup }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := afalgblock.Entry.Spec()
			if err != nil {
				t.Fatal(err)
			}
			tc.edit(spec)
			h, err := kmitigation.Start(kmitigation.ModeDetect, func() (*ebpf.CollectionSpec, error) { return spec, nil })
			if h != nil {
				stop := h.Reader.Start(context.Background())
				_ = h.Detach()
				stop()
				h.Close()
			}
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("err = %v, want %q", err, tc.reason)
			}
		})
	}
}
