//go:build linux && bpf

package kmitigation_test

import (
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
