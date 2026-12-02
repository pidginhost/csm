package afalgblock

import (
	"reflect"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/pidginhost/csm/internal/kmitigation"
)

func TestEntryDescriptor(t *testing.T) {
	want := kmitigation.Entry{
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
	entry := Entry
	if (entry.Spec != nil) != kmitigation.Built {
		t.Fatal("catalog loader availability disagrees with build")
	}
	if entry.Spec != nil {
		spec, err := entry.Spec()
		if err != nil || spec.Programs["csm_block_af_alg"] == nil {
			t.Fatalf("descriptor loaded the wrong program: %v", err)
		}
	}
	entry.Spec = nil
	if !reflect.DeepEqual(entry, want) {
		t.Fatalf("Entry = %+v, want %+v", Entry, want)
	}
}

func TestEntrySpecShape(t *testing.T) {
	spec, err := LoadAFAlgBlock()
	if err != nil {
		t.Fatal(err)
	}
	prog := spec.Programs["csm_block_af_alg"]
	if prog == nil || prog.Type != ebpf.LSM || prog.AttachTo != "socket_create" {
		t.Fatalf("program csm_block_af_alg = %+v, want LSM socket_create", prog)
	}
	if len(spec.Programs) != 1 {
		t.Fatalf("programs = %d, want 1", len(spec.Programs))
	}
	if m := spec.Maps["events"]; m == nil || m.Type != ebpf.RingBuf {
		t.Fatalf("events map = %+v, want ring buffer", m)
	}
	if spec.Maps["queue_stats"] == nil {
		t.Fatal("queue_stats map missing")
	}
	mode := spec.Variables["csm_kmit_mode"]
	if mode == nil || mode.Size() != 4 || !mode.Constant() {
		t.Fatalf("csm_kmit_mode = %+v, want a 4-byte load-time constant", mode)
	}
	var initial uint32
	if err := mode.Get(&initial); err != nil || initial != 0 {
		t.Fatalf("unconfigured mode = %d, err=%v, want zero", initial, err)
	}
}
