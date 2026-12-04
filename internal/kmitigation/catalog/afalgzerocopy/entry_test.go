package afalgzerocopy

import (
	"reflect"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/pidginhost/csm/internal/kmitigation"
)

func TestEntryDescriptor(t *testing.T) {
	want := kmitigation.Entry{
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
	entry := Entry
	if (entry.Spec != nil) != kmitigation.Built {
		t.Fatal("catalog loader availability disagrees with build")
	}
	entry.Spec = nil
	if !reflect.DeepEqual(entry, want) {
		t.Fatalf("Entry = %+v, want %+v", entry, want)
	}
}

func TestEntrySpecShape(t *testing.T) {
	spec, err := LoadAFAlgZerocopy()
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Programs) != 1 {
		t.Fatalf("programs = %d, want 1", len(spec.Programs))
	}
	prog := spec.Programs["csm_af_alg_zerocopy"]
	if prog == nil || prog.Type != ebpf.LSM || prog.AttachType != ebpf.AttachLSMMac || prog.AttachTo != "file_permission" {
		t.Fatalf("program = %+v, want LSM file_permission", prog)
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
