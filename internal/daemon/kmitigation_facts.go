package daemon

import (
	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/kmitigation/catalog/afalgblock"
)

// mitigationHostFacts reads the kernel facts that decide which kernel
// mitigations apply to this host. Called once at startup.
func mitigationHostFacts() kmitigation.HostFacts {
	text, readable := checks.KernelConfigText()
	return kmitigation.HostFacts{
		KernelConfig:         text,
		KernelConfigReadable: readable,
		KernelCarePatchInfo:  checks.KernelCarePatchInfo(),
		Caps:                 bpf.Probe(),
	}
}

// recordAFAlgMitigation reports the AF_ALG entry as not loaded, with why.
func recordAFAlgMitigation(r kmitigation.Resolution) {
	kmitigation.Record(afalgblock.Entry, r, nil)
}
