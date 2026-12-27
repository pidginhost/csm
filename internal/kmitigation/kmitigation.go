// Package kmitigation runs per-CVE kernel mitigations: small BPF programs,
// each tied to one or more CVEs, that CSM loads on hosts where they apply.
// An entry either refuses the exploit's precondition in the kernel (block)
// or reports it (detect). Its mode is fixed when the program loads, so the
// kernel decides on its own and no userspace process sits in the decision
// path.
//
// An entry defaults to block only when it refuses something with no
// legitimate use and a kernel test proves the refusal on a real kernel.
// Otherwise it ships detect-first. It can move to block once a soak shows
// that nothing legitimate needs it.
package kmitigation

import "github.com/cilium/ebpf"

// Mode is how a loaded entry behaves, or off when it is not loaded.
type Mode string

const (
	ModeOff    Mode = "off"
	ModeDetect Mode = "detect"
	ModeBlock  Mode = "block"
)

// Kind is what an entry's program can do. A detect-kind program has no
// refusal path, so it never runs in block mode.
type Kind string

const (
	KindBlock  Kind = "block"
	KindDetect Kind = "detect"
)

// Configured is the operator's choice for one entry. Empty means auto.
type Configured string

const (
	ConfiguredAuto   Configured = "auto"
	ConfiguredDetect Configured = "detect"
	ConfiguredBlock  Configured = "block"
	ConfiguredOff    Configured = "off"
)

// Selector says which kernels an entry applies to.
type Selector struct {
	// KernelConfig maps a kernel config option to the values that make
	// the entry apply, such as "y" and "m".
	KernelConfig map[string][]string
}

// Needs lists the kernel BPF features an entry's program requires.
type Needs struct {
	LSMAttach bool
	Ringbuf   bool
}

// Entry describes one catalog mitigation. ID is a status and metric key and
// is never renamed once shipped.
type Entry struct {
	// Owner is the config key that governs an entry outside the catalog's
	// generic startup loop, or "" for an entry that loop runs.
	Owner       string
	ID          string
	CVEs        []string
	Summary     string
	Kind        Kind
	DefaultMode Mode
	Selector    Selector
	Needs       Needs
	// Spec loads the embedded program. It is nil without the BPF runtime.
	Spec func() (*ebpf.CollectionSpec, error)
}

// HostFacts are read once at startup and drive applicability.
type HostFacts struct {
	KernelConfig         string
	KernelConfigReadable bool
	// KernelCarePatchInfo is the output of kcarectl --patch-info, or ""
	// when KernelCare is absent or failed.
	KernelCarePatchInfo string
}

// Applicability says whether an entry applies to this host, and why not.
type Applicability struct {
	Applicable bool
	Reason     string
}

// Resolution is the mode an entry runs in, with the reason when it is off
// or was lowered from block to detect.
type Resolution struct {
	Mode   Mode
	Reason string
}
