//go:build !(linux && bpf)

package kmitigation

// Built reports whether this binary carries the BPF runtime.
const Built = false
