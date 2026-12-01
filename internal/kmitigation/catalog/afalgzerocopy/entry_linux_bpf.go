//go:build linux && bpf

package afalgzerocopy

func init() { Entry.Spec = LoadAFAlgZerocopy }
