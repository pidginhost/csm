//go:build linux && bpf

package afalgblock

func init() { Entry.Spec = LoadAFAlgBlock }
