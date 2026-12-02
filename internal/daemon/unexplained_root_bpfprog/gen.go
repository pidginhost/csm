// Package unexplained_root_bpfprog hosts the BPF C source for the
// unexplained-root monitor and the generated Go bindings produced by bpf2go.
//
// To regenerate (needs clang + libbpf-devel; the CI builder image carries
// both):
//
//	go generate ./internal/daemon/unexplained_root_bpfprog/
package unexplained_root_bpfprog

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64,arm64 -type csm_root_event -cflags "-I../bpf_headers" UnexplainedRoot _unexplained_root.bpf.c -- -I/usr/include
