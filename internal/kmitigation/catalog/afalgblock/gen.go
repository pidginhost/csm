// Package afalgblock is the CVE-2026-31431 ("Copy Fail") kernel mitigation
// entry: an LSM socket_create program that refuses AF_ALG sockets from
// non-root users, or reports them in detect mode.
//
// To regenerate (needs clang + libbpf-devel; the CI builder image carries
// both):
//
//	go generate ./internal/kmitigation/catalog/afalgblock/
package afalgblock

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64,arm64 -cflags "-I../../../daemon/bpf_headers" AFAlgBlock _af_alg_block.bpf.c -- -I/usr/include
