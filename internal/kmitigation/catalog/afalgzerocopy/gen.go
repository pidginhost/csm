// Package afalgzerocopy is the CVE-2026-31431 ("Copy Fail") zero-copy
// kernel mitigation entry: an LSM file_permission program that refuses, or
// in detect mode reports, write-intent operations on AF_ALG sockets from
// non-root users. Splice, sendfile and io_uring splice into the socket all
// pass it.
//
// To regenerate (needs clang + libbpf-devel; the CI builder image carries
// both):
//
//	go generate ./internal/kmitigation/catalog/afalgzerocopy/
package afalgzerocopy

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64,arm64 -cflags "-I../../../daemon/bpf_headers" AFAlgZerocopy _af_alg_zerocopy.bpf.c -- -I/usr/include
