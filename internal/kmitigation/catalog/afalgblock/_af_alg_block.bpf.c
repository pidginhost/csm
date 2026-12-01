// SPDX-License-Identifier: GPL-2.0-or-later
// CSM AF_ALG (CVE-2026-31431, "Copy Fail") kernel mitigation. The LSM
// socket_create hook fires before the kernel allocates the AF_ALG socket
// struct; refusing here keeps the vulnerable code path from running. In
// detect mode the socket is allowed and reported.
//
// The userspace owner (internal/daemon/af_alg_bpf.go) turns events into
// findings and runs reactToAFAlgEvent, the same reaction the audit-log
// fallback uses.

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "csm_ringbuf.h"
#include "csm_kmitigation.h"

#define AF_ALG 38
#define EPERM  1

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 16); // 64 KiB; AF_ALG attempts are rare
} events SEC(".maps");

SEC("lsm/socket_create")
int BPF_PROG(csm_block_af_alg, int family, int type, int protocol, int kern, int ret) {
    if (ret != 0) {
        return ret;
    }
    if (family != AF_ALG) {
        return 0;
    }
    if ((__u32)(bpf_get_current_uid_gid() & 0xffffffff) == 0) {
        return 0; // root keeps kcrypto access; userspace policy hardens
    }
    return csm_kmit_verdict(&events, -EPERM);
}

char LICENSE[] SEC("license") = "GPL";
