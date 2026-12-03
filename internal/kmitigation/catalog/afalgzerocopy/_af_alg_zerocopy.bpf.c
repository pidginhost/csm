// SPDX-License-Identifier: GPL-2.0-or-later
// CSM CVE-2026-31431 ("Copy Fail") zero-copy mitigation. The bug needs
// foreign pages aliased into an AF_ALG socket by a zero-copy write: splice,
// sendfile or io_uring splice. Every one of those passes rw_verify_area(),
// which calls the file_permission LSM hook with MAY_WRITE on the socket, on
// every kernel from 4.18 on. send() and sendmsg() copy and never pass this
// hook, so the normal AF_ALG API keeps working. In block mode a plain write()
// into an AF_ALG socket is refused too; libkcapi falls back to send() on
// EPERM.
//
// Host uid 0 is exempt, as in the AF_ALG socket block: Copy Fail is a local
// privilege escalation, so root gains nothing from it.
//
// This hook runs on every read and write on the host: the cheap checks come
// first.

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "csm_ringbuf.h"
// The verifier refuses bpf_d_path in file_permission.
#define CSM_KMIT_NO_D_PATH
#include "csm_kmitigation.h"

#define AF_ALG    38
#define EPERM     1
#define MAY_WRITE 0x2
#define S_IFMT    00170000
#define S_IFSOCK  0140000

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 16); // 64 KiB; zero-copy AF_ALG use is rare
} events SEC(".maps");

SEC("lsm/file_permission")
int BPF_PROG(csm_af_alg_zerocopy, struct file *file, int mask, int ret) {
    if (ret != 0) {
        return ret;
    }
    if (!(mask & MAY_WRITE)) {
        return 0;
    }
    umode_t mode = BPF_CORE_READ(file, f_inode, i_mode);
    if ((mode & S_IFMT) != S_IFSOCK) {
        return 0;
    }
    // A socket file's private_data is its struct socket.
    struct socket *sock = (struct socket *)BPF_CORE_READ(file, private_data);
    if (!sock) {
        return 0;
    }
    if (BPF_CORE_READ(sock, sk, __sk_common.skc_family) != AF_ALG) {
        return 0;
    }
    if ((__u32)(bpf_get_current_uid_gid() & 0xffffffff) == 0) {
        return 0;
    }
    return csm_kmit_verdict(&events, -EPERM);
}

char LICENSE[] SEC("license") = "GPL";
