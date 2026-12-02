/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Shared pieces of a kernel mitigation catalog entry. Include after
 * <vmlinux.h>, the libbpf headers and csm_ringbuf.h.
 *
 * Define CSM_KMIT_NO_D_PATH before including this header in a program on a
 * hook where the verifier refuses bpf_d_path (file_permission is one); its
 * events then carry the executable's file name without its directory.
 *
 * The loader sets csm_kmit_mode before the program loads, so the kernel
 * decides refuse-or-allow on its own. Zero (never set) behaves as detect:
 * a loader that forgets the mode can never turn refusal on.
 */
#ifndef CSM_KMITIGATION_H
#define CSM_KMITIGATION_H

#define CSM_KMIT_DETECT   1
#define CSM_KMIT_BLOCK    2

#define CSM_KMIT_OBSERVED 1
#define CSM_KMIT_REFUSED  2

/* Layout is pinned by internal/kmitigation/event.go (EventSize 304). */
struct csm_kmit_event {
    __u32 verdict;
    __u32 uid;
    __u32 pid;
    __u32 ppid;
    __u8  comm[16];
    __u8  parent_comm[16];
    __u8  exe[256];
};

volatile const __u32 csm_kmit_mode = 0;

/* Emits one event describing the current task on ring, then returns err in
 * block mode and 0 otherwise. A full ring loses the event (counted in
 * queue_stats) but never changes the verdict. */
static __always_inline int csm_kmit_verdict(void *ring, int err) {
    int block = csm_kmit_mode == CSM_KMIT_BLOCK;
    struct csm_kmit_event *e = csm_ringbuf_reserve(ring, sizeof(*e));
    if (e) {
        e->verdict = block ? CSM_KMIT_REFUSED : CSM_KMIT_OBSERVED;
        e->uid = (__u32)(bpf_get_current_uid_gid() & 0xffffffff);
        e->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);

        struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
        e->ppid = BPF_CORE_READ(task, real_parent, tgid);

        bpf_get_current_comm(&e->comm, sizeof(e->comm));

        struct task_struct *parent = BPF_CORE_READ(task, real_parent);
        if (parent) {
            bpf_probe_read_kernel_str(&e->parent_comm, sizeof(e->parent_comm),
                                       BPF_CORE_READ(parent, comm));
        } else {
            __builtin_memset(e->parent_comm, 0, sizeof(e->parent_comm));
        }

#ifdef CSM_KMIT_NO_D_PATH
        /* Unlike comm, which a task may set to anything, the dentry name is
         * the file the task was executed from. */
        const unsigned char *name = BPF_CORE_READ(task, mm, exe_file, f_path.dentry, d_name.name);
        if (!name || bpf_probe_read_kernel_str(e->exe, sizeof(e->exe), name) < 0) {
            __builtin_memset(e->exe, 0, sizeof(e->exe));
        }
#else
        /* bpf_d_path() requires a PTR_TRUSTED struct path *. Chasing the
         * pointer with BPF_CORE_READ yields a scalar (probe-read return
         * value), which fails the verifier on kernel >=6.12 with
         *   R1 type=scalar expected=ptr_, trusted_ptr_, rcu_ptr_
         * Direct field access on the trusted task_struct from
         * bpf_get_current_task_btf() propagates the trusted tag. */
        struct mm_struct *mm = task->mm;
        struct file *exe_file = mm ? mm->exe_file : 0;
        /* A failed lookup can leave a partial path in the destination. */
        if (!exe_file || bpf_d_path(&exe_file->f_path, (char *)e->exe,
                                    sizeof(e->exe)) < 0) {
            __builtin_memset(e->exe, 0, sizeof(e->exe));
        }
#endif

        csm_ringbuf_submit(e);
    }
    return block ? err : 0;
}

#endif
