// SPDX-License-Identifier: GPL-2.0-or-later
// CSM unexplained-root monitor. root_ok holds the threads that may hold
// root: a kernel path put each one there (an exec whose credentials the
// kernel computed, a permitted setuid call, a kernel helper, or a fork from
// one of those). A task that holds root without a slot is reported at its
// next fork, exec, setuid call or exit. A separate rule reports a kernel
// helper started from a file a user can change.
//
// Kprobes, raw tracepoints and a task iterator only: the same programs load
// on every supported kernel, need no bpf in the LSM list, and never change
// a kernel decision. Every program returns 0.

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "../bpf_headers/csm_ringbuf.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
// Kprobes cannot call bpf_d_path; events carry the file name only.
#define CSM_KMIT_NO_D_PATH
#include "csm_kmitigation.h"

#if defined(__TARGET_ARCH_arm64)
// vmlinux.h comes from an x86 kernel. arm64 kprobes read their arguments
// from this UAPI register set, which only arm64 headers define.
struct user_pt_regs {
    __u64 regs[31];
    __u64 sp;
    __u64 pc;
    __u64 pstate;
};
#endif

// Flag values are #defines, absent from BTF. 0x10 was PF_VCPU before 5.12,
// set only while a vCPU runs guest code, never at these hooks.
#define CSM_PF_KTHREAD   0x00200000
#define CSM_PF_IO_WORKER 0x00000010
// CAP_SETUID is bit 7, in the low 32 bits of every kernel_cap_t layout.
#define CSM_CAP_SETUID   (1u << 7)
#define CSM_SECBIT_NO_SETUID_FIXUP (1u << 2)
#define CSM_SECBIT_KEEP_CAPS       (1u << 4)
// LSM_SETID_*; FS (8) never clears the permitted set.
#define CSM_SETID_ID  1
#define CSM_SETID_RE  2
#define CSM_SETID_RES 4
#define CSM_NO_ID 0xffffffffu
#define CSM_EEXIST 17
#define CSM_ANCESTOR_HOPS 8

// The event decoder in internal/daemon reads these values.
enum { HOOK_FORK = 1, HOOK_EXEC, HOOK_SETUID, HOOK_EXIT, HOOK_SEED, HOOK_HELPER };
enum { R_NO_RECORD = 1, R_USER_MISMATCH = 2, R_HELPER_FILE = 4, R_TABLE_FULL = 8 };

// Layout is pinned by internal/daemon/unexplained_root_event.go (344 bytes).
struct csm_root_event {
    struct csm_kmit_event k; // uid is the real uid, pid the tgid
    __u32 tid;
    __u32 uid, euid, suid, fsuid; // real_cred
    __u32 sub_euid;               // acting cred at fork, exec and setuid; else euid
    __u32 user_uid;               // real_cred->user->uid, CSM_NO_ID without the field
    __u32 anc_uid;                // first nonzero real uid among the ancestors
    __u32 file_uid;               // helper file owner, CSM_NO_ID otherwise
    __u16 file_mode;              // helper file mode, 0 otherwise
    __u8  hook;
    __u8  reason;
};

// Preallocated: run-time allocation in kprobe and tracepoint programs warns
// on some kernels and is refused on PREEMPT_RT. Userspace sizes it at load.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);   // tid
    __type(value, __u32); // tgid
} root_ok SEC(".maps");

// 0 armed, 1 failed inserts, 2 the seed saw kernel pid 1.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u64);
} root_ctl SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

// Force BTF emission of csm_root_event so bpf2go's -type flag finds it.
const struct csm_root_event *unused __attribute__((unused));

// Kernel tests set a comm here so the tagged task is never vouched. All
// zero in production, which lets the verifier drop the comparison.
volatile const char csm_test_comm[16] __attribute__((aligned(8))) = {};

struct ids {
    __u32 uid, euid, suid, fsuid;
};

// Scalars behind a const cred go through BPF_CORE_READ_INTO: BPF_CORE_READ
// would declare an uninitialized const temporary.
static __always_inline void read_ids(const struct cred *c, struct ids *o) {
    BPF_CORE_READ_INTO(&o->uid, c, uid.val);
    BPF_CORE_READ_INTO(&o->euid, c, euid.val);
    BPF_CORE_READ_INTO(&o->suid, c, suid.val);
    BPF_CORE_READ_INTO(&o->fsuid, c, fsuid.val);
}

// Root inside a user namespace has a nonzero kuid, so it never matches.
static __always_inline bool root_id(const struct ids *i) {
    return !i->uid || !i->euid || !i->suid || !i->fsuid;
}

static __always_inline bool setuid_cap(const struct cred *c) {
    if (BPF_CORE_READ(c, user_ns, level) != 0) {
        return false;
    }
    __u32 lo = 0;
    bpf_core_read(&lo, sizeof(lo), &c->cap_permitted);
    return lo & CSM_CAP_SETUID;
}

// The membership predicate. cleared means the capability module is about to
// empty the permitted set.
static __always_inline bool privileged(const struct cred *c, bool cleared) {
    struct ids i;
    read_ids(c, &i);
    return root_id(&i) || (!cleared && setuid_cap(c));
}

static __always_inline __u64 ctl(__u32 idx) {
    __u64 *v = bpf_map_lookup_elem(&root_ctl, &idx);
    return v ? *v : 0;
}

static __always_inline void ctl_set(__u32 idx, __u64 val) {
    __u64 *v = bpf_map_lookup_elem(&root_ctl, &idx);
    if (v) {
        *v = val;
    }
}

static __always_inline void ctl_inc(__u32 idx) {
    __u64 *v = bpf_map_lookup_elem(&root_ctl, &idx);
    if (v) {
        __sync_fetch_and_add(v, 1);
    }
}

// A failed insert is counted: later reports carry R_TABLE_FULL.
static __always_inline void vouch(__u32 tid, __u32 tgid) {
    if (bpf_map_update_elem(&root_ok, &tid, &tgid, BPF_ANY)) {
        ctl_inc(1);
    }
}

static __always_inline bool forced(struct task_struct *t) {
    if (!csm_test_comm[0]) {
        return false;
    }
    const volatile __u64 *want = (const volatile __u64 *)csm_test_comm;
    __u64 comm[2] = {};
    BPF_CORE_READ_INTO(&comm, t, comm);
    return comm[0] == want[0] && comm[1] == want[1];
}

// A thread without its own slot falls back to its leader's: it shares the
// leader's address space. A child of a kernel thread is a kernel helper.
static __always_inline bool vouched(struct task_struct *t) {
    if (forced(t)) {
        return false;
    }
    __u32 tid = BPF_CORE_READ(t, pid), tgid = BPF_CORE_READ(t, tgid);
    __u32 *v = bpf_map_lookup_elem(&root_ok, &tid);
    if (v && *v == tgid) {
        return true;
    }
    if (tid != tgid) {
        v = bpf_map_lookup_elem(&root_ok, &tgid);
        if (v && *v == tgid) {
            return true;
        }
    }
    return BPF_CORE_READ(t, real_parent, flags) & CSM_PF_KTHREAD;
}

// emit describes t, which is not always current. f is the helper file, or
// NULL to name t's executable.
static __always_inline void emit(struct task_struct *t, const struct cred *rc,
                                 const struct ids *a, __u32 sub_euid, __u8 hook,
                                 __u8 reason, struct file *f) {
    struct csm_root_event *e = csm_ringbuf_reserve(&events, sizeof(*e));
    if (!e) {
        return;
    }
    struct task_struct *parent = BPF_CORE_READ(t, real_parent);
    e->k.verdict = CSM_KMIT_OBSERVED;
    e->k.uid     = a->uid;
    e->k.pid     = BPF_CORE_READ(t, tgid);
    e->k.ppid    = BPF_CORE_READ(parent, tgid);
    BPF_CORE_READ_STR_INTO(&e->k.comm, t, comm);
    BPF_CORE_READ_STR_INTO(&e->k.parent_comm, parent, comm);
    // The dentry name, not a path: kprobes cannot call bpf_d_path. A task
    // past exit_mm has no executable and gets an empty name.
    struct file *named = f ? f : BPF_CORE_READ(t, mm, exe_file);
    const unsigned char *name = BPF_CORE_READ(named, f_path.dentry, d_name.name);
    if (!name || bpf_probe_read_kernel_str(e->k.exe, sizeof(e->k.exe), name) < 0) {
        e->k.exe[0] = 0;
    }

    __u32 anc = CSM_NO_ID;
    struct task_struct *p = parent;
#pragma unroll
    for (int i = 0; i < CSM_ANCESTOR_HOPS; i++) {
        if (BPF_CORE_READ(p, pid) <= 1) {
            break;
        }
        __u32 u = 0;
        BPF_CORE_READ_INTO(&u, p, real_cred, uid.val);
        if (u) {
            anc = u;
            break;
        }
        p = BPF_CORE_READ(p, real_parent);
    }

    e->tid      = BPF_CORE_READ(t, pid);
    e->uid      = a->uid;
    e->euid     = a->euid;
    e->suid     = a->suid;
    e->fsuid    = a->fsuid;
    e->sub_euid = sub_euid;
    e->user_uid = bpf_core_field_exists(rc->user) ? BPF_CORE_READ(rc, user, uid.val) : CSM_NO_ID;
    e->anc_uid  = anc;
    if (f) {
        e->file_uid  = BPF_CORE_READ(f, f_inode, i_uid.val);
        e->file_mode = BPF_CORE_READ(f, f_inode, i_mode);
    } else {
        e->file_uid  = CSM_NO_ID;
        e->file_mode = 0;
    }
    e->hook   = hook;
    e->reason = reason;
    csm_ringbuf_submit(e);
}

// check reports t when its real or acting cred holds a root id that no
// kernel path explains. Returns 1 for root and vouched (or a kernel
// worker), 0 for no root id, -1 for root not explained. Unprivileged tasks
// cost no map lookup.
static __always_inline int check(struct task_struct *t, const struct cred *acting, __u8 hook) {
    if (BPF_CORE_READ(t, flags) & (CSM_PF_KTHREAD | CSM_PF_IO_WORKER)) {
        return 1;
    }
    const struct cred *rc = BPF_CORE_READ(t, real_cred);
    struct ids a, s = {1, 1, 1, 1};
    read_ids(rc, &a);
    if (acting) {
        read_ids(acting, &s);
    }
    if (!root_id(&a) && !root_id(&s)) {
        return 0;
    }
    __u8 reason = 0;
    if (!vouched(t)) {
        reason |= R_NO_RECORD;
    }
    // set_user() switches the account record on every legal real-uid change.
    if (bpf_core_field_exists(rc->user) && BPF_CORE_READ(rc, user, uid.val) != a.uid) {
        reason |= R_USER_MISMATCH;
    }
    if (!reason) {
        return 1;
    }
    if (ctl(0)) {
        emit(t, rc, &a, acting ? s.euid : a.euid, hook,
             reason | (ctl(1) ? R_TABLE_FULL : 0), NULL);
    }
    return -1;
}

// After copy_process set the child's pid, before it first runs. The child's
// real_cred is a copy of the parent's acting cred.
SEC("raw_tp/sched_process_fork")
int BPF_PROG(csm_root_fork, struct task_struct *parent, struct task_struct *child) {
    __u32 tid = BPF_CORE_READ(child, pid), tgid = BPF_CORE_READ(child, tgid);
    if (BPF_CORE_READ(parent, flags) & CSM_PF_KTHREAD) {
        // Kernel helper children are vouched by their real_parent.
        bpf_map_delete_elem(&root_ok, &tid);
        return 0;
    }
    const struct cred *cc = BPF_CORE_READ(child, real_cred);
    int st = check(parent, cc, HOOK_FORK);
    if (privileged(cc, false) && (!ctl(0) || st == 1 || (st == 0 && vouched(parent)))) {
        vouch(tid, tgid);
    } else {
        // Also clears a stale slot left for a reused tid.
        bpf_map_delete_elem(&root_ok, &tid);
    }
    return 0;
}

// Past the point of no return and de_thread. real_cred and cred are still
// the old creds; bprm->cred holds the ones the kernel computed.
SEC("kprobe/security_bprm_committing_creds")
int BPF_KPROBE(csm_root_exec, struct linux_binprm *bprm) {
    struct task_struct *t = (void *)bpf_get_current_task();
    int st = check(t, BPF_CORE_READ(t, cred), HOOK_EXEC);
    __u32 tid = BPF_CORE_READ(t, pid), tgid = BPF_CORE_READ(t, tgid);
    // An escalated task keeps no slot across exec, so an exec cannot
    // launder a capability an exploit gave it.
    bool clean = !ctl(0) || st == 1 ||
                 (st == 0 && (!privileged(BPF_CORE_READ(t, real_cred), false) || vouched(t)));
    if (clean && privileged(BPF_CORE_READ(bprm, cred), false)) {
        vouch(tid, tgid);
    } else {
        bpf_map_delete_elem(&root_ok, &tid);
    }
    return 0;
}

// setuid, setreuid, setresuid and setfsuid, native and compat, before
// commit_creds. The capability module's fixup runs after this probe, so
// its effect on the permitted set is emulated here.
SEC("kprobe/security_task_fix_setuid")
int BPF_KPROBE(csm_root_setuid, struct cred *new, const struct cred *old, int flags) {
    struct task_struct *t = (void *)bpf_get_current_task();
    // Catches an escalated task that switches to a user to hide.
    check(t, old, HOOK_SETUID);
    bool cleared = false;
    if (flags & (CSM_SETID_ID | CSM_SETID_RE | CSM_SETID_RES)) {
        // cap_emulate_setxuid: leaving every root id empties the permitted
        // set unless securebits keep it.
        struct ids o, n;
        read_ids(old, &o);
        read_ids(new, &n);
        bool was = !o.uid || !o.euid || !o.suid;
        bool is  = !n.uid || !n.euid || !n.suid;
        __u32 sb = 0;
        BPF_CORE_READ_INTO(&sb, old, securebits);
        cleared = was && !is && !(sb & (CSM_SECBIT_NO_SETUID_FIXUP | CSM_SECBIT_KEEP_CAPS));
    }
    __u32 tid = BPF_CORE_READ(t, pid), tgid = BPF_CORE_READ(t, tgid);
    if (!privileged(new, cleared)) {
        bpf_map_delete_elem(&root_ok, &tid);
    } else if (!ctl(0)) {
        // Once armed, a setuid call never adds a slot.
        vouch(tid, tgid);
    }
    return 0;
}

// In do_exit; creds are still valid. A thread's slot goes now. A leader's
// stays until the kernel frees the leader: its threads fall back to it, and
// the threads of an exiting group pass this hook in any order, the leader
// included.
SEC("raw_tp/sched_process_exit")
int BPF_PROG(csm_root_exit, struct task_struct *p) {
    if (BPF_CORE_READ(p, flags) & (CSM_PF_KTHREAD | CSM_PF_IO_WORKER)) {
        return 0;
    }
    check(p, NULL, HOOK_EXIT);
    __u32 tid = BPF_CORE_READ(p, pid), tgid = BPF_CORE_READ(p, tgid);
    if (tid != tgid) {
        bpf_map_delete_elem(&root_ok, &tid);
    }
    return 0;
}

// One RCU grace period after a reaped task's release, so every thread of a
// leader has exited. Pids are allocated cyclically, so the number is not
// reused that soon. de_thread releases the old leader as a thread of the
// task that ran exec, which keeps the slot.
SEC("raw_tp/sched_process_free")
int BPF_PROG(csm_root_free, struct task_struct *p) {
    if (BPF_CORE_READ(p, group_leader) != p) {
        return 0;
    }
    __u32 tid = BPF_CORE_READ(p, pid);
    bpf_map_delete_elem(&root_ok, &tid);
    return 0;
}

// Once per binfmt pass, so a #! script is seen before its interpreter.
// No PF_KTHREAD skip on current: a 4.18 or 5.14 helper child still has it.
SEC("kprobe/security_bprm_check")
int BPF_KPROBE(csm_root_helper, struct linux_binprm *bprm) {
    struct task_struct *t = (void *)bpf_get_current_task();
    if (!(BPF_CORE_READ(t, real_parent, flags) & CSM_PF_KTHREAD)) {
        return 0;
    }
    struct file *f = BPF_CORE_READ(bprm, file);
    __u32 owner = BPF_CORE_READ(f, f_inode, i_uid.val);
    __u16 mode = BPF_CORE_READ(f, f_inode, i_mode);
    if (owner != 0 || (mode & 0022)) {
        const struct cred *rc = BPF_CORE_READ(t, real_cred);
        struct ids a;
        read_ids(rc, &a);
        emit(t, rc, &a, a.euid, HOOK_HELPER, R_HELPER_FILE, f);
    }
    return 0;
}

// Run once before arming. Visits every task in the reader's PID namespace;
// hook writes made since attach win.
SEC("iter/task")
int csm_root_seed(struct bpf_iter__task *ctx) {
    struct task_struct *t = ctx->task;
    if (!t) {
        return 0;
    }
    __u32 tid = BPF_CORE_READ(t, pid), tgid = BPF_CORE_READ(t, tgid);
    if (tid == 1) {
        // Only the initial PID namespace shows kernel pid 1.
        ctl_set(2, 1);
    }
    if (BPF_CORE_READ(t, flags) & (CSM_PF_KTHREAD | CSM_PF_IO_WORKER)) {
        return 0;
    }
    const struct cred *rc = BPF_CORE_READ(t, real_cred);
    if (!privileged(rc, false)) {
        return 0;
    }
    long err = bpf_map_update_elem(&root_ok, &tid, &tgid, BPF_NOEXIST);
    if (err && err != -CSM_EEXIST) {
        ctl_inc(1);
    }
    // The only view of a uid written in place before CSM started.
    struct ids a;
    read_ids(rc, &a);
    if (root_id(&a) && bpf_core_field_exists(rc->user) && BPF_CORE_READ(rc, user, uid.val) != a.uid) {
        emit(t, rc, &a, a.euid, HOOK_SEED, R_USER_MISMATCH, NULL);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
