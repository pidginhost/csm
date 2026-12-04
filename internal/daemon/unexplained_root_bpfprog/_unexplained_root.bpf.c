// SPDX-License-Identifier: GPL-2.0-or-later
// CSM unexplained-root monitor. root_ok holds the threads that may hold
// root: a kernel path put each one there (an exec whose credentials the
// kernel computed, a permitted setuid call, a kernel helper, or a fork from
// one of those). A task that holds root without a slot is reported at its
// next fork, exec, credential change or exit. When the table is full, a
// thread denied a slot is noted in root_miss, and only its reports say so.
// Each such report retries the insert, so the note clears once there is room.
// A separate rule reports a kernel helper started from a file a user can
// change.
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
#define CSM_EXIT_DEAD    0x00000010
#define CSM_PF_USER_WORKER 0x00004000
#define CSM_PF_EXITING   0x00000004
#define CSM_PF_KTHREAD   0x00200000
#define CSM_PF_IO_WORKER 0x00000010
// CAP_SETUID is bit 7, in the low 32 bits of every kernel_cap_t layout.
#define CSM_CAP_SETUID   (1u << 7)
#define CSM_NO_ID 0xffffffffu
#define CSM_EEXIST 17
#define CSM_ANCESTOR_HOPS 8

// The event decoder in internal/daemon reads these values.
enum { HOOK_FORK = 1, HOOK_EXEC, HOOK_SETUID, HOOK_EXIT, HOOK_SEED, HOOK_HELPER, HOOK_COMMIT };
enum { R_NO_RECORD = 1, R_USER_MISMATCH = 2, R_HELPER_FILE = 4, R_TABLE_FULL = 8 };

// Layout is pinned by internal/daemon/unexplained_root_event.go (352 bytes).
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
    __u64 start_boot_ns; // thread-group leader, as in /proc/<tgid>/stat
};

struct root_slot {
    __u64 pid_tgid;
    // With no pid, a credential awaiting commit or abort. For a seeded
    // pid, the sequence confirmed by the iterator. Hook grants use zero.
    __u64 pending_setid;
};

// Preallocated: run-time allocation in kprobe and tracepoint programs warns
// on some kernels and is refused on PREEMPT_RT. Userspace sizes it at load.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_WRONLY); // The daemon never reads kernel addresses.
    __uint(max_entries, 32768);
    __type(key, __u64);   // task identity, stable across de_thread
    __type(value, struct root_slot);
} root_ok SEC(".maps");

// The threads whose root_ok insert failed while they were legitimately
// privileged, with the value they were denied. Preallocated and sized like
// root_ok.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_WRONLY);
    __uint(max_entries, 32768);
    __type(key, __u64);
    __type(value, struct root_slot);
} root_miss SEC(".maps");

enum { CTL_ARMED, CTL_FAILED, CTL_INIT, OK_CONFIRMED, OK_CLOSED, MISS_CONFIRMED, MISS_CLOSED, CTL_COUNT };
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, CTL_COUNT);
    __type(key, __u32);
    __type(value, __u64);
} root_ctl SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

// Force BTF emission of csm_root_event so bpf2go's -type flag finds it.
const struct csm_root_event *unused __attribute__((unused));

// A test load treats a tagged caller as unvouched and checks its exec file
// like a helper's. It also samples genuine helper starts for the kernel test.
// The production constant is empty.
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

// These are kernel uids. Container uid zero only matches if mapped to host zero.
static __always_inline bool root_id(const struct ids *i) {
    return !i->uid || !i->euid || !i->suid || !i->fsuid;
}

// set_user() switches the account record on every legal real-uid change.
static __always_inline bool user_mismatch(const struct cred *c, __u32 uid) {
    return bpf_core_field_exists(c->user) && BPF_CORE_READ(c, user, uid.val) != uid;
}

static __always_inline bool permitted_setuid(const struct cred *c) {
    __u32 lo = 0;
    bpf_core_read(&lo, sizeof(lo), &c->cap_permitted);
    return lo & CSM_CAP_SETUID;
}

static __always_inline bool setuid_cap(const struct cred *c) {
    return permitted_setuid(c) && BPF_CORE_READ(c, user_ns, level) == 0;
}

// The membership predicate.
static __always_inline bool privileged(const struct cred *c) {
    struct ids i;
    read_ids(c, &i);
    return root_id(&i) || setuid_cap(c);
}

// A credential snapshot can authorize a grant only when its account agrees.
static __always_inline bool grantable(const struct cred *c) {
    struct ids i;
    read_ids(c, &i);
    return (root_id(&i) || setuid_cap(c)) && !user_mismatch(c, i.uid);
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

static __always_inline __u64 pid_tgid(struct task_struct *t) {
    return ((__u64)BPF_CORE_READ(t, tgid) << 32) | (__u32)BPF_CORE_READ(t, pid);
}

static __always_inline void write_slot(struct task_struct *t, struct root_slot value) {
    __u64 key = (__u64)t;
    if (bpf_map_update_elem(&root_ok, &key, &value, BPF_ANY)) {
        ctl_inc(CTL_FAILED);
        // A full root_miss loses the note and t reports as Critical: it fails loud.
        bpf_map_update_elem(&root_miss, &key, &value, BPF_ANY);
    } else {
        bpf_map_delete_elem(&root_miss, &key);
    }
}

static __always_inline void record(struct task_struct *t, __u64 id) {
    write_slot(t, (struct root_slot){.pid_tgid = id});
}

static __always_inline struct root_slot slot_in(void *table, struct task_struct *t) {
    __u64 key = (__u64)t;
    struct root_slot *slot = bpf_map_lookup_elem(table, &key);
    return slot ? *slot : (struct root_slot){};
}

static __always_inline __u64 holder(void *table, struct task_struct *t, __u32 confirmed) {
    struct root_slot slot = slot_in(table, t);
    return slot.pid_tgid && (!slot.pending_setid || slot.pending_setid <= ctl(confirmed))
        ? slot.pid_tgid : 0;
}

static __always_inline bool has_slot(struct task_struct *t) {
    return holder(&root_ok, t, OK_CONFIRMED);
}

static __always_inline bool missed(struct task_struct *t) {
    return holder(&root_miss, t, MISS_CONFIRMED);
}

// forget ends t's time as a legitimately privileged thread.
static __always_inline void forget(struct task_struct *t) {
    __u64 key = (__u64)t;
    bpf_map_delete_elem(&root_ok, &key);
    bpf_map_delete_elem(&root_miss, &key);
}

// A seed may already hold the old credentials. If there is no room for
// the tombstone, close seed admission, then clear any insert that raced
// between the failed write and closure. Later inserts cannot be confirmed.
static __always_inline void seed_tombstone(void *table, __u64 key, __u32 closed) {
    struct root_slot empty = {};
    if (bpf_map_update_elem(table, &key, &empty, BPF_ANY)) {
        ctl_set(closed, 1);
        bpf_map_update_elem(table, &key, &empty, BPF_EXIST);
    }
}

static __always_inline void revoke(struct task_struct *t) {
    if (ctl(CTL_ARMED)) {
        forget(t);
    } else {
        seed_tombstone(&root_ok, (__u64)t, OK_CLOSED);
        seed_tombstone(&root_miss, (__u64)t, MISS_CLOSED);
    }
}

struct kernel_clone_args___worker {
    unsigned int user_worker:1;
};

// PF_USER_WORKER was PF_USED_ASYNC before the kernel added user_worker.
static __always_inline bool kernel_worker(struct task_struct *t) {
    __u32 flags = BPF_CORE_READ(t, flags);
    return flags & (CSM_PF_KTHREAD | CSM_PF_IO_WORKER) ||
           ((flags & CSM_PF_USER_WORKER) &&
            bpf_core_field_exists(((struct kernel_clone_args___worker *)0)->user_worker));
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

// A running privileged leader shares its address space with its threads.
// An exited leader can only explain a sibling's final exit.
static __always_inline bool vouched(struct task_struct *t, bool exiting) {
    if (forced(t)) {
        return false;
    }
    if (has_slot(t)) {
        return true;
    }
    struct task_struct *leader = BPF_CORE_READ(t, group_leader);
    if (!leader || leader == t || (!exiting && (BPF_CORE_READ(leader, flags) & CSM_PF_EXITING))) {
        return false;
    }
    __u64 id = pid_tgid(leader);
    return id && holder(&root_ok, leader, OK_CONFIRMED) == id;
}

// Older kernels called start_boottime real_start_time.
struct task_struct___old_start {
    __u64 real_start_time;
};

struct helper_file {
    struct file *file;
    __u32 owner;
    __u16 mode;
};

// emit describes t, which is not always current. helper holds the file evidence, or
// NULL to name t's executable.
static __always_inline void emit(struct task_struct *t, const struct cred *rc,
                                 const struct ids *a, __u32 sub_euid, __u8 hook,
                                 __u8 reason, const struct helper_file *helper) {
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
    struct file *named = helper ? helper->file : BPF_CORE_READ(t, mm, exe_file);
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
    if (helper) {
        e->file_uid  = helper->owner;
        e->file_mode = helper->mode;
    } else {
        e->file_uid  = CSM_NO_ID;
        e->file_mode = 0;
    }
    struct task_struct *leader = BPF_CORE_READ(t, group_leader);
    e->start_boot_ns = bpf_core_field_exists(leader->start_boottime)
        ? BPF_CORE_READ(leader, start_boottime)
        : BPF_CORE_READ((struct task_struct___old_start *)leader, real_start_time);
    e->hook   = hook;
    e->reason = reason;
    csm_ringbuf_submit(e);
}

enum root_state { CORRUPT = -3, MISSED, UNEXPLAINED, UNPRIVILEGED, VOUCHED };

// A missed insert explains a privileged thread only while its own grant
// remains valid. An inconsistent account invalidates that evidence.
static __always_inline enum root_state check(struct task_struct *t, const struct cred *rc, const struct cred *acting, __u8 hook) {
    if (kernel_worker(t)) {
        return VOUCHED;
    }
    struct ids a, s = {1, 1, 1, 1};
    read_ids(rc, &a);
    if (acting) {
        read_ids(acting, &s);
    }
    if (!root_id(&a) && !root_id(&s)) {
        return UNPRIVILEGED;
    }
    __u8 reason = 0;
    if (!vouched(t, hook == HOOK_EXIT)) {
        reason |= R_NO_RECORD;
        if (missed(t)) {
            reason |= R_TABLE_FULL;
        }
    }
    if (user_mismatch(rc, a.uid)) {
        reason |= R_USER_MISMATCH;
    }
    if (!reason) {
        return VOUCHED;
    }
    if (ctl(CTL_ARMED)) {
        emit(t, rc, &a, acting ? s.euid : a.euid, hook, reason, NULL);
    }
    if (reason & R_USER_MISMATCH) {
        revoke(t);
        return CORRUPT;
    }
    if (!(reason & R_TABLE_FULL)) {
        return UNEXPLAINED;
    }
    record(t, pid_tgid(t));
    return MISSED;
}

// After copy_process set the child's pid, before it first runs. The child's
// real_cred is a copy of the parent's acting cred.
SEC("raw_tp/sched_process_fork")
int BPF_PROG(csm_root_fork, struct task_struct *parent, struct task_struct *child) {
    if (kernel_worker(child)) {
        return 0;
    }
    const struct cred *cc = BPF_CORE_READ(child, real_cred);
    enum root_state st = check(parent, BPF_CORE_READ(parent, real_cred), cc, HOOK_FORK);
    // A missed parent was legitimately privileged. A rewritten uid is not.
    if (st != CORRUPT && grantable(cc) &&
        (!ctl(CTL_ARMED) || st == VOUCHED || st == MISSED ||
         (st == UNPRIVILEGED && (vouched(parent, false) || missed(parent))))) {
        record(child, pid_tgid(child));
    }
    return 0;
}

// Only the final credentials can authorize a set-id or file-capability
// exec. The task key still identifies its caller after de_thread.
SEC("kprobe/security_bprm_committing_creds")
int BPF_KPROBE(csm_root_exec, struct linux_binprm *bprm) {
    struct task_struct *t = (void *)bpf_get_current_task();
    if (!grantable(BPF_CORE_READ(bprm, cred))) {
        return 0;
    }
    const struct cred *rc = BPF_CORE_READ(t, real_cred), *acting = BPF_CORE_READ(t, cred);
    if (!ctl(CTL_ARMED) || has_slot(t) || (!privileged(rc) && (rc == acting || !privileged(acting)))) {
        record(t, pid_tgid(t));
    }
    return 0;
}

SEC("kprobe/security_task_fix_setuid")
int BPF_KPROBE(csm_root_setuid, struct cred *new, const struct cred *old) {
    struct task_struct *t = (void *)bpf_get_current_task();
    enum root_state st = check(t, BPF_CORE_READ(t, real_cred), old, HOOK_SETUID);
    // A child namespace can map host uid zero. Its own CAP_SETUID then
    // permits a switch to that uid even though it grants no host capability.
    // The syscall has resolved the target kuid, but an LSM can still deny it.
    if (st == UNPRIVILEGED && permitted_setuid(old) && BPF_CORE_READ(old, user_ns, level) != 0) {
        struct ids ids;
        read_ids(new, &ids);
        if (root_id(&ids) && !has_slot(t)) {
            write_slot(t, (struct root_slot){.pending_setid = (__u64)new});
        }
    }
    return 0;
}

// A pending write that found root_ok full waits in root_miss.
static __always_inline bool pending_setid(struct task_struct *t, struct cred *new) {
    struct root_slot slot = slot_in(&root_ok, t);
    if (!slot.pid_tgid && slot.pending_setid == (__u64)new) {
        return true;
    }
    slot = slot_in(&root_miss, t);
    return !slot.pid_tgid && slot.pending_setid == (__u64)new;
}

SEC("kprobe/abort_creds")
int BPF_KPROBE(csm_root_abort, struct cred *new) {
    struct task_struct *t = (void *)bpf_get_current_task();
    if (pending_setid(t, new)) {
        revoke(t);
    }
    return 0;
}

// The new cred has passed the kernel's fixups. Temporary override_creds
// references never pass this hook.
SEC("kprobe/commit_creds")
int BPF_KPROBE(csm_root_commit, struct cred *new) {
    struct task_struct *t = (void *)bpf_get_current_task();
    if (kernel_worker(t)) {
        return 0;
    }
    bool armed = ctl(CTL_ARMED), pending = pending_setid(t, new);
    if (!armed || pending) {
        if (grantable(new)) {
            record(t, pid_tgid(t));
        } else if (pending || privileged(BPF_CORE_READ(t, real_cred))) {
            revoke(t);
        }
    }
    if (armed && check(t, new, NULL, HOOK_COMMIT) == UNPRIVILEGED && !setuid_cap(new)) {
        forget(t);
    }
    return 0;
}

SEC("raw_tp/sched_process_exit")
int BPF_PROG(csm_root_exit, struct task_struct *p) {
    check(p, BPF_CORE_READ(p, real_cred), NULL, HOOK_EXIT);
    return 0;
}

// Keep slots through exit so siblings can finish in any order. The task
// address cannot identify another task until this callback has finished.
SEC("raw_tp/sched_process_free")
int BPF_PROG(csm_root_free, struct task_struct *p) {
    forget(p);
    return 0;
}

// Once per binfmt pass, so a #! script is seen before its interpreter.
// No PF_KTHREAD skip on current: a 4.18 or 5.14 helper child still has it.
SEC("kprobe/security_bprm_check")
int BPF_KPROBE(csm_root_helper, struct linux_binprm *bprm) {
    struct task_struct *t = (void *)bpf_get_current_task();
    const struct cred *rc = BPF_CORE_READ(t, real_cred);
    bool kernel_start = !BPF_CORE_READ(t, mm) && (BPF_CORE_READ(t, real_parent, flags) & CSM_PF_KTHREAD);
    if (!kernel_start) {
        // Both the executable and the thread identity still belong to the
        // caller here, including when a later binfmt or permission check fails.
        enum root_state st = check(t, rc, BPF_CORE_READ(t, cred), HOOK_EXEC);
        if (st == UNEXPLAINED && ctl(CTL_ARMED)) {
            forget(t);
        } else if (st >= UNPRIVILEGED && grantable(rc) && !has_slot(t) && (!ctl(CTL_ARMED) || vouched(t, false))) {
            // A non-leader may rely on the leader until de_thread kills it.
            record(t, pid_tgid(t));
        }
        if (!forced(t)) {
            return 0;
        }
    } else if (grantable(rc)) {
        record(t, pid_tgid(t));
    }

    struct file *f = BPF_CORE_READ(bprm, file);
    struct inode *inode = BPF_CORE_READ(f, f_inode);
    struct helper_file file = {.file = f};
    if (BPF_CORE_READ_INTO(&file.owner, inode, i_uid.val) || BPF_CORE_READ_INTO(&file.mode, inode, i_mode)) {
        return 0;
    }
    bool unsafe = file.owner != 0 || (file.mode & 0022);
    if (unsafe || (kernel_start && csm_test_comm[0])) {
        struct ids a;
        read_ids(rc, &a);
        emit(t, rc, &a, a.euid, HOOK_HELPER, unsafe ? R_HELPER_FILE : 0, &file);
    }
    return 0;
}

// Only the iterator advances the confirmed sequence. A revocation racing
// an insert either overwrites it, prevents it with a tombstone, or closes
// the table before the iterator can confirm it. Only a failed insert of a
// new key qualifies for overflow.
static __always_inline bool seed_overflowed(void *table, __u64 key, __u64 id, __u32 confirmed, __u32 closed) {
    if (ctl(closed)) {
        return false;
    }
    struct root_slot slot = {.pid_tgid = id, .pending_setid = ctl(confirmed) + 1};
    long err = bpf_map_update_elem(table, &key, &slot, BPF_NOEXIST);
    if (!err && !ctl(closed)) {
        ctl_set(confirmed, slot.pending_setid);
    }
    return err && err != -CSM_EEXIST;
}

// Run once before arming. Visits every task in the reader's PID namespace;
// hook writes made since attach win.
SEC("iter/task")
int csm_root_seed(struct bpf_iter__task *ctx) {
    struct task_struct *t = ctx->task;
    if (!t || ctl(CTL_ARMED)) {
        return 0;
    }
    __u64 id = pid_tgid(t);
    if ((__u32)id == 1) {
        // Only the initial PID namespace shows kernel pid 1.
        ctl_set(CTL_INIT, 1);
    }
    if (kernel_worker(t)) {
        return 0;
    }
    const struct cred *rc = BPF_CORE_READ(t, real_cred);
    struct ids a;
    read_ids(rc, &a);
    if (!root_id(&a) && !setuid_cap(rc)) {
        return 0;
    }
    if (user_mismatch(rc, a.uid)) {
        if (root_id(&a) && !(BPF_CORE_READ(t, exit_state) & CSM_EXIT_DEAD)) {
            emit(t, rc, &a, a.euid, HOOK_SEED, R_USER_MISMATCH, NULL);
        }
        return 0;
    }
    __u64 key = (__u64)t;
    if (seed_overflowed(&root_ok, key, id, OK_CONFIRMED, OK_CLOSED)) {
        ctl_inc(CTL_FAILED);
        seed_overflowed(&root_miss, key, id, MISS_CONFIRMED, MISS_CLOSED);
    }
    // The iterator holds a task reference and can outlive sched_process_free.
    if (BPF_CORE_READ(t, exit_state) & CSM_EXIT_DEAD) {
        forget(t);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
