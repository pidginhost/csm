// SPDX-License-Identifier: GPL-2.0-or-later
// CSM sensitive-file write monitor. lsm/file_permission hook fires on every
// permission check; we filter for MAY_WRITE and look up (dev, ino) in the
// watched map populated by userspace at startup. Most tools write a new file
// and rename it over the old one, which is no write to a watched inode, so
// lsm/inode_rename reports that. Detection-only: returns the original ret
// value on every path.

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "../bpf_headers/csm_ringbuf.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define MAY_WRITE 0x2

#define S_IFMT  00170000
#define S_IFREG 0100000

struct fileid {
    __u64 dev;
    __u64 ino;
};

struct watched_file {
    __u64 dir;   // inode of the file's directory
    __u64 owner; // user whose own crontab this is, 0 for any other file
};

// Reaches past a tool and the shells around it to the process that waits for
// them. Userspace reads the rest of the chain from /proc.
#define SENSITIVE_ANCESTORS 4

struct ancestor {
    __u64 start_boot_ns; // thread-group leader, as in /proc/<pid>/stat
    __u32 pid;
    __u32 root; // real and effective user are root, 0 if not known
};

struct sensitive_event {
    __u32 uid;
    __u32 pid;
    __u32 mask;
    __u32 root; // of the process behind a rename, as in struct ancestor
    __u64 dev;
    __u64 ino;
    __u64 replaced; // inode a rename put ino in place of, 0 for a write
    __u64 start_boot_ns; // of the process behind a rename, as in struct ancestor
    struct ancestor ancestors[SENSITIVE_ANCESTORS]; // of a rename, parent first
    __u8  comm[16];
    struct watched_file watch; // of the inode written or replaced
};

// watched is a hash keyed by (dev, ino). Userspace populates this at startup
// and refreshes on a timer. A rename over a watched file adds the new inode at
// once, unless users replace their own crontab.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct fileid);
    __type(value, struct watched_file);
    __uint(max_entries, 4096);
} watched SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18); // 256 KiB
} events SEC(".maps");

// Force BTF emission of sensitive_event so bpf2go's -type flag finds it.
const struct sensitive_event *unused __attribute__((unused));

// Older kernels called start_boottime real_start_time.
struct task_struct___old_start {
    __u64 real_start_time;
};

static __always_inline __u64 start_boot_ns(struct task_struct *task) {
    return bpf_core_field_exists(task->start_boottime)
        ? BPF_CORE_READ(task, start_boottime)
        : BPF_CORE_READ((struct task_struct___old_start *)task, real_start_time);
}

static __always_inline __u32 is_root(struct task_struct *task) {
    const struct cred *cred = BPF_CORE_READ(task, real_cred);
    __u32 uid, euid;
    // A failed read leaves 0, which must not pass for root.
    return !bpf_core_read(&uid, sizeof(uid), &cred->uid.val) &&
           !bpf_core_read(&euid, sizeof(euid), &cred->euid.val) &&
           uid == 0 && euid == 0;
}

// A tool that renames a file into place is often gone before userspace looks.
static __always_inline void record_processes(struct sensitive_event *e) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->root = is_root(task);
    task = BPF_CORE_READ(task, group_leader);
    e->start_boot_ns = start_boot_ns(task);
#pragma unroll
    for (int i = 0; i < SENSITIVE_ANCESTORS; i++) {
        struct ancestor *a = &e->ancestors[i];
        task = BPF_CORE_READ(task, real_parent, group_leader);
        __u32 pid = BPF_CORE_READ(task, tgid);
        if (pid <= 1) {
            break;
        }
        a->pid = pid;
        a->start_boot_ns = start_boot_ns(task);
        a->root = is_root(task);
    }
}

// report returns whether the event reached the ring.
static __always_inline int report(struct fileid *key, __u32 mask, __u64 replaced,
                                  struct watched_file *watch) {
    struct sensitive_event *e = csm_ringbuf_reserve(&events, sizeof(*e));
    if (!e) {
        return 0;
    }

    e->uid  = (__u32)(bpf_get_current_uid_gid() & 0xffffffff);
    e->pid  = (__u32)(bpf_get_current_pid_tgid() >> 32);
    e->mask = mask;
    e->dev  = key->dev;
    e->ino  = key->ino;
    e->replaced = replaced;
    e->watch.dir = watch->dir;
    e->watch.owner = watch->owner;
    e->root = 0;
    e->start_boot_ns = 0;
    __builtin_memset(e->ancestors, 0, sizeof(e->ancestors));
    if (replaced) {
        record_processes(e);
    }
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    csm_ringbuf_submit(e);
    return 1;
}

// Users can change their own crontab without end, and the events would crowd out
// those of other files. The refresh finds such a change.
static __always_inline int by_crontab_owner(struct watched_file *file) {
    return file->owner && file->owner == (bpf_get_current_uid_gid() & 0xffffffff);
}

SEC("lsm/file_permission")
int BPF_PROG(csm_file_perm, struct file *file, int mask, int ret) {
    if (ret != 0) {
        return ret;
    }
    if (!(mask & MAY_WRITE)) {
        return 0;
    }

    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode) {
        return 0;
    }

    struct fileid key = {};
    key.ino = BPF_CORE_READ(inode, i_ino);
    key.dev = BPF_CORE_READ(inode, i_sb, s_dev);

    // The number of a removed crontab can come back for the temporary file of
    // the next one.
    struct watched_file *found = bpf_map_lookup_elem(&watched, &key);
    if (found && !by_crontab_owner(found)) {
        report(&key, (__u32)mask, 0, found);
    }
    return 0; // detection-only
}

// The hook runs before the rename lands. For RENAME_EXCHANGE the core calls
// it once per direction, so a watched file on either side is seen.
SEC("lsm/inode_rename")
int BPF_PROG(csm_file_rename, struct inode *old_dir, struct dentry *old_dentry,
             struct inode *new_dir, struct dentry *new_dentry, int ret) {
    if (ret != 0) {
        return ret;
    }

    struct inode *target = BPF_CORE_READ(new_dentry, d_inode);
    struct inode *source = BPF_CORE_READ(old_dentry, d_inode);
    if (!target || !source || (BPF_CORE_READ(source, i_mode) & S_IFMT) != S_IFREG) {
        return 0;
    }

    struct fileid key = {};
    key.ino = BPF_CORE_READ(target, i_ino);
    key.dev = BPF_CORE_READ(target, i_sb, s_dev);
    // The number of a replaced inode can come back in any directory. Without
    // this check its owner could go on filling the map and the ring.
    struct watched_file *found = bpf_map_lookup_elem(&watched, &key);
    if (!found || found->dir != BPF_CORE_READ(new_dir, i_ino)) {
        return 0;
    }

    struct watched_file watch = *found;
    // The refresh watches the new file. Userspace could not name it before.
    if (by_crontab_owner(&watch)) {
        bpf_map_delete_elem(&watched, &key);
        return 0;
    }

    __u64 replaced = key.ino;
    key.ino = BPF_CORE_READ(source, i_ino);
    // Userspace can only name the new inode if it learns of the rename.
    if (report(&key, 0, replaced, &watch)) {
        bpf_map_update_elem(&watched, &key, &watch, BPF_ANY);
    }
    return 0; // detection-only
}

char LICENSE[] SEC("license") = "GPL";
