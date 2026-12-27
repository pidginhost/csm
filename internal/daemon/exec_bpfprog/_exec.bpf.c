// SPDX-License-Identifier: GPL-2.0-or-later
// CSM exec monitor. Tracepoint sched/sched_process_exec emits one event per
// userland process exec. Userspace decides which become findings; this
// program drops root execs early, except a start of an executable named java
// and a start whose parent's executable is named java, and skips emit when
// the ringbuf is full.

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "../bpf_headers/csm_ringbuf.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

struct java_image {
    __u64 leader_start;
    __u64 exec_id;
};

struct exec_event {
    __u32 uid;
    __u32 pid;
    __u32 ppid;
    __u8  comm[16];
    __u8  parent_comm[16];
    __u8  filename[256];
    __u16 java_parent;
    __u16 root_jvm_start;
    struct java_image root_jvm;
    struct java_image parent_jvm;
    __u64 exe_ino;
    __u32 exe_dev; // the kernel's own encoding
    __u32 reserved;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 19); // 512 KiB; spawn rate spikes at process trees
} events SEC(".maps");

// Force BTF emission of exec_event so bpf2go's -type flag finds it.
const struct exec_event *unused __attribute__((unused));

// exe_is_java reports whether the executable file of task is named exactly
// java. The raw read covers the terminating NUL, so javac does not match; a
// NULL task or mm, or a failed read, reads as not java.
static __always_inline bool exe_is_java(struct task_struct *task) {
    const unsigned char *name =
        BPF_CORE_READ(task, mm, exe_file, f_path.dentry, d_name.name);
    char buf[5];
    if (!name || bpf_probe_read_kernel(buf, sizeof(buf), name) < 0) {
        return false;
    }
    return buf[0] == 'j' && buf[1] == 'a' && buf[2] == 'v' && buf[3] == 'a' && buf[4] == '\0';
}

// Threads share the leader's image. A PID alone can name another process
// by the time its child is inspected, and one process can exec twice.
static __always_inline struct java_image java_image_id(struct task_struct *task) {
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    return (struct java_image){
        .leader_start = BPF_CORE_READ(leader, start_time),
        .exec_id = BPF_CORE_READ(leader, self_exec_id),
    };
}

SEC("tracepoint/sched/sched_process_exec")
int csm_on_exec(struct trace_event_raw_sched_process_exec *ctx) {
    __u64 ug = bpf_get_current_uid_gid();
    __u32 uid = (__u32)(ug & 0xffffffff);
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    // Root execs are frequent on panel hosts. Only the Java child check reads
    // them: it judges a JVM's children, and the JVM's own start names it after
    // it exits. At this tracepoint mm is already the new program's.
    struct task_struct *parent = BPF_CORE_READ(task, real_parent);
    bool java_parent = exe_is_java(parent);
    bool root_jvm = uid == 0 && exe_is_java(task);
    if (uid == 0 && !root_jvm && !java_parent) {
        return 0;
    }

    struct exec_event *e = csm_ringbuf_reserve(&events, sizeof(*e));
    if (!e) {
        return 0;
    }

    e->uid = uid;
    e->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);

    e->ppid = BPF_CORE_READ(parent, tgid);
    e->java_parent = java_parent;
    e->root_jvm_start = root_jvm;
    e->root_jvm = root_jvm ? java_image_id(task) : (struct java_image){};
    e->parent_jvm = java_parent ? java_image_id(parent) : (struct java_image){};
    e->exe_ino = BPF_CORE_READ(task, mm, exe_file, f_inode, i_ino);
    e->exe_dev = BPF_CORE_READ(task, mm, exe_file, f_inode, i_sb, s_dev);
    e->reserved = 0;

    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    if (parent) {
        BPF_CORE_READ_STR_INTO(&e->parent_comm, parent, comm);
    } else {
        __builtin_memset(e->parent_comm, 0, sizeof(e->parent_comm));
    }

    // Resolve __data_loc filename: low 16 bits = offset from ctx start.
    __u32 dl_filename = BPF_CORE_READ(ctx, __data_loc_filename);
    const char *fname = (const char *)((char *)ctx + (dl_filename & 0xffff));
    bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename), fname);

    csm_ringbuf_submit(e);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
