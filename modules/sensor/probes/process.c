// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause

/*
 * Copyright (C) 2022 Elasticsearch BV
 *
 * This software is dual-licensed under the BSD 2-Clause and GPL v2 licenses.
 * You may choose either one of them if you use this software.
 */

#include "cgroups.h"
#include "helpers.h"
#include "maps.h"
#include "policy.h"
#include "proto.h"
#include "varlen.h"

#define CLONE_THREAD 0x00010000

SEC("lsm/task_alloc")
int BPF_PROG(lsm__task_alloc, const struct task_struct *task, unsigned long clone_flags)
{
    enum policy_ns ns = POLICY_NS__PROCESS;

    // Can't use is_thread_group_leader(child) here as in sched_process_fork
    // as the child does not yet exist, so instead check CLONE_THREAD against
    // clone_flags
    if ((clone_flags & CLONE_THREAD) || is_kernel_thread(task))
        return 0;

    if (calc_cnt_uuid() == -1)
        return 0;

    // In a fork, processExecutable is the path to the executable of the running process
    struct file *exe_file = BPF_CORE_READ(task, mm, exe_file);
    struct path *exe_path = &exe_file->f_path;

    get_selectors_common_task_alloc(ns, ctx);
    uint64_t *sel = bpf_map_lookup_elem(&cur_sel_map, &(int){0});
    if (sel == NULL) {
        // Should never happen
        return 0;
    }

    uint64_t selectors = *sel & get_selectors_op(ns, policy_process_operation__fork) &
                         get_selectors_process(task) & get_selectors_process_executable(exe_path);
    uint32_t actions = get_actions(selectors);

    if (!(actions & block))
        return 0;

    struct process_fork_event *event = get_event_buffer();
    if (!event) {
        bpf_printk("[BUG] could not get event buffer");
        return 0;
    }

    event->hdr.type = EVENT_PROCESS_FORK;
    event->hdr.ts = bpf_ktime_get_ns();
    event->hdr.hook_point = LSM__TASK_ALLOC;
    event->hdr.sel_matched = selectors;
    event->hdr.log = false;
    event->hdr.alert = false;
    event->hdr.block = true;

    pid_info__fill(&event->parent_pids, task);

    cred_info__fill(&event->creds, task);

    // Variable length fields
    vl_fields__init(&event->vl_fields);
    struct varlen_field *field;
    long size;

    // pids_ss_cgroup_path
    field = vl_field__add(&event->vl_fields, VL_FIELD_PIDS_SS_CGROUP_PATH);
    size = resolve_pids_ss_cgroup_path_to_string(field->data, task);
    vl_field__set_size(&event->vl_fields, field, size);

    bpf_ringbuf_output(&ringbuf, event, EVENT_SIZE(event), 0);

    return -EPERM;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(lsm__bprm_check_security, const struct linux_binprm *binprm)
{
    enum policy_ns ns = POLICY_NS__PROCESS;

    struct task_struct *task = (struct task_struct *) bpf_get_current_task();

    // Do not ignore non-thread-group-leaders for the same reasons
    // as in the sched_process_exec probe (see comment there)
    if (is_kernel_thread(task))
        return 0;

    if (calc_cnt_uuid() == -1)
        return 0;

    get_selectors_common_bprm_check_security(ns, ctx);
    uint64_t *sel = bpf_map_lookup_elem(&cur_sel_map, &(int){0});
    if (sel == NULL) {
        // Should never happen
        return 0;
    }

    uint64_t selectors = *sel & get_selectors_op(ns, policy_process_operation__exec) &
                         get_selectors_process(task) &
                         get_selectors_process_executable(&binprm->file->f_path);
    uint32_t actions = get_actions(selectors);

    if (!(actions & block))
        return 0;

    struct process_exec_event *event = get_event_buffer();
    if (!event) {
        bpf_printk("[BUG] could not get event buffer");
        return 0;
    }

    event->hdr.type = EVENT_PROCESS_EXEC;
    event->hdr.ts = bpf_ktime_get_ns();
    event->hdr.hook_point = LSM__BPRM_CHECK;
    event->hdr.log = false;
    event->hdr.alert = false;
    event->hdr.block = true;
    event->hdr.sel_matched = selectors;

    pid_info__fill(&event->pids, task);
    cred_info__fill(&event->creds, task);
    ctty__fill(&event->ctty, task);

    // Variable length fields
    vl_fields__init(&event->vl_fields);
    struct varlen_field *field;
    long size;

    // pids ss cgroup path
    field = vl_field__add(&event->vl_fields, VL_FIELD_PIDS_SS_CGROUP_PATH);
    size = resolve_pids_ss_cgroup_path_to_string(field->data, task);
    vl_field__set_size(&event->vl_fields, field, size);

    // argv
    field = vl_field__add(&event->vl_fields, VL_FIELD_ARGV);
    size = argv__fill(field->data, ARGV_MAX, task);
    vl_field__set_size(&event->vl_fields, field, size);

    // env
    field = vl_field__add(&event->vl_fields, VL_FIELD_ENV);
    size = env__fill(field->data, ENV_MAX, task);
    vl_field__set_size(&event->vl_fields, field, size);

    // cwd
    struct fs_struct *fs = BPF_CORE_READ(task, fs);
    field = vl_field__add(&event->vl_fields, VL_FIELD_CWD);
    size = resolve_path_to_string(field->data, &fs->pwd);
    vl_field__set_size(&event->vl_fields, field, size);

    // filename
    field = vl_field__add(&event->vl_fields, VL_FIELD_FILENAME);
    size = resolve_path_to_string(field->data, &binprm->file->f_path);
    vl_field__set_size(&event->vl_fields, field, size);

    bpf_ringbuf_output(&ringbuf, event, EVENT_SIZE(event), 0);

    return -EPERM;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(raw_tp__sched_process_fork,
             const struct task_struct *parent,
             const struct task_struct *child)
{
    enum policy_ns ns = POLICY_NS__PROCESS;

    // Ignore the !is_thread_group_leader(child) case as we want to ignore
    // thread creations in the same thread group.
    //
    // Note that a non-thread-group-leader can perform a fork(2), or a clone(2)
    // (without CLONE_THREAD), in which case the child will be in a new thread
    // group. That is something we want to capture, so we only ignore the
    // !is_thread_group_leader(child) case and not the
    // !is_thread_group_leader(parent) case
    if (!is_thread_group_leader(child) || is_kernel_thread(child))
        goto out;

    struct process_fork_event *event = get_event_buffer();
    if (!event)
        goto out;

    event->hdr.type = EVENT_PROCESS_FORK;
    event->hdr.ts = bpf_ktime_get_ns();
    event->hdr.hook_point = TRACEPOINT__SCHED_PROCESS_FORK;
    event->hdr.sel_matched = 0;
    event->hdr.log = false;
    event->hdr.alert = false;
    event->hdr.block = false;

    pid_info__fill(&event->parent_pids, parent);
    pid_info__fill(&event->child_pids, child);

    cred_info__fill(&event->creds, parent);

    // Variable length fields
    vl_fields__init(&event->vl_fields);
    struct varlen_field *field;
    long size;

    // pids_ss_cgroup_path
    field = vl_field__add(&event->vl_fields, VL_FIELD_PIDS_SS_CGROUP_PATH);
    size = resolve_pids_ss_cgroup_path_to_string(field->data, child);
    vl_field__set_size(&event->vl_fields, field, size);

    if (calc_cnt_uuid() == -1)
        goto output;

    // In a fork, processExecutable is the path to the executable of the running process
    struct file *exe_file = BPF_CORE_READ(parent, mm, exe_file);
    struct path *exe_path = &exe_file->f_path;

    get_selectors_common_sched_process_fork(ns, ctx);
    uint64_t *sel = bpf_map_lookup_elem(&cur_sel_map, &(int){0});
    if (sel == NULL) {
        // Should never happen
        return 0;
    }

    uint64_t selectors = *sel & get_selectors_op(ns, policy_process_operation__fork) &
                         get_selectors_process(child) & get_selectors_process_executable(exe_path);

    uint32_t actions = get_actions(selectors);
    event->hdr.log = actions & log;
    event->hdr.alert = actions & alert;
    event->hdr.sel_matched = selectors;

output:
    bpf_ringbuf_output(&ringbuf, event, EVENT_SIZE(event), 0);

out:
    return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(raw_tp__sched_process_exec,
             const struct task_struct *task,
             pid_t old_pid,
             const struct linux_binprm *binprm)
{
    enum policy_ns ns = POLICY_NS__PROCESS;

    // Note that we don't ignore the !is_thread_group_leader(task) case here.
    // if a non-thread-group-leader thread performs an execve, it assumes the
    // pid info of the thread group leader, all other threads are terminated,
    // and it performs the exec. Thus a non-thread-group-leader performing an
    // exec is valid and something we want to capture
    if (is_kernel_thread(task))
        goto out;

    struct process_exec_event *event = get_event_buffer();
    if (!event)
        goto out;

    event->hdr.type = EVENT_PROCESS_EXEC;
    event->hdr.ts = bpf_ktime_get_ns();
    event->hdr.hook_point = TRACEPOINT__SCHED_PROCESS_EXEC;
    event->hdr.sel_matched = 0;
    event->hdr.log = false;
    event->hdr.alert = false;
    event->hdr.block = false;

    pid_info__fill(&event->pids, task);
    cred_info__fill(&event->creds, task);
    ctty__fill(&event->ctty, task);

    // Variable length fields
    vl_fields__init(&event->vl_fields);
    struct varlen_field *field;
    long size;

    // pids ss cgroup path
    field = vl_field__add(&event->vl_fields, VL_FIELD_PIDS_SS_CGROUP_PATH);
    size = resolve_pids_ss_cgroup_path_to_string(field->data, task);
    vl_field__set_size(&event->vl_fields, field, size);

    // argv
    field = vl_field__add(&event->vl_fields, VL_FIELD_ARGV);
    size = argv__fill(field->data, ARGV_MAX, task);
    vl_field__set_size(&event->vl_fields, field, size);

    // env
    field = vl_field__add(&event->vl_fields, VL_FIELD_ENV);
    size = env__fill(field->data, ENV_MAX, task);
    vl_field__set_size(&event->vl_fields, field, size);

    // cwd
    field = vl_field__add(&event->vl_fields, VL_FIELD_CWD);
    size = resolve_path_to_string(field->data, &task->fs->pwd);
    vl_field__set_size(&event->vl_fields, field, size);

    // filename
    field = vl_field__add(&event->vl_fields, VL_FIELD_FILENAME);
    size = resolve_path_to_string(field->data, &binprm->file->f_path);
    vl_field__set_size(&event->vl_fields, field, size);

    if (calc_cnt_uuid() == -1)
        goto output;

    get_selectors_common_sched_process_exec(ns, ctx);
    uint64_t *sel = bpf_map_lookup_elem(&cur_sel_map, &(int){0});
    if (sel == NULL) {
        // Should never happen
        return 0;
    }

    uint64_t selectors = *sel & get_selectors_op(ns, policy_process_operation__exec) &
                         get_selectors_process(task) &
                         get_selectors_process_executable(&binprm->file->f_path);

    uint32_t actions = get_actions(selectors);
    event->hdr.log = actions & log;
    event->hdr.alert = actions & alert;
    event->hdr.sel_matched = selectors;

output:
    bpf_ringbuf_output(&ringbuf, event, EVENT_SIZE(event), 0);

out:
    return 0;
}

// Process exit probe
//
// Note that we aren't using the sched_process_exit tracepoint here as it's
// prone to race conditions. We want to emit an exit event when every single
// thread in a thread group has exited. If we were to try to detect that by
// checking task->signal->live == 0 (i.e. check that there are now 0 running
// threads in the thread group), we would race with a thread exit on another
// CPU decrementing task->signal->live before the BPF program can check if it
// is equal to 0.
//
// Checking group_dead on taskstats_exit to determine if every thread in a
// thread group has exited instead is free of race conditions. taskstats_exit
// is only invoked from do_exit and that function call has been there since
// 2006 (see kernel commit 115085ea0794c0f339be8f9d25505c7f9861d824).
//
// group_dead is the result of an atomic decrement and test operation on
// task->signal->live, so is guaranteed to only be passed into taskstats_exit
// as true once, which signifies the last thread in a thread group exiting.
SEC("kprobe/taskstats_exit")
int BPF_KPROBE(kprobe__taskstats_exit, const struct task_struct *task, int group_dead)
{
    if (!group_dead || is_kernel_thread(task))
        goto out;

    struct process_exit_event *event = get_event_buffer();
    if (!event)
        goto out;

    event->hdr.type = EVENT_PROCESS_EXIT;
    event->hdr.ts = bpf_ktime_get_ns();
    event->hdr.hook_point = KPROBE__TASKSTATS_EXIT;
    event->hdr.sel_matched = 0;
    event->hdr.log = 0;
    event->hdr.alert = 0;
    event->hdr.block = 0;

    // The exit _status_ is stored in the second byte of task->exit_code
    int exit_code = BPF_CORE_READ(task, exit_code);
    event->exit_code = (exit_code >> 8) & 0xFF;
    pid_info__fill(&event->pids, task);

    // Variable length fields
    vl_fields__init(&event->vl_fields);
    struct varlen_field *field;
    long size;

    // pids_ss_cgroup_path
    field = vl_field__add(&event->vl_fields, VL_FIELD_PIDS_SS_CGROUP_PATH);
    size = resolve_pids_ss_cgroup_path_to_string(field->data, task);
    vl_field__set_size(&event->vl_fields, field, size);

    bpf_ringbuf_output(&ringbuf, event, EVENT_SIZE(event), 0);

out:
    return 0;
}

// tracepoint/syscalls/sys_[enter/exit]_[name] tracepoints are not available
// with BTF type information, so we must use a non-BTF tracepoint
SEC("tracepoint/syscalls/sys_exit_setsid")
int tracepoint__syscalls_sys_exit_setsid(struct trace_event_raw_sys_exit *args)
{
    const struct task_struct *task = (struct task_struct *) bpf_get_current_task();

    if (is_kernel_thread(task))
        goto out;

    if (BPF_CORE_READ(args, ret) < 0)
        goto out;

    struct process_setsid_event *event = get_event_buffer();
    if (!event)
        goto out;

    event->hdr.type = EVENT_PROCESS_SETSID;
    event->hdr.ts = bpf_ktime_get_ns();
    event->hdr.hook_point = TRACEPOINT__SYSCALLS_SYS_EXIT_SETSID;
    event->hdr.sel_matched = 0;
    event->hdr.log = 0;
    event->hdr.alert = 0;
    event->hdr.block = 0;

    pid_info__fill(&event->pids, task);

    // Variable length fields
    vl_fields__init(&event->vl_fields);
    struct varlen_field *field;
    long size;

    // pids_ss_cgroup_path
    field = vl_field__add(&event->vl_fields, VL_FIELD_PIDS_SS_CGROUP_PATH);
    size = resolve_pids_ss_cgroup_path_to_string(field->data, task);
    vl_field__set_size(&event->vl_fields, field, size);

    bpf_ringbuf_output(&ringbuf, event, EVENT_SIZE(event), 0);

out:
    return 0;
}
