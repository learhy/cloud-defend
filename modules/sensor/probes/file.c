// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause

/*
 * Copyright (C) 2022 Elasticsearch BV
 *
 * This software is dual-licensed under the BSD 2-Clause and GPL v2 licenses.
 * You may choose either one of them if you use this software.
 */

#include "generated_policy_maps.h"
#include "helpers.h"
#include "maps.h"
#include "policy.h"
#include "varlen.h"
#include "vmlinux.h"

#define EPERM 1
#define IS_EXE(mode) !!(mode & (S_IXUSR | S_IXGRP | S_IXOTH))

// Labels have function scope so use some macro magic to generate unique ones
// on the fly
#define UNIQUE_LABEL _LABELGEN1(__LINE__)
#define _LABELGEN1(l) _LABELGEN2(l)
#define _LABELGEN2(l) LABEL_##l

#define _HANDLE_FILE_EVENT(_type, _type_enum, _s, _hk, _path, _cg)                                 \
    do {                                                                                           \
        uint64_t __s = _s;                                                                         \
        uint32_t actions = get_actions(__s);                                                       \
        bool tracked = is_tracked_uuid();                                                          \
        if (tracked && ((actions & log) || (actions & alert))) {                                   \
            struct task_struct *task = (struct task_struct *) bpf_get_current_task();              \
            _type *event = get_event_buffer();                                                     \
            if (!event) {                                                                          \
                bpf_printk("[BUG] could not get event buffer, an alert was lost!");                \
                goto UNIQUE_LABEL;                                                                 \
            }                                                                                      \
                                                                                                   \
            event->hdr.type = _type_enum;                                                          \
            event->hdr.ts = bpf_ktime_get_ns();                                                    \
            event->hdr.hook_point = _hk;                                                           \
            event->hdr.sel_matched = _s;                                                           \
            event->hdr.log = actions & log;                                                        \
            event->hdr.alert = actions & alert;                                                    \
            event->hdr.block = actions & block;                                                    \
                                                                                                   \
            pid_info__fill(&event->pids, task);                                                    \
            vl_fields__init(&event->vl_fields);                                                    \
                                                                                                   \
            struct varlen_field *field;                                                            \
            long size;                                                                             \
                                                                                                   \
            field = vl_field__add(&event->vl_fields, VL_FIELD_PIDS_SS_CGROUP_PATH);                \
            size = bpf_probe_read_kernel_str(field->data, PATH_MAX, _cg);                          \
            vl_field__set_size(&event->vl_fields, field, size);                                    \
                                                                                                   \
            field = vl_field__add(&event->vl_fields, VL_FIELD_FILENAME);                           \
            size = bpf_probe_read_kernel_str(field->data, PATH_MAX, _path);                        \
            vl_field__set_size(&event->vl_fields, field, size);                                    \
                                                                                                   \
            bpf_ringbuf_output(&ringbuf, event, EVENT_SIZE(event), 0);                             \
        }                                                                                          \
    UNIQUE_LABEL:                                                                                  \
        if (tracked && (actions & block))                                                          \
            shouldblock = true;                                                                    \
    } while (0)

// resolve_path_to_string and resolve_pids_ss_cgroup_path_to_string are
// complicated functions that consume a large number of verifier states. If we
// put those calls in _HANDLE_FILE_EVENT, we overrun the bounds of the verifier
// quickly (as that macro appears multiple times in each probe). Instead call
// them both _once_ to calculate all paths as needed with CALC_PATHS_1 and
// CALC_PATHS_2. CALC_PATHS_1 is to be used in LSM hooks pertaining to a single
// path (e.g. path_chmod) and CALC_PATHS_2 is to be used in LSM hooks
// pertaining to two paths (e.g. path_rename).
//
// HANDLE_FILE_EVENT_P1 and HANDLE_FILE_EVENT_P2 then lookup the response for
// the passed in selector bitset and generate an alert with the first or second
// calculated path, respectively.

#define HANDLE_FILE_EVENT_P1(_type, _type_enum, _s)                                                \
    do {                                                                                           \
        _HANDLE_FILE_EVENT(_type, _type_enum, _s, hk, __path1, __cgpath);                          \
    } while (0)

#define HANDLE_FILE_EVENT_P2(_type, _type_enum, _s)                                                \
    do {                                                                                           \
        _HANDLE_FILE_EVENT(_type, _type_enum, _s, hk, __path2, __cgpath);                          \
    } while (0)

#define CALC_PATHS_1(_p1)                                                                          \
    char *__path1 = NULL;                                                                          \
    char *__cgpath = NULL;                                                                         \
    do {                                                                                           \
        struct task_struct *task = (struct task_struct *) bpf_get_current_task();                  \
        __path1 = bpf_map_lookup_elem(&path_scratch_1, &(uint32_t){0});                            \
        if (!__path1) {                                                                            \
            bpf_printk("[BUG] could not get path scratch buffer");                                 \
            return 0;                                                                              \
        }                                                                                          \
        resolve_path_to_string(__path1, _p1);                                                      \
                                                                                                   \
        __cgpath = bpf_map_lookup_elem(&cg_scratch, &(uint32_t){0});                               \
        if (!__cgpath) {                                                                           \
            bpf_printk("[BUG] could not get cgroup scratch buffer");                               \
            return 0;                                                                              \
        }                                                                                          \
        resolve_pids_ss_cgroup_path_to_string(__cgpath, task);                                     \
    } while (0)

#define CALC_PATHS_2(_p1, _p2)                                                                     \
    CALC_PATHS_1(_p1);                                                                             \
    char *__path2 = NULL;                                                                          \
    do {                                                                                           \
        __path2 = bpf_map_lookup_elem(&path_scratch_1, &(uint32_t){0});                            \
        if (!__path2) {                                                                            \
            bpf_printk("[BUG] could not get path scratch buffer");                                 \
            return 0;                                                                              \
        }                                                                                          \
        resolve_path_to_string(__path2, _p2);                                                      \
    } while (0)

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, char[PATH_MAX * 2]);
    __uint(max_entries, 1);
} path_scratch_1 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, char[PATH_MAX * 2]);
    __uint(max_entries, 1);
} path_scratch_2 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, char[PATH_MAX * 2]);
    __uint(max_entries, 1);
} cg_scratch SEC(".maps");

SEC("lsm/path_chmod")
int BPF_PROG(lsm__path_chmod, const struct path *path, umode_t mode, int ret)
{
    enum hook_point hk = LSM__PATH_CHMOD;
    enum policy_ns ns = POLICY_NS__FILE;

    if (ret != 0)
        return ret;

    umode_t i_mode = BPF_CORE_READ(path, dentry, d_inode, i_mode);
    if (!S_ISREG(i_mode))
        return 0; // Not a regular file, ignore

    if (calc_cnt_uuid() == -1)
        return 0;

    bool shouldblock = false;
    CALC_PATHS_1(path);

    get_selectors_common_path_chmod(ns, ctx);
    uint64_t *sel = bpf_map_lookup_elem(&cur_sel_map, &(int){0});
    if (sel == NULL) {
        // Should never happen
        return 0;
    }

    uint64_t selcommon = *sel;
    uint64_t selp = get_selectors_target_file_path(path);
    selcommon &= selp;

    if (IS_EXE(mode)) {
        // Attempting to set IX bit on file -> createExecutable
        uint64_t s = selcommon & get_selectors_op(ns, policy_file_operation__create_executable);
        HANDLE_FILE_EVENT_P1(struct file_create_executable_event, EVENT_FILE_CREATE_EXECUTABLE, s);
    }

    if (IS_EXE(i_mode)) {
        // Attempting to modify mode of existing executable -> modifyExecutable
        uint64_t s = selcommon & get_selectors_op(ns, policy_file_operation__modify_executable);
        HANDLE_FILE_EVENT_P1(struct file_modify_executable_event, EVENT_FILE_MODIFY_EXECUTABLE, s);
    }

    // Attempting to modify mode of any file -> modifyFile
    uint64_t s = selcommon & get_selectors_op(ns, policy_file_operation__modify_file);
    HANDLE_FILE_EVENT_P1(struct file_modify_file_event, EVENT_FILE_MODIFY_FILE, s);

    if (shouldblock)
        return -EPERM;

    return 0;
}

SEC("lsm/path_mknod")
int BPF_PROG(lsm__path_mknod,
             const struct path *dir,
             struct dentry *dentry,
             umode_t mode,
             unsigned int dev,
             int ret)
{
    // security_path_mknod is invoked for the creation of _all_ filesystem
    // objects (special files, regular files, etc.). security_file_open does
    // not work as it will be invoked for file opens _and_ file creates and we
    // just want the latter.
    enum hook_point hk = LSM__PATH_MKNOD;
    enum policy_ns ns = POLICY_NS__FILE;

    if (ret != 0)
        return ret;

    if (!(S_ISREG(mode)))
        return 0; // Not a regular file, ignore

    struct path path = {.mnt = BPF_CORE_READ(dir, mnt), .dentry = dentry};

    if (calc_cnt_uuid() == -1)
        return 0;

    bool shouldblock = false;
    CALC_PATHS_1(&path);

    get_selectors_common_path_mknod(ns, ctx);
    uint64_t *sel = bpf_map_lookup_elem(&cur_sel_map, &(int){0});
    if (sel == NULL) {
        // Should never happen
        return 0;
    }

    uint64_t selcommon = *sel & get_selectors_target_file_path(&path);

    if (IS_EXE(mode)) {
        // Attempting to create a file with one of the executable mode bits set -> createExecutable
        uint64_t s = selcommon & get_selectors_op(ns, policy_file_operation__create_executable);
        HANDLE_FILE_EVENT_P1(struct file_create_executable_event, EVENT_FILE_CREATE_EXECUTABLE, s);
    }

    // Attempting to create any file -> createFile
    uint64_t s = selcommon & get_selectors_op(ns, policy_file_operation__create_file);
    HANDLE_FILE_EVENT_P1(struct file_create_file_event, EVENT_FILE_CREATE_FILE, s);

    if (shouldblock)
        return -EPERM;

    return 0;
}

SEC("lsm/file_open")
int BPF_PROG(lsm__file_open, struct file *file, int ret)
{
    enum hook_point hk = LSM__FILE_OPEN;
    enum policy_ns ns = POLICY_NS__FILE;

    if (ret != 0)
        return ret;

    umode_t i_mode = BPF_CORE_READ(file, f_inode, i_mode);
    fmode_t f_mode = BPF_CORE_READ(file, f_mode);

    if (!(S_ISREG(i_mode)))
        return 0; // Not a regular file, ignore

    if (!(f_mode & FMODE_WRITE))
        return 0; // Not opened for writing, ignore

    if (calc_cnt_uuid() == -1)
        return 0;

    bool shouldblock = false;
    CALC_PATHS_1(&file->f_path);

    get_selectors_common_file_open(ns, ctx);
    uint64_t *sel = bpf_map_lookup_elem(&cur_sel_map, &(int){0});
    if (sel == NULL) {
        // Should never happen
        return 0;
    }

    uint64_t selcommon = *sel & get_selectors_target_file_path(&file->f_path);

    if (IS_EXE(i_mode)) {
        // Attempting to open an executable for writing -> modifyExecutable
        uint64_t s = selcommon & get_selectors_op(ns, policy_file_operation__modify_executable);
        HANDLE_FILE_EVENT_P1(struct file_modify_executable_event, EVENT_FILE_MODIFY_EXECUTABLE, s);
    }

    // Attempting to open any file for writing -> modifyFile
    uint64_t s = selcommon & get_selectors_op(ns, policy_file_operation__modify_file);
    HANDLE_FILE_EVENT_P1(struct file_modify_executable_event, EVENT_FILE_MODIFY_FILE, s);

    if (shouldblock)
        return -EPERM;

    return 0;
}

SEC("lsm/path_truncate")
int BPF_PROG(lsm__path_truncate, struct path *path, int ret)
{
    enum hook_point hk = LSM__PATH_TRUNCATE;
    enum policy_ns ns = POLICY_NS__FILE;

    if (ret != 0)
        return 0;

    umode_t i_mode = BPF_CORE_READ(path, dentry, d_inode, i_mode);
    if (!S_ISREG(i_mode))
        return 0; // Not a regular file, ignore

    if (calc_cnt_uuid() == -1)
        return 0;

    bool shouldblock = false;
    CALC_PATHS_1(path);

    get_selectors_common_path_truncate(ns, ctx);
    uint64_t *sel = bpf_map_lookup_elem(&cur_sel_map, &(int){0});
    if (sel == NULL) {
        // Should never happen
        return 0;
    }

    uint64_t selcommon = *sel && get_selectors_target_file_path(path);

    if (IS_EXE(i_mode)) {
        // Attempting to truncate an executable -> modifyExecutable
        uint64_t s = selcommon & get_selectors_op(ns, policy_file_operation__modify_executable);
        HANDLE_FILE_EVENT_P1(struct file_modify_executable_event, EVENT_FILE_MODIFY_EXECUTABLE, s);
    }

    // Attempting to truncate any file -> modifyFile
    uint64_t s = selcommon & get_selectors_op(ns, policy_file_operation__modify_file);
    HANDLE_FILE_EVENT_P1(struct file_modify_file_event, EVENT_FILE_MODIFY_FILE, s);

    if (shouldblock)
        return -EPERM;

    return 0;
}

SEC("lsm/path_rename")
int BPF_PROG(lsm__path_rename,
             const struct path *old_dir,
             const struct dentry *old_dentry,
             const struct path *new_dir,
             const struct dentry *new_dentry,
             int ret)
{
    enum hook_point hk = LSM__PATH_RENAME;
    enum policy_ns ns = POLICY_NS__FILE;

    // These checks are here to appease the verifier.
    if (ret < -4095)
        ret = -4095;

    if (ret > 0)
        ret = 0;

    if (ret != 0)
        return ret;

    umode_t i_mode = BPF_CORE_READ(old_dentry, d_inode, i_mode);

    struct path oldpath = {.mnt = BPF_CORE_READ(old_dir, mnt),
                           .dentry = (struct dentry *) old_dentry};
    struct path newpath = {.mnt = BPF_CORE_READ(new_dir, mnt),
                           .dentry = (struct dentry *) new_dentry};

    if (calc_cnt_uuid() == -1)
        return 0;

    bool shouldblock = false;
    CALC_PATHS_2(&oldpath, &newpath);

    get_selectors_common_path_rename(ns, ctx);
    uint64_t *sel = bpf_map_lookup_elem(&cur_sel_map, &(int){0});
    if (sel == NULL) {
        // Should never happen
        return 0;
    }

    uint64_t selcommon = *sel;
    uint64_t sel_oldpath = get_selectors_target_file_path(&oldpath);
    uint64_t sel_newpath = get_selectors_target_file_path(&newpath);

    if (IS_EXE(i_mode)) {
        // Renaming an executable from a to b -> createExecutable (at path b)
        uint64_t s = selcommon & sel_newpath &
                     get_selectors_op(ns, policy_file_operation__create_executable);
        HANDLE_FILE_EVENT_P2(struct file_create_executable_event, EVENT_FILE_CREATE_EXECUTABLE, s);
    }

    // Moving any file from a to b -> deleteFile (at path a)
    uint64_t s = selcommon & sel_oldpath & get_selectors_op(ns, policy_file_operation__delete_file);
    HANDLE_FILE_EVENT_P2(struct file_delete_file_event, EVENT_FILE_DELETE_FILE, s);

    // Moving any file from a to b -> createFile (at path b)
    s = selcommon & sel_newpath & get_selectors_op(ns, policy_file_operation__create_file);
    HANDLE_FILE_EVENT_P2(struct file_create_file_event, EVENT_FILE_CREATE_FILE, s);

    if (shouldblock)
        return -EPERM;

    return 0;
}

SEC("lsm/path_link")
int BPF_PROG(lsm__path_link,
             struct dentry *old_dentry,
             const struct path *new_dir,
             struct dentry *new_dentry,
             int ret)
{
    enum hook_point hk = LSM__PATH_LINK;
    enum policy_ns ns = POLICY_NS__FILE;

    if (ret != 0)
        return ret;

    struct path oldpath = {.mnt = BPF_CORE_READ(new_dir, mnt), .dentry = old_dentry};
    struct path newpath = {.mnt = BPF_CORE_READ(new_dir, mnt), .dentry = new_dentry};

    bool shouldblock = false;
    CALC_PATHS_2(&oldpath, &newpath);

    if (calc_cnt_uuid() == -1)
        return 0;

    get_selectors_common_path_link(ns, ctx);
    uint64_t *sel = bpf_map_lookup_elem(&cur_sel_map, &(int){0});
    if (sel == NULL) {
        // Should never happen
        return 0;
    }

    uint64_t selcommon = *sel;
    uint64_t sel_oldpath = get_selectors_target_file_path(&oldpath);
    uint64_t sel_newpath = get_selectors_target_file_path(&newpath);

    // Hardlinks count as modifyFile/modifyExecutable with respect to the
    // _target_ of the link (as if hardlinking was permitted, users could
    // bypass policy easily by creating a hardlink and performing modifications
    // through it). This isn't relevant to symlinks, as we'll see the original
    // pathname with a symlink.

    umode_t i_mode = BPF_CORE_READ(old_dentry, d_inode, i_mode);
    if (IS_EXE(i_mode)) {
        // Hardlinking path a to b where b is executable -> modifyExecutable (at path b)
        uint64_t s = selcommon & sel_oldpath &
                     get_selectors_op(ns, policy_file_operation__modify_executable);
        HANDLE_FILE_EVENT_P2(struct file_modify_executable_event, EVENT_FILE_MODIFY_EXECUTABLE, s);
    }

    // Hardlinking path a to b where b is any file -> modifyFile (at path b)
    uint64_t s = selcommon & sel_oldpath & get_selectors_op(ns, policy_file_operation__modify_file);
    HANDLE_FILE_EVENT_P2(struct file_modify_file_event, EVENT_FILE_MODIFY_FILE, s);

    // Hardlinking a to b -> createFile (at path a)
    s = selcommon & sel_newpath & get_selectors_op(ns, policy_file_operation__create_file);
    HANDLE_FILE_EVENT_P2(struct file_create_file_event, EVENT_FILE_CREATE_FILE, s);

    if (shouldblock)
        return -EPERM;

    return 0;
}

SEC("lsm/path_unlink")
int BPF_PROG(lsm__path_unlink, const struct path *dir, struct dentry *dentry, int ret)
{
    enum hook_point hk = LSM__PATH_UNLINK;
    enum policy_ns ns = POLICY_NS__FILE;

    if (ret != 0)
        return ret;

    struct path path = {.mnt = BPF_CORE_READ(dir, mnt), .dentry = dentry};

    bool shouldblock = false;
    CALC_PATHS_1(&path);

    if (calc_cnt_uuid() == -1)
        return 0;

    get_selectors_common_path_unlink(ns, ctx);
    uint64_t *sel = bpf_map_lookup_elem(&cur_sel_map, &(int){0});
    if (sel == NULL) {
        // Should never happen
        return 0;
    }

    uint64_t selcommon = *sel & get_selectors_target_file_path(&path);

    // Unlinking any file -> deleteFile
    uint64_t s = selcommon & get_selectors_op(ns, policy_file_operation__delete_file);
    HANDLE_FILE_EVENT_P1(struct file_delete_file_event, EVENT_FILE_DELETE_FILE, s);

    if (shouldblock)
        return -EPERM;

    return 0;
}
