// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause

/*
 * Copyright (C) 2022 Elasticsearch BV
 *
 * This software is dual-licensed under the BSD 2-Clause and GPL v2 licenses.
 * You may choose either one of them if you use this software.
 */

#ifndef __POLICY_H__
#define __POLICY_H__

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <stdbool.h>

#include "cgroups.h"
#include "generated_policy_maps.h"
#include "helpers.h"
#include "macros.h"
#include "vmlinux.h"

// Policy enforcement code
//
// This file contains code called into by the LSM probes, responsible
// for determining which responses (if any) correspond to an action.
//
// At the user's level, policy is specified by way of a number of selectors,
// which describe an action, and responses, which contain selectors describing
// what actions they match and exclude, and an action (block, alert). For
// example:
//
// selectors:
//   - name: createBin
//     operation: [createExecutable]
//     containerImageName: [nginx]
//     targetFilePath: [/usr/bin/**]
//
//   - name: createBinInSpecialDir
//     operation: [createExecutable]
//     containerImageName: [nginx]
//     targetFilePath: [/usr/bin/internal]
//
// responses:
//   - name: createDisallowedBin
//     match: [createBin]
//     exclude: [createBinInSpecialDir]
//     actions: [alert, block]
//
// This policy will disallow executable creations (both blocking the action,
// and sending an alert) in /usr/bin on nginx containers, while making an
// exception for the directory /usr/bin/internal.
//
// The intuitive way to implement this would be with a number of nested loops.
// e.g.:
//
// action = <some struct describing the current action>
// for response in responses:
//     for selector in response.selectors:
//         if (selector.operation != action.operation)
//             continue;
//         if (strcmp(selector.containerImageName, action.containerImageName) != 0)
//             continue;
//         /* And so on... */
//
// The problem with this approach is that the nested loops _greatly_ increase
// the number of states the verifier has to explore. Each nested loop
// multiplicatively increases the number of states to be explored. In the code
// above, there are more than just two nested loops as the string comparisons
// (e.g. with containerImageName) are loops as well. Matching against a
// pathname with a wildcard (e.g. /usr/bin/**) also requires a loop with a
// large body, further increasing complexity.
//
// The long and short of it is that if we take this approach, our probes will
// never verify. This code is therefore written with the goal of decreasing the
// number of states the verifier has to explore to the greatest possible
// extent.
//
// The high level idea is to work backwards from each "selector field" (e.g.
// containerImageName). For each such field that can be included in a selector,
// a map is created (sf__{{field name}}) that maps each possible value of
// that field to a bitset indicating which selectors would match against that
// particular value. In the above example for instance, a map called
// sf__container_image_name would be created that maps the string "nginx"
// to the bitset 0x0000000000000001 (only the lowest-order bit is set,
// indicating selector 0, the first one).
//
// We go over each selector field, looking up the value corresponding to the
// action to be taken. This hashmap lookup gets rid of an expensive string
// comparison (as the hashmap lookup is implicitly an strcmp and takes place
// outside the context of the verifier). For each bitset we find, we logical
// AND it into the selectors matched so far so that in the end, we wind up with
// a bitset indicating all matched selectors. The bitwise operation also kills
// off a loop, as if we were to use an array to indicate the selectors matched,
// we'd need to iterate it to add selectors, which would lead to too many
// verifier states.
//
// For many selector fields we don't have direct access to their value in kernel
// space. For example, we cannot directly get the container image name of the
// current process. We can however, get the container UUID (see cgroups.h), and
// have our userspace code maintain a mapping of (container UUID) -> (field
// value) for each field we can't directly get.
//
// For some selector logic, we need to maintain a mapping of a UUID to a _set_
// of values. This is true of objects for which a one-to-many relation exists
// between themselves and a container. The logic to handle ignoreVolumeMounts
// selector field is an example. A container can have many volume mounts
// mounted in it (as opposed an image name for example, for which a one-to-one
// relationship exists). To provide the BPF code with knowledge of these
// relationships, a map of maps is used. The outer map maps UUIDs to an inner
// map, which is a BPF_MAP_TYPE_HASH where the keys are all the set values.
//
// We also need to handle selectors that omit values. Omitted values are an
// implicit match-all. For example, if containerImageName is omitted from a
// selector, that selector should match any container image. To handle this, in
// addition to the sf__{{field name}} maps, we maintain a
// sf_dc__{{fie fname}} map. During each logical AND operation used
// to reduce the list of selectors, we logical OR the dc bitset for the
// selector field under consideration to ensure that selectors omitting the field
// under consideration remain included in the selector bitset.
//
// The targetFilePath selector field is a special case due to the fact that we
// have to handle wildcards. There are three types of values we can have in
// our targetFilePath selector array:
//
// - Recursive wildcards (e.g. /usr/bin/**). These match all paths recursively
//   under the base path. For example, /usr/bin/** would match /usr/bin/a and
//   /usr/bin/a/b/c/d/d
// - Single-level wildcards (e.g. /usr/bin/*). These match all paths one-level
//   below the base path. For example, /usr/bin/* would match /usr/bin/a but not
//   /usr/bin/a/b
// - Fixed paths (e.g. /usr/bin/echo). These do not include a wildcard and
//   match only the path in question.
//
// For each of these types, a map is created mapping values to selector bitsets
// as with the other selector fields, sf__path__[rer,sgl,fxd] for recursive,
// single and fixed path fields respectively.
//
// The set of selectors corresponding to a given struct path is calculated by
// get_selectors_path. To calculate this value, we walk the dentry chain to
// build the path string component by component and look up each constructed
// value in the recursive wildcard map. We perform a lookup on the single
// wildcard map when all but the last component has been built, and perform a
// lookup on the fixed map when the path is fully-built. For example, for the
// path /usr/bin/local/mybin, we would perform the following lookups:
//
// bpf_map_lookup_elem(&sf_rcr__target_file_path, &"") /* Root directory */
// bpf_map_lookup_elem(&sf_rcr__target_file_path, &"/usr")
// bpf_map_lookup_elem(&sf_rcr__target_file_path, &"/usr/bin")
// bpf_map_lookup_elem(&sf_rcr__target_file_path, &"/usr/bin/local")
//
// bpf_map_lookup_elem(&sf_sgl_target_file_path, &"/usr/bin/local")
// bpf_map_lookup_elem(&sf_fxd_target_file_path, &"/usr/bin/local/mybin")
//
// The bitmaps resulting from all of these lookup are logical OR'd together and
// returned. Naturally, we also have to maintain a dontcare map for paths which
// is logical OR'd in as well to handle selectors that omit paths.
//
// Once we have our complete bitset of all matching selectors, we iterate
// through all the responses in the response map. Each struct response contains
// a bitset of matching and excluding selectors. We find the first response for
// which (response->match & selectors) && !(response->exclude & selectors) is
// true (indicating a match), and take the actions associated with it.
//
// As one would expect, there is a lot of boilerplate involved in defining
// these maps, and filling them in userspace. The map definitions and filling
// logic are all generated code, see generators/policy.go for details.

// Re-define bpf_printk to use __bpf_printk. Original bpf_printk uses
// ___bpf_pick_printk which could use the bpf_trace_vprintk helper which
// is available only since kernel version 5.16.
#undef bpf_printk
#define bpf_printk(fmt, args...) __bpf_printk(fmt, ##args)

#if DEBUG_POLICY
#define POLICY_DBG(fmt, ...) bpf_printk(fmt, __VA_ARGS__)
#define POLICY_DBG2(str) bpf_printk(str)
#else
#define POLICY_DBG(fmt, ...)
#define POLICY_DBG2(str)
#endif

enum policy_ns {
    POLICY_NS__FILE = 0,
    POLICY_NS__PROCESS = 1,
};

// Limit on the number of components in a path selector field. This is a
// somewhat arbitrary limit. 20 path components keeps the verifier exploration
// space down and is a fairly large limit.
#define POLICY_PATH_MAX_COMPONENTS 20

// 2 KiB
#define SCRATCH_SIZE (1 << 11)

// Maximum size of a wildcard element in a field that supports it (e.g.
// kubernetesPodName) (and not including the '*' character, which isn't
// stored in the maps). This is a more conservative bound than the largest
// possible BPF key size on a 5.10 kernel (512 bytes) since wildcard matching
// is _hugely_ expensive with respect to the number of verifier states. 128
// should still be large enough to provide value while staying under the
// verifier's limits.
#define MAX_WILDCARD_MATCH_SIZE 128

#define ALWAYS_RETURN_0_NO_PROPAGATE return 0;
#define EPERM 1

enum policy_action {
    block = 1 << 0,
    alert = 1 << 1,
    log = 1 << 2,
};

// This has to be here to stop the compiler from optimizing out the
// policy_action type (as bpf2go needs it to generate the equivalent type
// definition in the go code)
enum policy_action _pa __attribute__((unused));

struct response {
    uint64_t match;
    uint64_t exclude;
    uint32_t actions;
} __attribute__((packed));

// Map of all responses, we look up the first matching response in this
// when we have a selector bitset
#define MAX_RESPONSES 64
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, uint32_t);
    __type(value, struct response);
    __uint(max_entries, MAX_RESPONSES);
} response_map SEC(".maps");

// Internal maps used by the policy engine for the path matching logic against
// paths
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, struct dentry * [POLICY_PATH_MAX_COMPONENTS + 1]);
    __uint(max_entries, 1);
} policy_dentry_scratch_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, char[POLICY_PATH_MAX * 2]); // Must be * 2 to keep the verifier happy
    __uint(max_entries, 1);
} policy_path_buf_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, char[512]);
    __uint(max_entries, 1);
} val_buf_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, char[SCRATCH_SIZE]);
    __uint(max_entries, 1);
} scratch_map SEC(".maps");

// Store the current selector set here between tail calls
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, u64);
    __uint(max_entries, 1);
} cur_sel_map SEC(".maps");

static int fill_dentry_array(const struct path *path, const struct dentry **dentry_arr)
{
    struct vfsmount *curr_vfsmount = BPF_CORE_READ(path, mnt);

    // All struct vfsmount's are stored in a struct mount. We need fields in
    // the struct mount to continue the dentry walk when we hit the root of a
    // mounted filesystem.
    struct mount *mnt = container_of(curr_vfsmount, struct mount, mnt);
    struct dentry *curr_dentry = BPF_CORE_READ(path, dentry);

    // Zero out dentry_arr so it's possible to break without having to fill
    // the remaining slot with NULLs.
    // The caller is responsible for skipping NULL entries.
    cheap_bzero((void *) dentry_arr, sizeof(struct dentry *) * POLICY_PATH_MAX_COMPONENTS);

    bool truncated = true;
    for (int i = 0; i < POLICY_PATH_MAX_COMPONENTS; i++) {
        if (BPF_CORE_READ(mnt, mnt_parent) == mnt) {
            // We've reached the mount namespace root if mnt->parent points
            // back to mnt. Fill the rest of the array with NULLs so it's
            // ignored
            truncated = false;
            break;
        }

        struct dentry *parent = BPF_CORE_READ(curr_dentry, d_parent);
        if (curr_dentry == parent || curr_dentry == BPF_CORE_READ(curr_vfsmount, mnt_root)) {
            // We've hit the root of a mounted filesystem. The dentry walk must
            // be continued from mnt_mountpoint in the current struct mount.
            // Also update curr_vfsmount to point to the parent filesystem root.
            curr_dentry = (struct dentry *) BPF_CORE_READ(mnt, mnt_mountpoint);

            struct mount *parent_mnt = BPF_CORE_READ(mnt, mnt_parent);
            if (truncated && (mnt == parent_mnt)) {
                // mnt and mnt->parent will be equal if the directory has been lazily
                // unmounted (see the MNT_DETACH argument to umount or the -l flag to
                // the command line utility).
                // In these cases, we have a choice between ignoring the operation (as
                // technically there is no path associated with it due to the unmount)
                // or enforcing based on the old path.
                // We choose to enforce based on the previous path to avoid any easy policy
                // workarounds.
                truncated = false;
                break;
            }
            mnt = parent_mnt;
            curr_vfsmount = (struct vfsmount *) &mnt->mnt;

            // We might be at another fs root here (in which case
            // curr_dentry->d_name will have "/", we need to go up another
            // level to get an actual component name).
            continue;
        }

        dentry_arr[i] = curr_dentry;
        curr_dentry = parent;
    }

    if (truncated) {
        for (int i = POLICY_PATH_MAX_COMPONENTS - 1; i >= 0; i--) {
            const struct dentry *dentry = dentry_arr[i];
            if (dentry == NULL)
                continue;

            struct qstr component = BPF_CORE_READ(dentry, d_name);
            bpf_printk("[PATH-TOO-LONG] %s(%d)", component.name, i);
        }
        // We've hit the maximum number of components, we can't match
        // against the path as we don't have it in its entirety, return an
        // error
        bpf_printk("path being built was too long, not enforcing policy");
        return -1;
    }

    return 0;
}

static uint64_t get_selectors_target_file_path(const struct path *path)
{
    uint64_t selectors = 0;
    uint32_t zero = 0, is_volume_mount = 0, is_volume_mount_fixed = 0;

    char *uuid = get_cnt_uuid_buf();
    if (!uuid) {
        bpf_printk("[BUG] could not get container UUID buffer");
        return 0;
    }

    const struct dentry **dentry_arr;
    if (!(dentry_arr = bpf_map_lookup_elem(&policy_dentry_scratch_map, &zero))) {
        bpf_printk("could not get dentry scratch area");
        return 0;
    }

    if (fill_dentry_array(path, dentry_arr)) {
        // If we couldn't fill the dentry chain for whatever reason, fail open
        bpf_printk("not enforcing policy on path as we couldn't fill the dentry chain");
        return 0;
    }

    char *buf = bpf_map_lookup_elem(&policy_path_buf_map, &zero);
    if (buf == NULL) {
        bpf_printk("could not get path buffer");
        return 0;
    }

    // buf will contain garbage from previous invocations, clear it
    cheap_bzero(buf, POLICY_PATH_MAX * 2);

    // Get volume mounts map. This can be NULL in non-k8s envs.
    void *volume_mounts_map = bpf_map_lookup_elem(&cs_set__volume_mounts, uuid);

    long size = 0;
    for (int i = POLICY_PATH_MAX_COMPONENTS - 1; i >= 0; i--) {
        const struct dentry *dentry = dentry_arr[i];
        if (dentry == NULL)
            continue;

        // Lookup volume mounts
        if (volume_mounts_map != NULL) {
            uint8_t *match = bpf_map_lookup_elem(volume_mounts_map, buf);
            if (match != NULL) {
                POLICY_DBG("[SELECTOR-IGNORE-VOLUME-MOUNTS] %s", buf);
                is_volume_mount = 1;
            }
        }

        // Do the selector lookup
        uint64_t *selectors_recur = bpf_map_lookup_elem(&sf_rcr__file__target_file_path, buf);
        if (selectors_recur != NULL) {
            POLICY_DBG("[SELECTOR-PATH-LOOKUP-RECUR] %s -> %x", buf, *selectors_recur);
            selectors |= *selectors_recur;
        } else {
            POLICY_DBG("[SELECTOR-PATH-LOOKUP-RECUR-NOEXIST] %s", buf);
        }

        // Only check the single wildcard paths when we've built all but the
        // last component of the path
        if (i == 0) {
            uint64_t *selectors_single = bpf_map_lookup_elem(&sf_sgl__file__target_file_path, buf);
            if (selectors_single != NULL) {
                POLICY_DBG("[SELECTOR-PATH-LOOKUP-SINGLE] %s -> %x", buf, *selectors_single);
                selectors |= *selectors_single;
            } else {
                POLICY_DBG("[SELECTOR-PATH-LOOKUP-SINGLE-NOEXIST] %s", buf);
            }
        }

        // Selector lookup done, read the next component of the path
        struct qstr component = BPF_CORE_READ(dentry, d_name);
        if (size + component.len + 1 > POLICY_PATH_MAX) {
            bpf_printk("path under construction is too long: %s", buf);
            return 0;
        }

        buf[size & POLICY_PATH_MAX_INDEX_MASK] = '/';
        size = (size + 1) & POLICY_PATH_MAX_INDEX_MASK;

        int ret = bpf_probe_read_kernel_str(buf + (size & POLICY_PATH_MAX_INDEX_MASK),
                                            POLICY_PATH_MAX > size ? POLICY_PATH_MAX - size : 0,
                                            (void *) component.name);

        if (ret > 0) {
            size += ((ret - 1) & POLICY_PATH_MAX_INDEX_MASK);
        } else {
            bpf_printk("could not read d_name at %p, current path %s", component.name, buf);
            return 0;
        }
    }

    // Path is completely constructed, now we check the "fixed" path selectors
    // map now (i.e. path selector fields without a wildcard)
    uint64_t *selectors_fixed = bpf_map_lookup_elem(&sf_fxd__file__target_file_path, buf);
    if (selectors_fixed != NULL) {
        POLICY_DBG("[SELECTOR-PATH-LOOKUP-FIXED] %s -> %x", buf, *selectors_fixed);
        selectors |= *selectors_fixed;
    } else {
        POLICY_DBG("[SELECTOR-PATH-LOOKUP-SINGLE-NOEXIST] %s", buf);
    }

    // And finally, the dontcare selectors
    uint64_t *lookup_dc = bpf_map_lookup_elem(&sf_dc__file__target_file_path, &zero);
    if (!lookup_dc) {
        bpf_printk("[BUG] could not lookup dc value for path");
        return 0; // Fail open in this case
    }
    POLICY_DBG("[SELECTOR-PATH-LOOKUP-DONTCARE] %s -> %x", buf, *lookup_dc);
    selectors |= *lookup_dc;

    POLICY_DBG("[SELECTORS-AFTER] path -> %x", selectors);

    // Lookup volume files
    if (volume_mounts_map != NULL) {
        uint8_t *match = bpf_map_lookup_elem(volume_mounts_map, buf);
        if (match != NULL) {
            POLICY_DBG("[SELECTOR-IGNORE-VOLUME-MOUNTS-FIXED] %s", buf);
            is_volume_mount = 1;
            is_volume_mount_fixed = 1;
        }
    }

    if (is_volume_mount) {
        uint64_t *ignore_volume_mounts_bitmap =
            bpf_map_lookup_elem(&sf__file__ignore_volume_mounts, &zero);
        if (ignore_volume_mounts_bitmap != NULL) {
            selectors &= ~(*ignore_volume_mounts_bitmap);
        } else {
            bpf_printk("[BUG] is_volume_mount: map value NULL");
        }
        POLICY_DBG("[SELECTORS-AFTER] is_volume_mount -> %x", selectors);
    }

    // If this is a file and the volume mount matches exactly
    // the file path, then check for ignoreVolumeFiles ignores.
    umode_t mode = BPF_CORE_READ(path, dentry, d_inode, i_mode);
    if (is_volume_mount_fixed && !S_ISDIR(mode)) {
        uint64_t *ignore_volume_files_bitmap =
            bpf_map_lookup_elem(&sf__file__ignore_volume_files, &zero);
        if (ignore_volume_files_bitmap != NULL) {
            selectors &= ~(*ignore_volume_files_bitmap);
        } else {
            bpf_printk("[BUG] is_volume_mount_fixed: map value NULL");
        }
        POLICY_DBG("[SELECTORS-AFTER] is_volume_mount_fixed -> %x", selectors);
    }

    return selectors;
}

static int match_field(void *itemval, void *policy_map, uint64_t *selectors)
{
    uint64_t *lookup = bpf_map_lookup_elem(policy_map, itemval);

    if (lookup != NULL) {
        *selectors = *lookup;
        POLICY_DBG("[SELECTOR-LOOKUP] {lookup: %x}", *lookup);
    } else {
        *selectors = 0;
        POLICY_DBG2("[SELECTOR-LOOKUP-NO-EXIST]");
    }

    return 0;
}

static int match_field_bool(bool val, void *map, uint64_t *selectors)
{
    uint64_t *lookup = bpf_map_lookup_elem(map, &(int){0});
    if (lookup != NULL) {
        uint64_t result = *lookup;
        if (!val)
            result = ~result;

        *selectors = result;
        POLICY_DBG("[SELECTOR-LOOKUP] {lookup: %x}", *lookup);
    } else {
        *selectors = 0;
        POLICY_DBG2("[BUG] lookup bool field at index 0");
    }

    return 0;
}

// TODO(rhysre): This code is almost a duplicate of the code in
// match_ctr_state_single_wild. Common logic needs to be pulled out such that
// the container state matching functions take values instead of uuid maps in
// order to not repeat this logic.
static int match_field_string_wild(void *val,
                                   void *policy_map_fixed,
                                   void *policy_map_wild,
                                   uint64_t *selectors)
{
    // Perform the "fixed" (non-wildcard) lookup first
    if (match_field(val, policy_map_fixed, selectors) == -1) {
        bpf_printk("[BUG] Fixed lookup for wildcard item failed");
        return -1;
    }

    char *scratch = bpf_map_lookup_elem(&scratch_map, &(uint32_t){0});
    if (!scratch) {
        bpf_printk("[BUG] Could not get scratch space");
        return -1;
    }

    cheap_bzero(scratch, KEY_STRING_SIZE);
    bpf_probe_read_kernel_str(scratch, KEY_STRING_SIZE, val);
    for (int i = MAX_WILDCARD_MATCH_SIZE - 1; i >= 0; i--) {
        scratch[i] = '\0';
        uint64_t *lookup_wc = bpf_map_lookup_elem(policy_map_wild, scratch);
        if (lookup_wc) {
            POLICY_DBG("[SELECTOR-WC-LOOKUP] {str: %s, val: %x}", scratch, *lookup_wc);
            *selectors |= *lookup_wc;
        }
    }

    return 0;
}

static int match_node_state_single_fixed(void *policy_map, void *state_map, uint64_t *selectors)
{
    void *itemval = bpf_map_lookup_elem(state_map, &(int){0});
    if (!itemval) {
        bpf_printk("[BUG] Could not get node state");
        return -1;
    }

    return match_field(itemval, policy_map, selectors);
}

static int
match_ctr_state_single_fixed(void *uuid, void *state_map, void *policy_map, uint64_t *selectors)
{
    void *item = bpf_map_lookup_elem(state_map, uuid);

    if (item) {
        POLICY_DBG("[SELECTOR-UUID-LOOKUP] {uuid: %s, itemval: %s}", uuid, item);
        match_field(item, policy_map, selectors);
    } else {
        POLICY_DBG2("[SELECTOR-UUID-LOOKUP-FAIL]");
    }

    return 0;
}

static int match_ctr_state_single_wild(
    void *uuid, void *state_map, void *policy_map_fixed, void *policy_map_wild, uint64_t *selectors)
{
    // Perform the "fixed" (non-wildcard) lookup first
    if (match_ctr_state_single_fixed(uuid, state_map, policy_map_fixed, selectors) == -1) {
        bpf_printk("[BUG] Fixed lookup for wildcard item failed");
        return -1;
    }

    void *item = bpf_map_lookup_elem(state_map, uuid);
    if (item) {
        char *scratch = bpf_map_lookup_elem(&scratch_map, &(uint32_t){0});
        if (!scratch) {
            bpf_printk("[BUG] Could not get scratch space");
            return -1;
        }

        cheap_bzero(scratch, KEY_STRING_SIZE);

        bpf_probe_read_kernel_str(scratch, KEY_STRING_SIZE, item);
        for (int i = MAX_WILDCARD_MATCH_SIZE - 1; i >= 0; i--) {
            scratch[i] = '\0';
            uint64_t *lookup_wc = bpf_map_lookup_elem(policy_map_wild, scratch);
            if (lookup_wc) {
                POLICY_DBG("[SELECTOR-WC-LOOKUP] {str: %s, val: %x}", scratch, *lookup_wc);
                *selectors |= *lookup_wc;
            }
        }
    }

    return 0;
}

static int match_ctr_state_multi_wild(
    void *uuid, void *state_map, void *policy_map_fixed, void *policy_map_wild, uint64_t *selectors)
{
    void *values_map = bpf_map_lookup_elem(state_map, uuid);
    if (!values_map) {
        return 0;
    }

    char *scratch = bpf_map_lookup_elem(&scratch_map, &(uint32_t){0});
    if (!scratch) {
        bpf_printk("[BUG] Could not get scratch space");
        return -1;
    }

    // HACK: due to LLVM and BPF verifier issues
    //
    // We can't use the variable i in the call to bpf_map_lookup_elem below.
    // This is because passing the address of a variable allocated on the BPF
    // stack to a helper clobbers all bounds info associated with it
    // (https://elixir.bootlin.com/linux/v6.2.7/source/kernel/bpf/verifier.c#L5572)
    // as the verifier isn't smart enough to distinguish between helpers that
    // clobber data and those that simply read data. This is a problem because
    // the variable i is the only state changing between loop iterations, which
    // is what the verifier uses to detect infinite loops (if exploration
    // reaches a state that's exactly the same as one it's seen before, it
    // rejects the program as containing an infinite loop). A simple reproduction
    // of this bug is as follows:
    //
    // SEC("tp/syscalls/sys_enter_write")
    // int prog(void *ctx)
    // {
    //     for (int i = 0; i < 10; i++) {
    //         bpf_printk("%p", &i);
    //     }
    //
    //     return 0;
    // }
    //
    // As of Linux 5.15, the verifier will incorrectly reject this program as
    // containing an unbounded loop:
    //
    // ; bpf_printk("%p", &i);
    // 5: (18) r1 = 0xffff908b89dbeb10
    // 7: (b7) r2 = 3
    // 8: (85) call bpf_trace_printk#6
    //  R0=inv(id=0) R1_w=map_value(id=0,off=0,ks=4,vs=3,imm=0) R2_w=inv3 R3_w=fp-4 R6=invP9 R10=fp0
    //  fp-8=mmmm????
    // last_idx 8 first_idx 9
    // regs=4 stack=0 before 7: (b7) r2 = 3
    // ; for (int i = 0; i < 10; i++) {
    // infinite loop detected at insn 9
    // processed 49 insns (limit 1000000) max_states_per_insn 1 total_states 2 peak_states 2
    // mark_read 1
    //
    // This could be fixed by maintaining a list of helpers that are guaranteed
    // not to clobber the passed in data (e.g bpf_map_lookup_elem), and the
    // sleep-deprived author of this comment is pondering sending a patch to
    // LKML to do exactly that.
    //
    // Now, one might think that we could fix this by simply forcing the loop
    // to be unrolled with #pragma unroll (in which case there will be no loop
    // from the verifier's perspective as there are no back edges), however in
    // doing so, we hit an LLVM issue. If #pragma unroll is applied to this
    // loop, LLVM will refuse to unroll it with the following error:
    //
    // ./probes/headers/policy.h:592:5: error: loop not unrolled: the optimizer
    // was unable to perform the requested transformation; the transformation
    // might be disabled or specified as part of an unsupported transformation
    // ordering [-Werror,-Wpass-failed=transform-warning]
    //
    //  for (int i = 0; i < UUID_MAP_STRING_ARRAY_INNER_SIZE; i++) {
    //  ^
    //
    // This error is generated, as, when unrolling the loop, LLVM attempts to
    // inline the loop counter variable i, which is incompatible with taking
    // its address (as is done in the bpf_map_lookup_elem_call). Upon being
    // inlined, the variable no longer exists anywhere and thus can't be
    // assigned an address. This issue can be seen when compiling code for any
    // target, for example try compiling the following userspace C application
    // with clang -O2 <source>, and the same issue will be encountered:
    //
    // #include <stdio.h>
    //
    // int main()
    // {
    // #pragma unroll
    //     for (int i = 0; i < 10; i++) {
    //         printf("%p", &i);
    //     }
    //
    //     return 0;
    // }
    //
    // Because of these two issues, we're left with the rather ugly (but
    // working) hack of maintaining a separate loop variable _i, which is used
    // in the call to bpf_map_lookup_elem, leaving i untouched (and its bounds
    // information intact).
    //
    // We also apply #pragma unroll to make certain the loop is unrolled.
    // Although strictly speaking, this is unnecessary, as the existence of i
    // will ensure the verifier recognizes the loop as bounded, I wouldn't put
    // it past an LLVM pass in the future to recognize that i is unused and
    // optimize it out, while at the same time not unrolling the loop (which
    // would result in the loop being detected as infinite). #pragma unroll
    // negates this possibility by ensuring the loop is always unrolled.
    volatile int _i = -1;
#pragma unroll
    for (int i = 0; i < UUID_MAP_STRING_ARRAY_INNER_SIZE; i++) {
        _i += 1;

        char *item = bpf_map_lookup_elem(values_map, (const void *) &_i);
        if (!item)
            continue;

        if (item[0] == '\0')
            break; // Empty string, no more items

        // Perform the "fixed" (non-wildcard) lookup first
        uint64_t s_fxd = 0;
        POLICY_DBG("[FIXED-MULTI-WC-LOOKUP] %d / %s", _i, item);
        match_field(item, policy_map_fixed, &s_fxd);
        *selectors |= s_fxd;

        // Now the wildcard logic
        cheap_bzero(scratch, KEY_STRING_SIZE);
        bpf_probe_read_kernel_str(scratch, KEY_STRING_SIZE, item);
        for (int j = MAX_WILDCARD_MATCH_SIZE - 1; j >= 0; j--) {
            scratch[j] = '\0';
            uint64_t *lookup_wc = bpf_map_lookup_elem(policy_map_wild, scratch);
            if (lookup_wc) {
                POLICY_DBG("[SELECTOR-WC-LOOKUP] {str: %s, val: %x}", scratch, *lookup_wc);
                *selectors |= *lookup_wc;
            }
        }
    }

    return 0;
}

static int match_field_path(const struct path *path,
                            void *recursive_map,
                            void *single_map,
                            void *fixed_map,
                            uint64_t *selectors)
{
    uint32_t zero = 0;

    const struct dentry **dentry_arr;
    if (!(dentry_arr = bpf_map_lookup_elem(&policy_dentry_scratch_map, &zero))) {
        bpf_printk("could not get dentry scratch area");
        return 0;
    }

    if (fill_dentry_array(path, dentry_arr)) {
        // If we couldn't fill the dentry chain for whatever reason, fail open
        bpf_printk("not enforcing policy on path as we couldn't fill the dentry chain");
        return 0;
    }

    char *buf = bpf_map_lookup_elem(&policy_path_buf_map, &zero);
    if (buf == NULL) {
        bpf_printk("could not get path buffer");
        return 0;
    }

    cheap_bzero(buf, POLICY_PATH_MAX * 2);

    long size = 0;
    for (int i = POLICY_PATH_MAX_COMPONENTS - 1; i >= 0; i--) {
        const struct dentry *dentry = dentry_arr[i];
        if (dentry == NULL)
            continue;

        // Do the selector lookup
        uint64_t *selectors_recur = bpf_map_lookup_elem(recursive_map, buf);
        if (selectors_recur != NULL) {
            POLICY_DBG("[SELECTOR-PATH-LOOKUP-RECUR] %s -> %x", buf, *selectors_recur);
            *selectors |= *selectors_recur;
        } else {
            POLICY_DBG("[SELECTOR-PATH-LOOKUP-RECUR-NOEXIST] %s", buf);
        }

        // Only check the single wildcard paths when we've built all but the
        // last component of the path
        if (i == 0) {
            uint64_t *selectors_single = bpf_map_lookup_elem(single_map, buf);
            if (selectors_single != NULL) {
                POLICY_DBG("[SELECTOR-PATH-LOOKUP-SINGLE] %s -> %x", buf, *selectors_single);
                *selectors |= *selectors_single;
            } else {
                POLICY_DBG("[SELECTOR-PATH-LOOKUP-SINGLE-NOEXIST] %s", buf);
            }
        }

        // Selector lookup done, read the next component of the path
        struct qstr component = BPF_CORE_READ(dentry, d_name);
        if (size + component.len + 1 > POLICY_PATH_MAX) {
            bpf_printk("path under construction is too long: %s", buf);
            return 0;
        }

        buf[size & POLICY_PATH_MAX_INDEX_MASK] = '/';
        size = (size + 1) & POLICY_PATH_MAX_INDEX_MASK;

        int ret = bpf_probe_read_kernel_str(buf + (size & POLICY_PATH_MAX_INDEX_MASK),
                                            POLICY_PATH_MAX > size ? POLICY_PATH_MAX - size : 0,
                                            (void *) component.name);

        if (ret > 0) {
            size += ((ret - 1) & POLICY_PATH_MAX_INDEX_MASK);
        } else {
            bpf_printk("could not read d_name at %p, current path %s", component.name, buf);
            return 0;
        }
    }

    // Path is completely constructed, now we check the "fixed" path selectors
    // map now (i.e. path selector fields without a wildcard)
    uint64_t *selectors_fixed = bpf_map_lookup_elem(fixed_map, buf);
    if (selectors_fixed != NULL) {
        POLICY_DBG("[SELECTOR-PATH-LOOKUP-FIXED] %s -> %x", buf, *selectors_fixed);
        *selectors |= *selectors_fixed;
    } else {
        POLICY_DBG("[SELECTOR-PATH-LOOKUP-SINGLE-NOEXIST] %s", buf);
    }

    return 0;
}

static int match_dontcare(void *dc_map, uint64_t *selectors)
{
    uint64_t *val = bpf_map_lookup_elem(dc_map, &(uint32_t){0});
    if (!val) {
        bpf_printk("[BUG] Could not get dontcare value");
        return -1;
    }

    POLICY_DBG("[DONTCARE-LOOKUP] {val: %x}", *val);
    *selectors = *val;
    return 0;
}

// Cut out early for performance reasons if the selector set is empty, also
// makes debug output easier to follow
#define RET_IF_0                                                                                   \
    if (selectors == 0) {                                                                          \
        bpf_map_update_elem(&cur_sel_map, &(int){0}, &selectors, BPF_ANY);                         \
        return 0;                                                                                  \
    }

#define MATCH_DONTCARE(_ns, _name, _val)                                                           \
    do {                                                                                           \
        if (match_dontcare(&sf_dc__##_ns##__##_name, &_val) == -1) {                               \
            bpf_printk("[BUG] dontcare item match failed for %s, see logs above", #_name);         \
            return 0; /* Fail open */                                                              \
        }                                                                                          \
        RET_IF_0                                                                                   \
    } while (0)

#define MATCH(_ns, _name, _val)                                                                    \
    do {                                                                                           \
        uint64_t s = 0, s_dc = 0;                                                                  \
        POLICY_DBG("[START-ITEM-MATCH] {ns: %s, name: %s}", #_ns, #_name);                         \
        if (match_field(_val, &sf__##_ns##__##_name, &s) == -1) {                                  \
            bpf_printk("[BUG] item match failed for %s, see logs above", #_name);                  \
            return 0; /* Fail open */                                                              \
        }                                                                                          \
        MATCH_DONTCARE(_ns, _name, s_dc);                                                          \
        selectors &= (s | s_dc);                                                                   \
        POLICY_DBG("[SELECTORS-AFTER] {item: %s, selectors: %x}", #_name, selectors);              \
        RET_IF_0                                                                                   \
    } while (0)

#define MATCH_FIELD_PATH(_ns, _name, _val)                                                         \
    do {                                                                                           \
        uint64_t s = 0, s_dc = 0;                                                                  \
        POLICY_DBG("[START-ITEM-MATCH-PATH] {ns: %s, name: %s}", #_ns, #_name);                    \
        if (match_field_path(_val, &sf_rcr__##_ns##__##_name, &sf_sgl__##_ns##__##_name,           \
                             &sf_fxd__##_ns##__##_name, &s) == -1) {                               \
            bpf_printk("[BUG] item match failed for %s, see logs above", #_name);                  \
            return 0; /* Fail open */                                                              \
        }                                                                                          \
        MATCH_DONTCARE(_ns, _name, s_dc);                                                          \
        selectors &= (s | s_dc);                                                                   \
        POLICY_DBG("[SELECTORS-AFTER] {item: %s, selectors: %x}", #_name, selectors);              \
        RET_IF_0                                                                                   \
    } while (0)

#define MATCH_FIELD_BOOL(_ns, _name, _val)                                                         \
    do {                                                                                           \
        uint64_t s = 0, s_dc = 0;                                                                  \
        POLICY_DBG("[START-ITEM-MATCH-BOOL] {ns: %s, name: %s}", #_ns, #_name);                    \
        if (match_field_bool(_val, &sf__##_ns##__##_name, &s) == -1) {                             \
            bpf_printk("[BUG] item match failed for %s, see logs above", #_name);                  \
            return 0; /* Fail open */                                                              \
        }                                                                                          \
        MATCH_DONTCARE(_ns, _name, s_dc);                                                          \
        selectors &= (s | s_dc);                                                                   \
        POLICY_DBG("[SELECTORS-AFTER] {item: %s, selectors: %x}", #_name, selectors);              \
        RET_IF_0                                                                                   \
    } while (0)

#define MATCH_FIELD_STRING_WILD(_ns, _name, _val)                                                  \
    do {                                                                                           \
        uint64_t s = 0, s_dc = 0;                                                                  \
        POLICY_DBG("[START-ITEM-MATCH-STRING-WC] {ns: %s, name: %s}", #_ns, #_name);               \
        if (match_field_string_wild(_val, &sf__##_ns##__##_name, &sf_wc__##_ns##__##_name, &s) ==  \
            -1) {                                                                                  \
            bpf_printk("[BUG] item match failed for %s, see logs above", #_name);                  \
            return 0; /* Fail open */                                                              \
        }                                                                                          \
        MATCH_DONTCARE(_ns, _name, s_dc);                                                          \
        selectors &= (s | s_dc);                                                                   \
        POLICY_DBG("[SELECTORS-AFTER] {item: %s, selectors: %x}", #_name, selectors);              \
        RET_IF_0                                                                                   \
    } while (0)

#define MATCH_NODE_STATE_SINGLE_FIXED(_ns, _name)                                                  \
    do {                                                                                           \
        uint64_t s = 0, s_dc = 0;                                                                  \
        POLICY_DBG("[START-ITEM-MATCH-HOST-INFO] {ns: %s, name: %s}", #_ns, #_name);               \
        if (match_node_state_single_fixed(&sf__##_ns##__##_name, &ns_str__##_name, &s) == -1) {    \
            bpf_printk("[BUG] item match failed for %s, see logs above", #_name);                  \
            return 0; /* Fail open */                                                              \
        }                                                                                          \
        MATCH_DONTCARE(_ns, _name, s_dc);                                                          \
        selectors &= (s | s_dc);                                                                   \
        POLICY_DBG("[SELECTORS-AFTER] {item: %s, selectors: %x}", #_name, selectors);              \
        RET_IF_0                                                                                   \
    } while (0)

#define MATCH_CTR_STATE_SINGLE_FIXED(_ns, _name)                                                   \
    do {                                                                                           \
        uint64_t s = 0, s_dc = 0;                                                                  \
        POLICY_DBG("[START-ITEM-MATCH-CTR] {ns: %s, name: %s}", #_ns, #_name);                     \
        if (match_ctr_state_single_fixed(uuid, &cs_str__##_name, &sf__##_ns##__##_name, &s) ==     \
            -1) {                                                                                  \
            bpf_printk("[BUG] ctr item match failed for %s, see logs above", #_name);              \
            return 0; /* Fail open */                                                              \
        }                                                                                          \
        MATCH_DONTCARE(_ns, _name, s_dc);                                                          \
        selectors &= (s | s_dc);                                                                   \
        POLICY_DBG("[SELECTORS-AFTER] {item: %s, selectors: %x}", #_name, selectors);              \
        RET_IF_0                                                                                   \
    } while (0)

#define MATCH_CTR_STATE_SINGLE_WILD(_ns, _name)                                                    \
    do {                                                                                           \
        uint64_t s = 0, s_dc = 0;                                                                  \
        POLICY_DBG("[START-ITEM-MATCH-CTR-SINGLE-WILD] {ns: %s, name: %s}", #_ns, #_name);         \
        if (match_ctr_state_single_wild(uuid, &cs_str__##_name, &sf__##_ns##__##_name,             \
                                        &sf_wc__##_ns##__##_name, &s) == -1) {                     \
            bpf_printk("[BUG] ctr item match failed for wc item %s, see logs above", #_name);      \
            return 0; /* Fail open */                                                              \
        }                                                                                          \
        MATCH_DONTCARE(_ns, _name, s_dc);                                                          \
        selectors &= (s | s_dc);                                                                   \
        POLICY_DBG("[SELECTORS-AFTER] {item: %s, selectors: %x}", #_name, selectors);              \
        RET_IF_0                                                                                   \
    } while (0)

#define MATCH_CTR_STATE_MULTI_WILD(_ns, _name)                                                     \
    do {                                                                                           \
        uint64_t s = 0, s_dc = 0;                                                                  \
        POLICY_DBG("[START-ITEM-MATCH-CTR-MULTI-WILD] {ns: %s, name: %s}", #_ns, #_name);          \
        if (match_ctr_state_multi_wild(uuid, &cs_array__##_name, &sf__##_ns##__##_name,            \
                                       &sf_wc__##_ns##__##_name, &s) == -1) {                      \
            bpf_printk("[BUG] ctr item match failed for wc item %s, see logs above", #_name);      \
            return 0; /* Fail open */                                                              \
        }                                                                                          \
        MATCH_DONTCARE(_ns, _name, s_dc);                                                          \
        selectors &= (s | s_dc);                                                                   \
        POLICY_DBG("[SELECTORS-AFTER] {item: %s, selectors: %x}", #_name, selectors);              \
        RET_IF_0                                                                                   \
    } while (0)

static uint64_t get_selectors_op(enum policy_ns ns, uint64_t operation)
{
    uint64_t selectors = FULL_BITSET;

    switch (ns) {
    case POLICY_NS__FILE:
        MATCH(file, operation, &operation);
        break;
    default:
        // POLICY_NS__PROCESS
        MATCH(process, operation, &operation);
    }

    return selectors;
}

static uint64_t get_selectors_process(const struct task_struct *task)
{
    uint64_t selectors = FULL_BITSET;

    struct tty_struct *tty = BPF_CORE_READ(task, group_leader, signal, tty);
    uint16_t major = BPF_CORE_READ(tty, driver, major);
    uint16_t minor = BPF_CORE_READ(tty, driver, minor_start) + BPF_CORE_READ(tty, index);
    (void) minor;

    bool interactive = (major != 0);
    MATCH_FIELD_BOOL(process, session_leader_interactive, interactive);

    // The match functions assume a 512 byte buffer is passed to them as that's
    // the key size of the policy maps and the value size of the state maps. In
    // order to use the same code without adding a bunch of size logic, just
    // read stuff to be matched here into a 512 byte buffer and pass it in.
    void *vbm = bpf_map_lookup_elem(&val_buf_map, &(int){0});
    if (!vbm) {
        bpf_printk("[BUG] could not lookup in val_buf_map");
        return 0;
    }

    // TODO(rhysre) This call is expensive and should be in a tail call
    cheap_bzero(vbm, 512);

    // We have to cast vbm to "pointer to array of 16 char" as
    // BPF_CORE_READ_STR_INTO uses sizeof(*<first parameter>) to determine the
    // size to pass to bpf_probe_read_kernel_str
    BPF_CORE_READ_STR_INTO((char(*)[sizeof(task->comm)]) vbm, task, comm);
    MATCH_FIELD_STRING_WILD(process, process_name, vbm);

    return selectors;
}

static uint64_t get_selectors_process_executable(const struct path *path)
{
    uint64_t selectors = FULL_BITSET;
    MATCH_FIELD_PATH(process, process_executable, path);
    return selectors;
}

// The selector matching logic on items that support wildcards (e.g.
// kubernetesPodName) and _in particular_ items that support wildcards and
// have a one-to-many relationship with a pod (e.g. kubernetesPodLabel) is
// very verifier-heavy. We therefore split the logic into a number of different
// tail calls, defined with the TAIL_CALL macro. When performed in a BPF
// subprogram (i.e. a non-inlined function), tail calls only replace the
// current stack frame, so from the point of view of the caller,
// get_selectors_common is just a single function call that returns a uint64_t.
//
// NOTE: It is critical to prevent inlining of the BPF subprogram wherever this
// "tail call stack frame elimination" effect is required. A directive to the
// compiler usually does the trick (but in rare cases, that may still fail and
// hopefully this note can help diagnose such failures in the future).
//
// LSM BPF programs need a BTF id specified or else loading them will fail with
// -EINVAL
// clang-format off
#define TAIL_CALL(n, body)                                                                         \
SEC("lsm/path_chmod")                                                                              \
static int path_chmod_tail_call##n(void *ctx) body(path_chmod)                                     \
                                                                                                   \
SEC("lsm/path_mknod")                                                                              \
static int path_mknod_tail_call##n(void *ctx) body(path_mknod)                                     \
                                                                                                   \
SEC("lsm/file_open")                                                                               \
static int file_open_tail_call##n(void *ctx) body(file_open)                                       \
                                                                                                   \
SEC("lsm/path_truncate")                                                                           \
static int path_truncate_tail_call##n(void *ctx) body(path_truncate)                               \
                                                                                                   \
SEC("lsm/path_rename")                                                                             \
static int path_rename_tail_call##n(void *ctx) body(path_rename)                                   \
                                                                                                   \
SEC("lsm/path_link")                                                                               \
static int path_link_tail_call##n(void *ctx) body(path_link)                                       \
                                                                                                   \
SEC("lsm/path_unlink")                                                                             \
static int path_unlink_tail_call##n(void *ctx) body(path_unlink)                                   \
                                                                                                   \
SEC("lsm/task_alloc")                                                                              \
static int task_alloc_tail_call##n(void *ctx) body(task_alloc)                                     \
                                                                                                   \
SEC("lsm/bprm_check_security")                                                                     \
static int bprm_check_security_tail_call##n(void *ctx) body(bprm_check_security)                   \
                                                                                                   \
SEC("tp_btf/sched_process_fork")                                                                   \
static int sched_process_fork_tail_call##n(void *ctx) body(sched_process_fork)                     \
                                                                                                   \
SEC("tp_btf/sched_process_exec")                                                                   \
static int sched_process_exec_tail_call##n(void *ctx) body(sched_process_exec)
// clang-format on

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 8);
} tc_map_path_chmod SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 8);
} tc_map_path_mknod SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 8);
} tc_map_file_open SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 8);
} tc_map_path_truncate SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 8);
} tc_map_path_rename SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 8);
} tc_map_path_link SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 8);
} tc_map_path_unlink SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 8);
} tc_map_task_alloc SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 8);
} tc_map_bprm_check_security SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 8);
} tc_map_sched_process_fork SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 8);
} tc_map_sched_process_exec SEC(".maps");

// Store the current policy namespace here between tail calls
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 1);
} cur_policy_ns_map SEC(".maps");

// Returns a _partial_ bitset that is the result of looking up all selector
// fields that are common to all operations. This function is heavy in terms of
// verifier states and should only be called once in each LSM probe, with the
// result logical AND'ed into other partial bitsets to obtain the final
// selector bitset.
//
// These are the cheapest match operations, just one map lookup per match
// and that's it. They easilly all fit inside one verifier run.
//
// kubernetesPodName and (especially) kubernetesPodLabel are
// _much_ more expensive (several times all these combined). They are each
// in their own tail call as a result.
//
// NOTE: This is the entry BPF function to a series of tail calls (0, 1).
//
// It MUST be declared NOINLINE to prevent the compiler from inlining it.
// If inlining takes place, then the tail calls will take over the parent
// (caller of this function) stack frame and break the selector return logic.
//
// This function is called purely for side-effects, the return value is not
// used and will always be zero. This is done to work within the recent
// BPF verifier constraints (return values from tail calls are checked).
// The selectors value is instead transmitted out-of-band by being written
// to the `cur_sel_map' BPF map. The callers can retrieve it after the call
// by reading it from that per-CPU map.
#define GET_SELECTORS_COMMON(tail_call_type)                                                       \
    static NOINLINE uint64_t get_selectors_common_##tail_call_type(enum policy_ns ns, void *ctx)   \
    {                                                                                              \
        uint64_t selectors = FULL_BITSET;                                                          \
                                                                                                   \
        char *uuid = get_cnt_uuid_buf();                                                           \
        if (!uuid) {                                                                               \
            bpf_printk("[BUG] Could not get container UUID buffer");                               \
            return 0; /* Fail open */                                                              \
        }                                                                                          \
                                                                                                   \
        switch (ns) {                                                                              \
        case POLICY_NS__FILE:                                                                      \
            MATCH_CTR_STATE_SINGLE_FIXED(file, container_image_name);                              \
            MATCH_CTR_STATE_SINGLE_FIXED(file, container_image_full_name);                         \
            MATCH_CTR_STATE_SINGLE_FIXED(file, container_image_tag);                               \
            MATCH_CTR_STATE_SINGLE_FIXED(file, kubernetes_namespace);                              \
            MATCH_NODE_STATE_SINGLE_FIXED(file, kubernetes_cluster_name);                          \
            MATCH_NODE_STATE_SINGLE_FIXED(file, kubernetes_cluster_id);                            \
            break;                                                                                 \
        case POLICY_NS__PROCESS:                                                                   \
            MATCH_CTR_STATE_SINGLE_FIXED(process, container_image_name);                           \
            MATCH_CTR_STATE_SINGLE_FIXED(process, container_image_full_name);                      \
            MATCH_CTR_STATE_SINGLE_FIXED(process, container_image_tag);                            \
            MATCH_CTR_STATE_SINGLE_FIXED(process, kubernetes_namespace);                           \
            MATCH_NODE_STATE_SINGLE_FIXED(process, kubernetes_cluster_name);                       \
            MATCH_NODE_STATE_SINGLE_FIXED(process, kubernetes_cluster_id);                         \
            break;                                                                                 \
        default:                                                                                   \
            bpf_printk("[BUG] unknown policy namespace");                                          \
        }                                                                                          \
                                                                                                   \
        bpf_map_update_elem(&cur_sel_map, &(int){0}, &selectors, BPF_ANY);                         \
        bpf_map_update_elem(&cur_policy_ns_map, &(int){0}, &ns, BPF_ANY);                          \
                                                                                                   \
        bpf_tail_call(ctx, &tc_map_##tail_call_type, 0);                                           \
        bpf_printk("[BUG] bpf_tail_call (tail call 0) failed");                                    \
                                                                                                   \
        ALWAYS_RETURN_0_NO_PROPAGATE                                                               \
    }

GET_SELECTORS_COMMON(path_chmod)
GET_SELECTORS_COMMON(path_mknod)
GET_SELECTORS_COMMON(file_open)
GET_SELECTORS_COMMON(path_truncate)
GET_SELECTORS_COMMON(path_rename)
GET_SELECTORS_COMMON(path_link)
GET_SELECTORS_COMMON(path_unlink)
GET_SELECTORS_COMMON(task_alloc)
GET_SELECTORS_COMMON(bprm_check_security)
GET_SELECTORS_COMMON(sched_process_fork)
GET_SELECTORS_COMMON(sched_process_exec)

#define MATCH_KUBERNETES_POD_NAME(tail_call_type)                                                  \
    {                                                                                              \
        char *uuid = get_cnt_uuid_buf();                                                           \
        if (!uuid) {                                                                               \
            bpf_printk("[BUG] Could not get container UUID buffer");                               \
            return 0; /* Fail open */                                                              \
        }                                                                                          \
                                                                                                   \
        uint64_t *sel = bpf_map_lookup_elem(&cur_sel_map, &(int){0});                              \
        if (sel == NULL) {                                                                         \
            bpf_printk("[BUG] could not get current selector set");                                \
            return 0; /* Fail open */                                                              \
        }                                                                                          \
        uint64_t selectors = *sel;                                                                 \
                                                                                                   \
        uint32_t *ns = bpf_map_lookup_elem(&cur_policy_ns_map, &(int){0});                         \
        if (ns == NULL) {                                                                          \
            bpf_printk("[BUG] could not get current policy namespace");                            \
            return 0; /* Fail open */                                                              \
        }                                                                                          \
        switch (*ns) {                                                                             \
        case POLICY_NS__FILE:                                                                      \
            MATCH_CTR_STATE_SINGLE_WILD(file, kubernetes_pod_name);                                \
            break;                                                                                 \
        case POLICY_NS__PROCESS:                                                                   \
            MATCH_CTR_STATE_SINGLE_WILD(process, kubernetes_pod_name);                             \
            break;                                                                                 \
        default:                                                                                   \
            bpf_printk("[BUG] unknown policy namespace");                                          \
        }                                                                                          \
                                                                                                   \
        bpf_tail_call(ctx, &tc_map_##tail_call_type, 1);                                           \
        bpf_printk("[BUG] bpf_tail_call (tail call 1) failed");                                    \
                                                                                                   \
        ALWAYS_RETURN_0_NO_PROPAGATE                                                               \
    }

#define MATCH_KUBERNETES_POD_LABEL(tail_call_type)                                                 \
    {                                                                                              \
        char *uuid = get_cnt_uuid_buf();                                                           \
        if (!uuid) {                                                                               \
            bpf_printk("[BUG] Could not get container UUID buffer");                               \
            return 0; /* Fail open */                                                              \
        }                                                                                          \
                                                                                                   \
        uint64_t *sel = bpf_map_lookup_elem(&cur_sel_map, &(int){0});                              \
        if (sel == NULL) {                                                                         \
            bpf_printk("[BUG] could not get current selector set");                                \
            return 0; /* Fail open */                                                              \
        }                                                                                          \
        uint64_t selectors = *sel;                                                                 \
                                                                                                   \
        uint32_t *ns = bpf_map_lookup_elem(&cur_policy_ns_map, &(int){0});                         \
        if (ns == NULL) {                                                                          \
            bpf_printk("[BUG] could not get current policy namespace");                            \
            return 0; /* Fail open */                                                              \
        }                                                                                          \
        switch (*ns) {                                                                             \
        case POLICY_NS__FILE:                                                                      \
            MATCH_CTR_STATE_MULTI_WILD(file, kubernetes_pod_label);                                \
            break;                                                                                 \
        case POLICY_NS__PROCESS:                                                                   \
            MATCH_CTR_STATE_MULTI_WILD(process, kubernetes_pod_label);                             \
            break;                                                                                 \
        default:                                                                                   \
            bpf_printk("[BUG] unknown policy namespace");                                          \
        }                                                                                          \
        /* Transmit the selectors value (out-of-band) to the caller of our parent function */      \
        bpf_map_update_elem(&cur_sel_map, &(int){0}, &selectors, BPF_ANY);                         \
        return 0;                                                                                  \
    }

TAIL_CALL(0, MATCH_KUBERNETES_POD_NAME)
TAIL_CALL(1, MATCH_KUBERNETES_POD_LABEL)

static uint32_t get_actions(uint64_t selectors)
{
    uint32_t ret = 0;

    // HACK: see the comment match_ctr_state_multi_wild above
    int _i = -1;
#pragma unroll
    for (int i = 0; i < MAX_RESPONSES; i++) {
        _i++;
        struct response *r = bpf_map_lookup_elem(&response_map, &_i);
        if (r == NULL)
            continue;

        if ((r->match & selectors) && !(r->exclude & selectors)) {
            POLICY_DBG("[RESPONSE-MATCH] {i: %d, actions: %x}", i, r->actions);
            ret |= r->actions;
        }
    }

    return ret;
}

static inline bool is_tracked_uuid()
{
    char *buf = get_cnt_uuid_buf();
    if (buf == NULL)
        return false;

    return NULL != bpf_map_lookup_elem(&tracked_uuids, buf);
}

#endif // __POLICY_H__
