#!/usr/bin/env bash

# Licensed to Elasticsearch B.V. under one or more contributor
# license agreements. See the NOTICE file distributed with
# this work for additional information regarding copyright
# ownership. Elasticsearch B.V. licenses this file to you under
# the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

# shellcheck disable=SC2155,SC1083,SC2164
readonly PROGNAME=$(basename $0)
readonly ARGS="$@"

file_exists() {
    [[ -e "$*" ]]
}

is_empty() {
    [[ -z "$*" ]]
}

exit_usage() {
    cat <<EOF
Usage: $PROGNAME [-d] [-k] <initramfs> <kernel image>

Runs the given kernel image in a headless QEMU machine.

OPTIONS:
    -d Wait for a debugger to attach before starting the VM
    -k Attempt to use KVM if available

EXAMPLE:
    $PROGNAME initramfs.cpio linux-image-v5.10
EOF
    exit 1
}

main() {
    local debug
    local kvm_requested
    while getopts "dk" opt; do
        case ${opt} in
            d ) debug="1"
                ;;
            k ) kvm_requested="1"
                ;;
            \? )
                exit_usage
                ;;
        esac
    done
    shift $(( OPTIND - 1))

    local initramfs=$1
    local kernel=$2

    is_empty "$kernel" \
        && exit_usage
    is_empty "$initramfs" \
        && exit_usage

    local extra_args=""
    local bootparams=""

    if [[ $debug == "1" ]]; then
        extra_args+="-s -S"
        bootparams+="nokaslr"
    fi

    file_exists /dev/kvm && [[ $kvm_requested == "1" ]] \
        && extra_args+=" -enable-kvm -cpu host"
    bootparams+=" console=ttyS0 lsm=lockdown,capability,bpf cgroup_no_v1=all"

    "qemu-system-x86_64" \
        -nographic -mem-prealloc -m 768M \
        -kernel "$kernel" \
        -initrd "$initramfs" \
        -append "$bootparams" \
        $extra_args &

    # QEMU ignores SIGINT and just about everything else, run it in the
    # background so we can ctrl-C out of the script
    local qemu_pid=$!
    # shellcheck disable=SC2064
    trap "kill $qemu_pid && exit 1" SIGINT
    wait $qemu_pid
    trap - SIGINT

    return 0
}

main $ARGS
