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

# Builds kernels with the correct kconfigs to run on the multi-kernel test
# infrastructure.

readonly KERNEL_OUTPUT_DIR="kernels"
readonly BUILD_ARCHES=(
    "x86_64"
)
readonly BUILD_VERSIONS=(
    "6.1.28"
    "6.1"
    "5.15.111"
    "5.15"
    "5.10.179"
    "5.10.50"
)

exit_error() {
    echo $1
    exit 1
}

build_kernel() {
    local arch=$1
    local src_dir=$2
    local dest=$3

    local make_arch
    local make_cc
    local output_file
    if [[ $arch == "x86_64" ]]
    then
        make_arch="x86_64"
        make_cc="x86_64-linux-gnu-"
        make_target="bzImage"
        output_file="arch/x86/boot/bzImage"
    elif [[ $arch == "aarch64" ]]
    then
        make_arch="arm64" # Linux uses "arm64", others use "aarch64", aargh
        make_cc="aarch64-linux-gnu-"
        make_target="Image"
        output_file="arch/arm64/boot/Image"
    fi

    local customconfig=$PWD/config.custom

    pushd ${src_dir}
    ARCH=${make_arch} make defconfig
    cat $customconfig >> .config
    yes | ARCH=${make_arch} make olddefconfig
    yes | ARCH=${make_arch} CROSS_COMPILE=${make_cc} make ${make_target} -j$(nproc)
    popd

    mv ${src_dir}/${output_file} ${dest}
}

fetch_and_build() {
    local version=$1
    local archive=${KERNEL_OUTPUT_DIR}/src/linux-${version}.tar.xz

    mkdir -p ${KERNEL_OUTPUT_DIR}/src/

    curl -L "https://cdn.kernel.org/pub/linux/kernel/v${version%%.*}.x/linux-${version}.tar.xz" -o "${archive}"
    tar -C $(dirname ${archive}) -axvf ${archive}
    rm ${archive}

    for arch in ${BUILD_ARCHES[@]}; do
        echo "BUILD ${arch}/${version}"
        mkdir -p ${KERNEL_OUTPUT_DIR}/bin/${arch}
        build_kernel \
            ${arch} \
            ${KERNEL_OUTPUT_DIR}/src/linux-${version} \
            ${KERNEL_OUTPUT_DIR}/bin/${arch}/linux-${arch}-${version}
    done
}

main() {
    for version in ${BUILD_VERSIONS[@]}; do
        fetch_and_build $version
    done
}

main
