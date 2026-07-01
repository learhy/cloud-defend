#!/bin/bash
set -euo pipefail
source $(dirname -- "${BASH_SOURCE}";)/utils.sh

# Set some required variables
WORKFLOW=${WORKFLOW:-dev}
apt-get update && apt-get install -y jq libcap-dev
VERSION=$(jq -r ".elastic.\"cloud-defend\"" versions.json)
if [ "${WORKFLOW}" = "snapshot" ]; then
    VERSION=${VERSION}-SNAPSHOT
elif [ "${WORKFLOW}" != "staging" ]; then
    VERSION=${VERSION}-dev
fi

if [ $BUILD_ARCH = "amd64" ]; then
    make notice
    git diff --exit-code
    VERSION=${VERSION} make dependency-report
    mkdir -p artifacts
    mv dependencies*.csv artifacts/
    download modules/sensor/bpf_bpfel_x86.o .
    download modules/sensor/bpf_bpfel_x86.go .
elif [ $BUILD_ARCH = "arm64" ]; then
    download modules/sensor/bpf_bpfel_arm64.o .
    download modules/sensor/bpf_bpfel_arm64.go .
fi

download modules/sensor/generated_policy.go .
download modules/sensor/generated_state.go .
download modules/sensor/probes/headers/generated_policy_maps.h .
download modules/sensor/proto/proto_string.go .

make build
VERSION=${VERSION} make package

make build-mkt

make build-k8s-toolkit
make build-transport-mock
