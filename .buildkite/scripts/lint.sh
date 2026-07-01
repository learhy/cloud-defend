#!/bin/bash
set -euo pipefail
source $(dirname -- "${BASH_SOURCE}";)/utils.sh

download modules/sensor/generated_policy.go .
download modules/sensor/generated_state.go .
download modules/sensor/probes/headers/generated_policy_maps.h .
download modules/sensor/proto/proto_string.go .

download modules/sensor/bpf_bpfel_x86.o .
download modules/sensor/bpf_bpfel_x86.go .
download modules/sensor/bpf_bpfel_arm64.o .
download modules/sensor/bpf_bpfel_arm64.go .

make tidy
git diff --exit-code
make lint

make write-license-headers
git diff --exit-code
