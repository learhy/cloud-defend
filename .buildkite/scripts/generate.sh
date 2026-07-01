#!/bin/bash
set -euo pipefail
source $(dirname -- "${BASH_SOURCE}";)/utils.sh

for arch in amd64 arm64
do
    BUILD_ARCH=${arch} make generate
done
