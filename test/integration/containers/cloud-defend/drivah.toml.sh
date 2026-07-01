#!/bin/bash

set -u

cat <<EOF
[container.image]
names = ["${IMAGE_FULL_NAME}"]
tags = ["${IMAGE_TAG}"]

[container.image.build_args]
ARCH = "amd64"

[buildah]
build_flags = ["../../../.."]
EOF
