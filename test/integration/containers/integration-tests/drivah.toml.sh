#!/bin/bash

set -u

cat <<EOF
[container.image]
names = ["${IMAGE_FULL_NAME}"]
tags = ["${IMAGE_TAG}"]

[buildah]
build_flags = [
    "--ignorefile=../../../../.dockerignore-test", "../../../.."
]
EOF
