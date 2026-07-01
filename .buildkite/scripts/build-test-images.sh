#!/bin/bash
set -euo pipefail
source $(dirname -- "${BASH_SOURCE}";)/utils.sh

#Unique tag for this build
export TAG=$(date -u +%F-%H-%M-%S)

###
# Download artifacts that will be copied into images
###
mkdir -p ./artifacts/amd64
download artifacts/amd64/cloud-defend.mock ./

###
# Set up credentials to push to registries
###
printf "%s" "${TEST_GCR_ACCESS_KEY}" | buildah login -u _json_key --password-stdin https://gcr.io

###
# Build images
###

REGISTRY="gcr.io/elastic-security-dev/cni-integration"

IMAGE_FULL_NAME=${REGISTRY}/cloud-defend \
  IMAGE_TAG=${TAG} \
  drivah build --push "./test/integration/containers/cloud-defend"

IMAGE_FULL_NAME=${REGISTRY}/integration-tests \
  IMAGE_TAG=${TAG} \
  drivah build --push "./test/integration/containers/integration-tests"

# Write image details to file
# This file is shared between buildkite steps
cat > images.json << EOL
{
  "images": {
    "gcr": {
       "cloud-defend": "${REGISTRY}/cloud-defend:${TAG}",
       "integration-tests": "${REGISTRY}/integration-tests:${TAG}"
    }
  }
}
EOL
