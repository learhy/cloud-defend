#!/bin/bash
set -euo pipefail
source $(dirname -- "${BASH_SOURCE}";)/utils.sh

# Delete images older than DAYS_OLD
DAYS_OLD=${DAYS_OLD:-14}
REPOSITORIES=(gcr.io/elastic-security-dev/cni-integration/cloud-defend gcr.io/elastic-security-dev/cni-integration/integration-tests)

DATE=$(date -d "${DAYS_OLD} days ago" +'%Y-%m-%d')
IFS=$'\n'

gcloud_auth "${TEST_GCR_ACCESS_KEY}"

for repo in "${REPOSITORIES[@]}"
do
    hashes=$(gcloud container images list-tags "${repo}" --filter="timestamp.datetime<='${DATE}'" --format=get'(digest)')
    hashes=(${hashes})
    for hash in "${hashes[@]}"
    do
        gcloud container images delete "${repo}@${hash}" --force-delete-tags --quiet
    done
done
