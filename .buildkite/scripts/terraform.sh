#!/bin/bash
set -euo pipefail
source $(dirname -- "${BASH_SOURCE}";)/utils.sh

MAIN_BRANCH="main"

function setup {
    # Setup GCP
    echo "${GCP_KEYFILE}" | base64 -d > "./key.json"
    gcloud auth activate-service-account --key-file "./key.json"
}

function cleanup {
    rm -f "./key.json"
}

trap cleanup EXIT INT ABRT TERM

setup

export GOOGLE_APPLICATION_CREDENTIALS="$(pwd)/key.json"

pushd "test/integration/infra/providers" || exit

for provider in gcp aws
do
    pushd "${provider}" || exit

    extra=""

    # Add the gcr access credentials (all non-GKE clusters will need this)
    if [ "${provider}" != "gcp" ]; then
        extra="${extra} -var registry_password=${GCR_SA_KEYFILE}"
    fi
    print_info "Planning ${provider} configuration..."
    terraform init -input=false

    terraform plan -input=false -out="tfplan" ${extra}

    if [ "${BUILDKITE_BRANCH}" = "${MAIN_BRANCH}" ]; then
        print_info "Running on ${MAIN_BRANCH}, applying ${provider} configuration..."
        terraform apply -auto-approve "tfplan"
    fi

    popd || exit
done
