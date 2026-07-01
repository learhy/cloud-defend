#!/bin/bash
set -euo pipefail
source $(dirname -- "${BASH_SOURCE}";)/utils.sh

# Set up required variables
VERSION=$(jq -r ".elastic.\"cloud-defend\"" versions.json)
WORKFLOW_SUFFIX=""
if [ "${WORKFLOW}" = "snapshot" ]; then
  WORKFLOW_SUFFIX="-SNAPSHOT"
elif [ "${WORKFLOW}" != "staging" ]; then
  echo "Only staging or snapshot workflows can be published"
  exit 1
fi
export VERSION

# Download artifacts from other stages
echo "Downloading artifacts..."
download "artifacts/amd64/cloud-defend-${VERSION}${WORKFLOW_SUFFIX}-linux-x86_64.tar.gz" "."
download "artifacts/arm64/cloud-defend-${VERSION}${WORKFLOW_SUFFIX}-linux-arm64.tar.gz" "."
download "artifacts/dependencies.csv" "."

# Move files into location expected by release-manager
for arch in amd64 arm64
do
	mv ./artifacts/${arch}/cloud-defend-${VERSION}${WORKFLOW_SUFFIX}-linux-$(if test "${arch}" = "amd64"; then printf "x86_64"; else printf "${arch}"; fi).tar.gz* ./artifacts/
done

mv ./artifacts/dependencies.csv ./artifacts/dependencies-${VERSION}${WORKFLOW_SUFFIX}.csv

# Set required file perms
chmod -R a+r ./artifacts
chmod -R a+w ./artifacts

docker pull docker.elastic.co/infra/release-manager:latest

# For cloud-defend, there will be no 9.x releases, and it will continue to use main
# as the primary branch for all 8.19 releases. The release-manager now expects 8.19 artifacts
# to come from the 8.19 branch.
# We fake it, so we don't need to maintain both a 'main' and '8.19' branch with 8.19 versions.
if [ "$BUILDKITE_BRANCH" = "main" ]; then
	BRANCH="8.19"
else
	BRANCH="$BUILDKITE_BRANCH"
fi

# Run release-manager
echo "Running release-manager container..."
retry 3 60 docker run --rm \
  --name release-manager \
  -e VAULT_ADDR=$(printf "%s\n" "$DRA_CREDS_SECRET" | jq -r '.vault_addr') \
  -e VAULT_ROLE_ID=$(printf "%s\n" "$DRA_CREDS_SECRET" | jq -r '.role_id') \
  -e VAULT_SECRET_ID=$(printf "%s\n" "$DRA_CREDS_SECRET" | jq -r '.secret_id') \
  --mount type=bind,readonly=false,src="$PWD/artifacts",target=/artifacts/artifacts \
  docker.elastic.co/infra/release-manager:latest \
    cli collect \
      --project cloud-defend \
      --branch "$BRANCH" \
      --commit "$BUILDKITE_COMMIT" \
      --workflow "$WORKFLOW" \
      --version "$VERSION" \
      --artifact-set main \
      --stacktrace
