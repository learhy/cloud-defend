#!/bin/bash

function download {
  buildkite-agent artifact download "$1" "$2"
}

function retry {
  local retries=$1; shift
  local delay=$1; shift
  local attempts=1

  until "$@"; do
    retry_exit_status=$?
    if (( retries == "0" )); then
      return $retry_exit_status
    elif (( attempts == retries )); then
      echo "Failed $attempts retries" >&2
      echo "Exited with $retry_exit_status on final attempt" >&2
      return $retry_exit_status
    else
      echo "Retrying $((retries - attempts)) more times..." >&2
      attempts=$((attempts + 1))
      sleep "$delay"
    fi
  done
}

function print_info {
  printf "\n>_ $@\n\n" >&2
}

function print_err {
  printf "\n<!!> $@\n\n" >&2
}

# gcloud_auth will authenticate gcloud
#   Argument: Access key with GCR permissions
function gcloud_auth () {
    printf "%s\n" "$1" > keyfile.json
    gcloud auth login --quiet --cred-file=keyfile.json
    rm -f keyfile.json
}
