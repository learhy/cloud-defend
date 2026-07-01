#!/bin/bash
set -uo pipefail

source $(dirname -- "${BASH_SOURCE}";)/utils.sh

function setup_eks {
  # EKS needs a imagePullSecrets section added to deployments/jobs in order to pull the images which are stored in GCR
  export K8S_TOOLKIT_EXTRA="${K8S_TOOLKIT_EXTRA} --image-secret=gcr-json-key"
}

# Prepare environment variables for the rest of the script
function setup {
  print_info "Setting up local context"
  # Use k8s-toolkit from the current CI build
  download artifacts/amd64/k8s-toolkit "$(pwd)"
  mv artifacts/amd64/k8s-toolkit /usr/local/bin
  chmod +x /usr/local/bin/k8s-toolkit
  rm -rf artifacts/amd64

  # images.json contains info on the images built for this test run
  download images.json "$(pwd)"
  export CLOUD_DEFEND_IMAGE=$(jq -r '.images.gcr."cloud-defend"' images.json)
  export INTEGRATION_TEST_IMAGE=$(jq -r '.images.gcr."integration-tests"' images.json)

  export TEST_UID=$(openssl rand -hex 4)
  export TAINT_VALUE="cni-integration-test-${TEST_UID}"

  mkdir -p /root/.kube
  export KUBECONFIG="/root/.kube/config"

  # Set up kubectl
  printf "%s" "${K8S_CA_CERT_SECRET}" | base64 -d > ./kubernetes.ca.crt
  kubectl config set-cluster ci-cluster --server="${K8S_CONTROL_PLANE_SECRET}" --embed-certs --certificate-authority=./kubernetes.ca.crt
  kubectl config set-credentials sa-user --token="${K8S_SA_TOKEN}"
  kubectl config set-context cni-ci --user=sa-user --cluster=ci-cluster --namespace=default
  kubectl config use-context cni-ci

  # Run cloud-specific setup
  if printf "%s" "${CLUSTER}" | grep "^eks"; then
    setup_eks
  fi
}

# Isolate a node on the cluster, to prepare for running tests, return its ID
function isolate_node {
  # Get a node_id that doesn't currently have a taint applied
  NODE_ID=$(retry 60 5 kubectl get nodes -o go-template='{{range .items}}{{.metadata.name}} -- {{.spec.taints}}{{"\n"}}{{end}}' | \
    grep -v "value:cni-integration-test.*" | head -1 | awk '{print $1}')
  # If nothing was found, return error
  if [ -z "${NODE_ID}" ]; then
    print_err "Failed to find a node to isolate!"
    return 1
  fi

  print_info "Starting to isolate node ${NODE_ID}..."

  retry 5 5 k8s-toolkit isolate-node -n "${NODE_ID}" -m "${K8S_CONTROL_PLANE_SECRET}" -k "${KUBECONFIG}" -v "${TAINT_VALUE}" >&2
  # TODO: Verify k8s-toolkit will return error if the node already has the taint, this should prevent race conditions
  if [ "$?" != "0" ]; then
    return 1
  fi

  # Isolating a node will cause pods to be rescheduled, wait a bit for this to stabilize
  sleep 60

  # Sanity check: Newly isolated node should not have cloud-defend running on it
  if test -n "$(kubectl get pods -o go-template --template='{{range .items}}{{.metadata.name}}{{"\n"}}{{end}}{{"\n"}}' \
	  --all-namespaces --field-selector spec.nodeName=${NODE_ID} | grep "cloud-defend")"; then
    # This should never happen, previous test runs should always delete pods before releasing the node.
    # If it does happen, investigate why test jobs are not deleting their pods, or possibly retry this
    # function to attempt to grab a different node.
      print_err "This isolated node (${NODE_ID}) has an existing cloud-defend pod on it!"
      return 1
  fi

  print_info "Isolated node ${NODE_ID}"

  printf "%s\n" "${NODE_ID}"
}


# Loads cloud-defend _deployment_, integration test job and then waits for test job to complete
function run_tests {
  print_info "Starting to run tests..."

  # Load initial configmap
  export CONFIGMAP_NAME=cloud-defend-${TEST_UID}
  retry 5 5 k8s-toolkit load-configmap -i "./test/integration/configmaps/default.yml" -m "${K8S_CONTROL_PLANE_SECRET}" -k "${KUBECONFIG}"

  # Load cloud-defend deployment
  CNI_NAME=cloud-defend-${TEST_UID} \
    CONTAINER_NAME=cloud-defend-${TEST_UID} \
    CONTAINER_IMAGE=${CLOUD_DEFEND_IMAGE} \
    k8s-toolkit modify-run -i "./test/integration/kubernetes/cloud-defend-vanilla-deploy.yml" -m "${K8S_CONTROL_PLANE_SECRET}" -k "${KUBECONFIG}" -v "${TAINT_VALUE}" ${K8S_TOOLKIT_EXTRA} >&2
  # Wait for pod phase to be running
  # NOTE: Without `bash -c` the subshell is only run once with retry, using `bash -c` passes the unexecuted subshell to retry
  retry 12 10 bash -c 'test "$(kubectl get deployments -o go-template --template="{{.status.availableReplicas}}" cloud-defend-${TEST_UID})" = "1"'
  if [ "$?" != "0" ]; then
    print_err "cloud-defend deployment not created before timeout!"
    return 1
  fi
  print_info "Loaded cloud-defend deployment"
  # Sleep a bit more so cloud-defend can start properly
  sleep 15

  # Load job
  CNI_NAME=cni-integration-tests-${TEST_UID} \
    CONTAINER_NAME=cni-integration-tests-${TEST_UID} \
    CONTAINER_IMAGE=${INTEGRATION_TEST_IMAGE} \
    k8s-toolkit modify-run -i "./test/integration/kubernetes/test-job.yml" -m "${K8S_CONTROL_PLANE_SECRET}" -k "${KUBECONFIG}" -v "${TAINT_VALUE}" ${K8S_TOOLKIT_EXTRA} >&2

  sleep 5
  print_info "Loaded Test job and running tests"

  # Wait for job to be completed
  # THIS WAITS FOR 1 HOUR, if tests become long running and this times out before completion, increase timeout
  retry 60 60 bash -c 'test -n "$(kubectl get job -o go-template --template="{{.status.failed}}" cni-integration-tests-${TEST_UID} | grep -v "<no value>"; \
    kubectl get job -o go-template --template="{{.status.succeeded}}" cni-integration-tests-${TEST_UID} | grep -v "<no value>")"'

  # If no pod succeeded after completion, some tests have failed, return error in this case
  test -n "$(retry 5 5 kubectl get job -o go-template --template="{{.status.succeeded}}" "cni-integration-tests-${TEST_UID}" | grep -v "<no value>")"
  return $?
}


# Test results in XML format will be printed in the test job's logs.
# This function fetches the results from the job logs and saves to a local file
# params:
# $1 -- output file
function gather_results {
  print_info "Gathering results..."

  # Find pod name
  # (job doesn't contain pod name after its exits, so look up by searching for pod with job name instead)
  POD_ID=$(retry 5 5 kubectl get pods -l job-name="cni-integration-tests-${TEST_UID}" -o go-template --template='{{range .items}}{{.metadata.name}}{{end}}')
  if [ -z "${POD_ID}" ]; then
    print_err "Failed to find pod for job: cni-integration-tests-${TEST_UID}"
    return 1
  fi
  retry 5 5 kubectl logs "${POD_ID}" | awk 'sub(/.*\[BEGIN\] */,""){f=1} f{if ( sub(/ *\[END\].*/,"") ) f=0; print}' > "$1"

  print_info "Gathered test results:"
  cat "$1" >&2

  if [ "$(wc -c < "$1")" -lt "100" ]; then
    # Less than 100 char means this isn't a valid junit xml, it's probably empty or captured some error code
    # TODO: use an xml parser to verify if it's valid??
    print_err "Test results don't appear to be valid!"
    return 1
  fi
}

# Gather and print full logs from test run
function gather_full_logs {
  print_info "Gathering full logs..."

  CD_POD_ID=$(retry 5 5 kubectl get pods -o go-template --template='{{range .items}}{{.metadata.name}} -- {{range .spec.containers}}{{.name}}{{end}}{{"\n"}}{{end}}' | \
    grep "cloud-defend-${TEST_UID}" | awk '{print $1}')
  if [ -z "${CD_POD_ID}" ]; then
    print_err "cloud-defend pod not found!"
    return 1
  fi

  TEST_POD_ID=$(retry 5 5 kubectl get pods -l job-name="cni-integration-tests-${TEST_UID}" -o go-template --template='{{range .items}}{{.metadata.name}}{{end}}')
  if [ -z "${TEST_POD_ID}" ]; then
    print_err "Failed to find pod for job: cni-integration-tests-${TEST_UID}"
    return 1
  fi

  print_info "cloud-defend pod logs:"
  retry 5 5 kubectl logs "${CD_POD_ID}"

  print_info "test pod logs:"
  retry 5 5 kubectl logs "${TEST_POD_ID}"

  print_info "cloud-defend pod description:"
  retry 5 5 kubectl describe pod "${CD_POD_ID}"

  print_info "test pod description:"
  retry 5 5 kubectl describe pod "${TEST_POD_ID}"
}

# Buildkite specific function to upload the test results to Buildkite's test analytics feature
function upload_results {
  print_info "Uploading Results to Buildkite..."

  retry 5 5 curl \
    -X POST \
    --fail-with-body \
    -H "Authorization: Token token=\"${BUILDKITE_ANALYTICS_TOKEN}\"" \
    -F "data=@junit.xml" \
    -F "format=junit" \
    -F "run_env[CI]=buildkite" \
    -F "run_env[key]=${BUILDKITE_BUILD_ID}" \
    -F "run_env[number]=${BUILDKITE_BUILD_NUMBER}" \
    -F "run_env[job_id]=${BUILDKITE_JOB_ID}" \
    -F "run_env[branch]=${BUILDKITE_BRANCH}" \
    -F "run_env[commit_sha]=${BUILDKITE_COMMIT}" \
    -F "run_env[message]=${BUILDKITE_MESSAGE}" \
    -F "run_env[url]=${BUILDKITE_BUILD_URL}" \
    https://analytics-api.buildkite.com/v1/uploads
}

# Cleanup all resources created/modified by the test
function cleanup {
  # cleanup could be called at multiple points, so try to cleanup as much as possible, but don't
  # fail if something doesn't cleanup, it might not have existed yet
  print_info "Cleaning up..."

  # Cleanup configmap
  kubectl delete configmap "cloud-defend-${TEST_UID}"

  # Cleanup jobs
  kubectl delete job "cni-integration-tests-${TEST_UID}" || true

  # Cleanup deployment
  kubectl delete deployment "cloud-defend-${TEST_UID}" || true

  # Cleanup node
  if [ -n "${NODE_ID}" ]; then
    k8s-toolkit integrate-node -n "${NODE_ID}" -m "${K8S_CONTROL_PLANE_SECRET}" -k "${KUBECONFIG}" -v "${TAINT_VALUE}" || true
  fi
}

trap cleanup EXIT INT ABRT TERM

K8S_TOOLKIT_EXTRA=""

setup

# The images to use must be built before this script and provided as enviroment variables.
# If the images are not provided, the tests cannot run
if [ -z "${CLOUD_DEFEND_IMAGE}" ] || [ -z "${INTEGRATION_TEST_IMAGE}" ]; then
  print_err "Required container images are not provided!"
  exit 1
fi

# Isolate the node that will be used for tests
export NODE_ID=$(retry 3 30 isolate_node)
if [ -z "${NODE_ID}" ]; then
  print_err "Failed to isolate node, cannot run tests!"
  exit 1
fi

# run tests, save exit code for later. We don't want to exit immediately on failure, so test results can be uploaded
run_tests "${NODE_ID}"
TEST_RESULT=$?

# gather full logs if any tests have failed
if [ "${TEST_RESULT}" != "0" ]; then
  print_err "TESTS HAVE FAILED!"
  gather_full_logs
fi

if ! gather_results junit.xml; then
  print_err "Failed to gather test results from pod!"
  exit 1
fi

# Upload results to buildkite test analytics
if [ -n "${BUILDKITE_BUILD_ID}" ]; then
  upload_results
else
  print_info "Skipping upload of test results, this doesn't appear to be running in buildkite"
fi

exit "${TEST_RESULT}"
