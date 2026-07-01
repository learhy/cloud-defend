#!/usr/bin/env bash

# Licensed to Elasticsearch B.V. under one or more contributor
# license agreements. See the NOTICE file distributed with
# this work for additional information regarding copyright
# ownership. Elasticsearch B.V. licenses this file to you under
# the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

# shellcheck disable=SC2155,SC1083
readonly PROGNAME="$(basename "$0")"
readonly ARGS=("$@")

readonly SUCCESS_STRING="PASS: TestMain "
readonly SUMMARY_FILE="bpf-check-summary.txt"
readonly RESULTS_DIR="results"

file_exists() {
	[[ -f "$1" ]]
}

is_empty() {
	[[ -z "$*" ]]
}

exit_error() {
	echo "$*"
	exit 1
}

print_test_output() {
	for f in "$RESULTS_DIR"/*; do
		local kern=$(basename "$f" .txt)
		if grep -q "$SUCCESS_STRING" "$f"; then
			echo "PASS $kern" >> $SUMMARY_FILE
		else
			echo "FAIL $kern" >> $SUMMARY_FILE
		fi
	done
}

run_tests_vm() {
	local artifacts="$1"
	local jobs="$2"
	shift 2

	parallel \
		-k -j"${jobs}" \
		./scripts/invoke_qemu.sh -k $artifacts/amd64/initramfs.cpio {} ">" $RESULTS_DIR/{/}.txt ::: "$@"

	echo "Tested $# kernel(s) at $(date)" >$SUMMARY_FILE
	print_test_output
}

run_tests() {
	local artifacts="$1"
	local pattern="$2"
	local kern=$(uname -r)

	rm -f $RESULTS_DIR/$kern.txt
	pushd testrunner >/dev/null
	go test -exec sudo -v -run ^TestMain$  \
		-ed ../$artifacts/amd64/eventdumper \
		-bins ../test_bins/bin \
		-pattern "$pattern" \
		|tee ../$RESULTS_DIR/$kern.txt
	popd >/dev/null

	echo "Tested 1 kernel at $(date)" >$SUMMARY_FILE
	print_test_output
}

exit_usage() {
	cat <<-EOF
		Usage: $PROGNAME <path to artifacts directory> <kernel images>(optional)

		Perform a run of the eBPF multi-kernel tester with the given kernel images,
		with the given artifacts directory.
		If no kernel images are present, the tests will run on the local kernel.

		This scripts assumes test-bins are compiled and the initramfs (for non-local runs)
		is already generated. Run `make build-mkt` if this is not the case.

		EXAMPLE:
		    $PROGNAME ../../artifacts
		    $PROGNAME ../../artifacts ./kernel_builder/kernels/bin/x86_64/linux-x86_64-5.15
	EOF

	exit 1
}

main() {
	local artifacts="$1"
	shift 1

	local jobs=$(nproc)
	local pattern=""
	while getopts "k:" opt; do
	    case ${opt} in
		k ) pattern=$OPTARG
		    shift 2
		    ;;
		\? )
		    exit_usage
		;;
	    esac
	done

	is_empty "$artifacts" &&
		exit_usage

	rm -rf $RESULTS_DIR $SUMMARY_FILE
	mkdir -p $RESULTS_DIR

	if [ -z "$*" ]; then
		run_tests "$artifacts" "$pattern"
	else
		run_tests_vm "$artifacts" "$jobs" "$@"
	fi

	cat $SUMMARY_FILE
	if grep "FAIL" $SUMMARY_FILE > /dev/null; then
		exit_error "FAIL"
	else
		echo "PASS"
	fi

	exit 0
}

main "${ARGS[@]}"
