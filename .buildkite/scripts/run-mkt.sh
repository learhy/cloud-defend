#!/bin/bash
set -euo pipefail

source $(dirname -- "${BASH_SOURCE}";)/utils.sh

readonly TEST_RESULTS="$(pwd)/results"
readonly SUCCESS_STRING="PASS: TestMain "
readonly SUMMARY_FILE="${TEST_RESULTS}/bpf-check-summary.txt"
readonly ARTIFACTS_DIR="artifacts/amd64"

mkdir -p "${ARTIFACTS_DIR}"
mkdir -p "${TEST_RESULTS}"
download artifacts/amd64/initramfs.cpio .

print_test_output() {
	for f in "$TEST_RESULTS"/*; do
		local kern=$(basename "$f" .txt)
		if grep -q "$SUCCESS_STRING" "$f"; then
			echo "PASS $kern" >> "${SUMMARY_FILE}"
		else
			echo "FAIL $kern" >> "${SUMMARY_FILE}"
		fi
	done
}

run_tests_vm() {
	local artifacts="$1"
	local jobs="$2"
	shift 2

	parallel \
		-k -j"${jobs}" \
		./test/mkt/scripts/invoke_qemu.sh -k ${artifacts}/initramfs.cpio {} ">" ${TEST_RESULTS}/{/}.txt ::: "$@"

	print_test_output
	echo "Tested $# kernel(s) at $(date)" >${SUMMARY_FILE}
}

kernels=($(realpath test/mkt/kernel_builder/kernels/bin/x86_64/* | tr '\n' ' '))

run_tests_vm "${ARTIFACTS_DIR}" "$(nproc)" ${kernels[@]}

if grep "FAIL" "${SUMMARY_FILE}"; then
	printf "FAIL\n"
	exit 1
else
	printf "PASS\n"
	exit 0
fi
