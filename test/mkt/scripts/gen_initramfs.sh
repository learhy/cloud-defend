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

# shellcheck disable=SC2155,SC1083,SC2164
readonly PROGNAME=$(basename "$0")
readonly ARGS=("$@")

is_empty() {
	[[ -z "$*" ]]
}

exit_error() {
	echo "$*"
	exit 1
}

exit_usage() {
	cat <<-EOF
		Usage: $PROGNAME <artifacts> <output file>

		Generate an initramfs for use in a test run.

		EXAMPLE:
		    $PROGNAME ../artifacts initramfs
	EOF

	exit 1
}

invoke_bluebox() {
	local artifacts=$1

	# Attempt to use common Go bin path of ~/go/bin if bluebox is not in $PATH
	which bluebox >/dev/null ||
		export PATH=~/go/bin:$PATH

	local cmd="bluebox"
	cmd+=" -a amd64"
	cmd+=" -e $artifacts/testrunner:\"-test.v\""
	cmd+=" -r $artifacts/eventdumper"
	cmd+=" -o $artifacts/initramfs.cpio"
	for bin in test_bins/bin/*; do
		cmd+=" -r $bin"
	done

	$cmd ||
		exit_error "failed to generate initramfs (see above)"
}

main() {
	local artifacts=$1

	is_empty "$artifacts" &&
		exit_usage

	invoke_bluebox "$artifacts"
	return 0
}

main "${ARGS[@]}"
