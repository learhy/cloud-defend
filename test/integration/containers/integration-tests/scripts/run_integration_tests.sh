#!/bin/bash

if command -v gotestsum 1>/dev/null; then
	# Integration tests must run without parallelization, do not remove -p=1 flag
	gotestsum --junitfile junit.xml --format standard-verbose --packages="./test/integration/tests/..." -- -p=1 -count=1
else
	go test -v -p 1 -count 1 ./test/integration/tests/...
fi
RESULT=$?

printf "\n[BEGIN]\n"
cat junit.xml
printf "\n[END]\n"

exit "${RESULT}"
