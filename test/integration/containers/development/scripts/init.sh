#!/bin/bash

go mod init
go mod download

function prepare_configmaps {
    for file in /configmaps/*.yml; do
        sed -i 's/^  name: {{\.Name}}$/  name: cloud-defend-dev/' "$file"
    done
}

function build {
	make generate
	make build-transport-mock
}

# These steps may fail with a segfault when cross-building container from ARM systems,
# so they are done on container entry on the native system.
go install github.com/go-delve/delve/cmd/dlv@v1.21.0
go install golang.org/x/tools/cmd/stringer@latest

prepare_configmaps

build

echo "To run tests, exec into container, build and run cloud-defend.mock, and then run tests"
echo "\`make generate; make build-transport-mock\`"
echo "\`./artifacts/amd64/cloud-defend.mock --config /etc/cloud-defend/cloud-defend.yaml --sighup-policy-reload true\`"
echo "\`go test -v -p 1 -count 1 ./test/integration/tests/...\`"

sleep infinity

