SHELL := /bin/bash

VERSION ?= dev
BUILD_ARCH ?= amd64
USER ?= $(shell whoami)
CONTAINER_ARCH := $(if $(filter ${BUILD_ARCH}, arm64), arm64/v8, amd64)
REGISTRY ?= gcr.io/elastic-security-dev/$(USER)
IMAGE_NAME ?= cloud-defend
IMAGE_TAG ?= latest
CONTAINER_IMAGE ?= $(REGISTRY)/$(IMAGE_NAME)
OUT_PATH ?= $(shell pwd)/artifacts/$(BUILD_ARCH)
PACKAGE_PATH ?= $(OUT_PATH)/package/cloud-defend-$(VERSION)-$(BUILD_ARCH)
AGENT_CONTAINER_TAG ?= 8.10.0-SNAPSHOT

CONTAINER_ENGINE ?= $(if $(shell command -v podman), podman, docker)
CONTAINER_BUILD_ARGS ?= $(if $(filter ${CONTAINER_ENGINE}, docker), --platform linux/${BUILD_ARCH}, --arch ${CONTAINER_ARCH})

GCC ?= gcc
CLANG ?= clang-16
CLANG_FORMAT ?= clang-format-16
CFLAGS := -O2 -g -Wall -Werror $(CFLAGS)
TEST_BINS ?= ./test/mkt/test_bins

CLOUD_DEFEND_POLICY_SCHEMA_PATH=modules/config/policy-schema.json
KIBANA_POLICY_SCHEMA_PATH=x-pack/plugins/cloud_defend/public/components/control_yaml_view/hooks/policy_schema.json
KIBANA_BRANCH_TEMPLATE=update-cloud-defend-policy-schema-$(shell date "+%Y%m%d%H%M%S")
KIBANA_PR_TITLE=[Automated PR] Sync cloud_defend plugin policy schema with cloud-defend repo
TEAM_NAME=sec_cloudnative_integrations
TEAM_EMAIL=sec-linux-platform@elastic.co

# Version string, of the form <stack release>-<short git sha>
# e.g. 8.8.0-eb28b7
STACK_VERSION = $(shell cat versions.json | jq --raw-output '.elastic | .["cloud-defend"]')
SHA = $(shell git rev-parse --short HEAD)
VERSION_STRING = $(STACK_VERSION)-$(SHA)
POLICY_SCHEMA_VERSION=1.0.0
GO_LD_FLAGS ?= -X github.com/elastic/cloud-defend/pkg/buildinfo.versionString=$(VERSION_STRING)
GO_LD_FLAGS += -X github.com/elastic/cloud-defend/pkg/buildinfo.stackVersion=$(STACK_VERSION)
GO_LD_FLAGS += -X github.com/elastic/cloud-defend/pkg/buildinfo.policySchemaVersion=$(POLICY_SCHEMA_VERSION)

# Development mode stuff
#
# make debug will:
# - enable panics on logger.DPanic()
# - enable BPF probe debug output at /sys/kernel/debug/tracing/trace_pipe
#
# make debug-local will:
# - do everything make debug does
# - disable the kubernetes module (so the binary won't immediately exit when running locally)
#
# make build-transport-mock will:
# - build a version of cloud-defend with the ES client network transport replaced with a mock version
#   which will send all requests to an RPC server on the host via unix socket. This is used for integration testing
# - enable panics on logger.DPanic()
# - The output will be name `cloud-defend.mock`
DEVBUILD_GO_LD_FLAGS = -X github.com/elastic/cloud-defend/pkg/buildinfo.devBuild=true
DEBUG_LOCAL_GO_LD_FLAGS = -X github.com/elastic/cloud-defend/pkg/buildinfo.debugLocal=true
MOCKBUILD_GO_LD_FLAGS = -X github.com/elastic/cloud-defend/pkg/buildinfo.mockTransportBuild=true

DEBUG_POLICY ?= 0
debug: DEBUG_POLICY = 1
debug-local: DEBUG_POLICY = 1

debug: GO_LD_FLAGS += $(DEVBUILD_GO_LD_FLAGS)
debug-local: GO_LD_FLAGS += $(DEVBUILD_GO_LD_FLAGS) $(DEBUG_LOCAL_GO_LD_FLAGS)

build-transport-mock: GO_LD_FLAGS += $(MOCKBUILD_GO_LD_FLAGS) $(DEVBUILD_GO_LD_FLAGS)

.PHONY: generate build build-k8s-toolkit build-vanilla-container push-vanilla-container test \
	tidy clean lint notice dependency-report package update-policy-schema-kibana build-eventdumper

all: generate build

debug: all
debug-local: all

generate:
	BPF_CLANG=$(CLANG) BPF_CFLAGS="$(CFLAGS) -DDEBUG_POLICY=$(DEBUG_POLICY)" BPF_TARGET=$(BUILD_ARCH) go generate ./modules/sensor/service.go
	go generate ./modules/sensor/proto
	go generate ./pkg/ecs

build:
	mkdir -p $(OUT_PATH)
	CGO_ENABLED=0 GOARCH=$(BUILD_ARCH) go build --ldflags="$(GO_LD_FLAGS)" -v -o $(OUT_PATH)/cloud-defend ./cmd

build-k8s-toolkit:
	mkdir -p $(OUT_PATH)
	CGO_ENABLED=0 GOARCH=$(BUILD_ARCH) go build -v -o $(OUT_PATH)/k8s-toolkit ./test/integration/k8s-toolkit

build-eventdumper:
	mkdir -p $(OUT_PATH)
	CGO_ENABLED=0 GOARCH=$(BUILD_ARCH) go build --ldflags="$(GO_LD_FLAGS)" -v -o $(OUT_PATH)/eventdumper ./cmd/eventdumper

build-mkt: build-eventdumper
	CGO_ENABLED=0 GOARCH=$(BUILD_ARCH) go test -c -o $(OUT_PATH)/testrunner ./test/mkt/testrunner
	mkdir -p $(TEST_BINS)/bin
	$(GCC) $(CFLAGS) -static $(TEST_BINS)/sentinel.c -o $(TEST_BINS)/bin/sentinel
	$(GCC) $(CFLAGS) -static $(TEST_BINS)/do_nothing.c -o $(TEST_BINS)/bin/do_nothing
	$(GCC) $(CFLAGS) -static $(TEST_BINS)/fork.c -o $(TEST_BINS)/bin/fork
	$(GCC) $(CFLAGS) -static $(TEST_BINS)/fork_status.c -o $(TEST_BINS)/bin/fork_status
	$(GCC) $(CFLAGS) -static $(TEST_BINS)/do_chroot.c -o $(TEST_BINS)/bin/do_chroot
	pushd test/mkt && ./scripts/gen_initramfs.sh $(OUT_PATH) && popd

build-transport-mock:
	mkdir -p $(OUT_PATH)
	CGO_ENABLED=0 GOARCH=$(BUILD_ARCH) go build --ldflags="$(GO_LD_FLAGS)" -v -o $(OUT_PATH)/cloud-defend.mock ./cmd

tidy:
	go mod tidy

clean:
	rm -rf artifacts/*
	rm -f modules/sensor/bpf_*
	rm -f modules/sensor/generated_*
	rm -f modules/sensor/probes/generated_*
	rm -f modules/sensor/proto/proto_string.go
	rm -rf $(TEST_BINS)/bin/*

lint:
	golangci-lint run -v --timeout=600s

check-c-format:
	find modules/sensor/probes/ test/mkt/test_bins -name '*.[c,h]' | xargs $(CLANG_FORMAT) -i --dry-run -Werror

format-c:
	find modules/sensor/probes/ test/mkt/test_bins -name '*.[c,h]' | xargs $(CLANG_FORMAT) -i

test:
	# TODO(matt): enable sensor unit tests
	go test -cover -skip='(Maps|CtrState|NodeState)' -v -race $(shell go list ./... | grep -v test/integration | grep -v test/mkt/testrunner)

build-vanilla-container:
	$(CONTAINER_ENGINE) build . $(CONTAINER_BUILD_ARGS) -f deploy/containers/vanilla/Dockerfile -t $(CONTAINER_IMAGE) \
		--build-arg ARCH=$(BUILD_ARCH)

push-vanilla-container: build-vanilla-container
	$(CONTAINER_ENGINE) push $(CONTAINER_IMAGE)

build-standalone-container:
	$(CONTAINER_ENGINE) build . $(CONTAINER_BUILD_ARGS) -f deploy/containers/standalone/Dockerfile -t $(CONTAINER_IMAGE) \
		--build-arg ARCH=$(BUILD_ARCH) --build-arg AGENT_CONTAINER_TAG=$(AGENT_CONTAINER_TAG)

push-standalone-container: build-standalone-container
	$(CONTAINER_ENGINE) push $(CONTAINER_IMAGE)

build-fleet-managed-container:
	$(CONTAINER_ENGINE) build . $(CONTAINER_BUILD_ARGS) -f deploy/containers/fleet-managed/Dockerfile -t $(CONTAINER_IMAGE) \
		--build-arg ARCH=$(BUILD_ARCH) --build-arg AGENT_CONTAINER_TAG=$(AGENT_CONTAINER_TAG)

push-fleet-managed-container: build-fleet-managed-container
	$(CONTAINER_ENGINE) push $(CONTAINER_IMAGE)

notice:
	@echo "Generating NOTICE"
	go mod tidy
	go mod download
	go list -m -json all | go run go.elastic.co/go-licence-detector \
		-includeIndirect \
		-rules tools/notice/rules.json \
		-overrides tools/notice/overrides.json \
		-noticeTemplate tools/notice/NOTICE.txt.tmpl \
		-noticeOut NOTICE.txt \
		-depsOut ""

dependency-report:
	@echo "Generating dependency report"
	go mod tidy
	go mod download
	go list -m -json all | go run go.elastic.co/go-licence-detector \
		-includeIndirect \
		-rules "tools/notice/rules.json" \
		-overrides "tools/notice/overrides.json" \
		-noticeTemplate "tools/notice/dependencies.csv.tmpl" \
		-noticeOut dependencies.csv \
		-depsOut ""

write-license-headers:
	@echo "Writing license headers"
	go run github.com/elastic/go-licenser \
		-ext ".go" \
		-license ASL2 \
		-licensor "Elasticsearch B.V." \
		.
	go run github.com/elastic/go-licenser \
		-ext ".c" \
		-license ASL2 \
		-licensor "Elasticsearch B.V." \
		-exclude "modules/sensor/probes" \
		.

	go run github.com/elastic/go-licenser \
		-ext ".h" \
		-license ASL2 \
		-licensor "Elasticsearch B.V." \
		-exclude "modules/sensor/probes" \
		.

package:
	mkdir -p $(PACKAGE_PATH)
	cp NOTICE.txt $(PACKAGE_PATH)
	cp deploy/containers/elastic-agent/cloud-defend.spec.yml $(PACKAGE_PATH)
	cp $(OUT_PATH)/cloud-defend $(PACKAGE_PATH)
	# Below converts `amd64` to `x86_64` in package name
	# We want to use `amd64` for BUILD_ARCH, as that is the arch term Go and docker use, but agent packaging
	# expects `x86_64` in the package file name.
	tar -czvf $(OUT_PATH)/cloud-defend-$(VERSION)-linux-$(shell if test "$(BUILD_ARCH)" = "amd64"; then printf "x86_64"; else printf "$(BUILD_ARCH)"; fi).tar.gz -C $(OUT_PATH)/package .

ci-copy-policy-schema-to-kibana:
	@if [ ! -d "kibana" ]; then\
		git clone --depth 1 git@github.com:elastic/kibana.git;\
	else\
		cd kibana; git pull; cd ..;\
	fi

	@echo "Copying schema"
	cp $(CLOUD_DEFEND_POLICY_SCHEMA_PATH) kibana/$(KIBANA_POLICY_SCHEMA_PATH)

ci-update-policy-schema-kibana: ci-copy-policy-schema-to-kibana
	@echo "Checking for diff in policy schema"
	$(eval HASDIFF := $(shell sh -c 'cd kibana; git status | grep $(KIBANA_POLICY_SCHEMA_PATH) | wc -l'))
	@if [ "$(HASDIFF)" = "1" ]; then\
		cd kibana;\
	 	echo "INFO: Create branch to update cloud_defend policy JSON schema";\
		git config user.name $(TEAM_NAME);\
		git config user.email $(TEAM_EMAIL);\
		git checkout -b $(KIBANA_BRANCH_TEMPLATE);\
		echo "INFO: add files if any";\
		git add $(KIBANA_POLICY_SCHEMA_PATH);\
		echo "INFO: commit changes if any";\
		git diff --staged --quiet || git commit -m "$(KIBANA_PR_TITLE)";\
		echo "INFO: show remote details";\
		echo "INFO: push branch";\
		git push --set-upstream origin $(KIBANA_BRANCH_TEMPLATE);\
		echo "INFO: create pull request";\
		echo $(GH_TOKEN) | gh auth login --with-token;\
		gh pr create \
			--title "$(KIBANA_PR_TITLE)" \
			--body "Automated by ${BUILDKITE_BUILD_URL}" \
			--label automation,release_note:skip \
			--base main \
			--head $(KIBANA_BRANCH_TEMPLATE) \
			--reviewer elastic/sec-linux-platform;\
	else\
	  echo "No differences found with kibana git repository";\
  fi

# Integration test development stuff
#
# The images built by these rules can be used to iteratively develop and test integration test cases
# from within the container running in a k8s cluster
.PHONY: buildah-gcp-login
buildah-gcp-login:
	gcloud auth print-access-token | buildah login -u oauth2accesstoken --password-stdin gcr.io

.PHONY: clean-integration-dev-manifest
clean-integration-dev-manifest:
	buildah rmi integration-dev || true

.PHONY: build-integration-dev-container
build-integration-dev-container: clean-integration-dev-manifest
	buildah manifest create integration-dev
	buildah bud --manifest integration-dev --ignorefile .dockerignore-test --tag $(REGISTRY)/integration-dev:$(IMAGE_TAG) --arch amd64 --file test/integration/containers/development/Dockerfile .

.PHONY: push-integration-dev-container
push-integration-dev-container: build-integration-dev-container
	buildah manifest push --all integration-dev docker://$(REGISTRY)/integration-dev:$(IMAGE_TAG)
