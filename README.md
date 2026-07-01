<img align="left" height="128" width="128" src="logos/d4c_logo.svg"/>

# Cloud Defend
[![Build status](https://badge.buildkite.com/33cda6b881d2bf6c0ae569e1436f6c1e3a7b02567661a383a5.svg?branch=main)](https://buildkite.com/elastic/cloud-defend)

This repository contains the code for the binary that powers Elastic's [Defend
for
Containers](https://www.elastic.co/guide/en/security/current/d4c-overview.html)
integration. It provides cloud-native runtime protections, identifying and
optionally _preemptively_ blocking unexpected system behavior in Kubernetes
containers by way of a flexible policy language.

Cloud Defend is normally run, configured and managed as part of a daemonset
using [Elastic Agent](https://www.elastic.co/elastic-agent), but can also be
run independently in its own daemonset, using an on-disk configuration file. 

## Requirements

Cloud defend requires a recent 5.10 LTS series kernel or newer.
[BPF-LSM](https://docs.kernel.org/bpf/prog_lsm.html) must be enabled and the
kernel must have been built with the `CONFIG_SECURITY_PATH` Kconfig enabled.
Current versions of Linux deployed in GKE and EKS meet these requirements.
Currently, only x86_64 is supported.

## Policy

Cloud Defend is configured by way of a flexible policy language that allows
users to create policies that cater to their specific needs, allowing for
configurations that are as fine-grained or coarse-grained as the use-case calls
for.

When Cloud Defend is managed by an instance of Elastic Agent, the policy is
entirely handled by the agent and passed to Cloud Defend through standard
input. If Cloud Defend is run independently, the configuration is stored in a
YAML file on disk and passed via the `--config` option. An example
configuration can be found at [`example-config.yaml`](example-config.yaml)

Within the configuration file, the security-policy section contains the policy
itself. A policy consists of two components: selectors and responses. Selectors
define behaviors, while responses associate selectors with actions such as
blocking, alerting, or logging. For instance, consider a policy that blocks any
creation of executables in `/usr/bin` within Redis containers and generates an
alert for each occurrence:

```yaml
file:
  selectors:
    - name: executableChanges
      operation: [ createExecutable, modifyExecutable ]
      targetFilePath: [ /usr/bin/** ]
      containerImageName: [ redis ]
  responses:
    - match: [ executableChanges ]
      actions: [ block, alert ]
```

In the above example, the `**` in the targetFilePath field indicates a
recursive match for paths of indefinite depth. Using `*` instead would match
paths only one level deep, while a fixed path like `/usr/bin/foo` would
match a specific file.

Responses can also include an `exclude` list to define exceptions. For
instance, the following policy is equivalent to the previous one, but allows
executable creations anywhere under `/usr/bin/internal`:

```yaml
file:
  selectors:
    - name: executableChanges
      operation: [ createExecutable, modifyExecutable ]
      targetFilePath: [ /usr/bin/** ]
      containerImageName: [ redis ]
    - name: internalException
      targetFilePath: [ /usr/bin/internal/** ]
  responses:
    - match: [ executableChanges ]
      exclude: [ internalException ]
      actions: [ block, alert ]
```

When an operation is performed, Cloud Defend evaluates it against all
selectors. The actions associated with each response are taken when _any_ match
selectors match and _none_ of the exclude selectors match.

Cloud Defend also supports process operations. Consider the following example
policy that logs all `fork` and `exec` operations on the system and generates
alerts for fork and exec operations from interactive processes:

```yaml
process:
  selectors:
    - name: allProcesses
      operation: [ fork, exec ]
    - name: interactiveProcesses
      operation: [ fork, exec ]
      sessionLeaderInteractive: true
  responses:
    - match: [ allProcesses ]
      actions: [ log ]
    - match: [ interactiveProcesses ]
      actions: [ alert ]
```

Additional selector conditions can be used to narrow down the policy based on
Kubernetes namespace, cluster name, container image tag, and more.

Here's an example that globally blocks executable creations and modifications,
but carves out exceptions for the following pods:

- Pods labeled with `env:production` and `region:us-*` (matching the wildcard)
- Pods in the `team1`, `team2` or `team6` Kubernetes namespaces
- Pods with the `v1.2-internal` image tag

```yaml
file:
  selectors:
    - name: executableChanges
      operation: [ createExecutable, modifyExecutable ]
    - name: labelExceptions
      kubernetesPodLabel: [ "env:production", "region:us-*" ]
    - name: namespaceExceptions
      kubernetesNamespace: [ team1, team2, team6 ]
    - name: tagExceptions
      containerImageTag: [ v1.2-internal ]
  responses:
    - match: [ executableChanges ]
      exclude: [ labelExceptions, namespaceExceptions, tagExceptions ]
      actions: [ block, alert ]
```

See the [latest official
documentation](https://www.elastic.co/guide/en/security/current/d4c-policy-guide.html#d4c-selectors-glossary)
for information on selector conditions available in process and file selectors.

## Building

There are three types of builds, `release`, `debug` and `debug-local`.

- `release` is the default build that is built for a production, Kubernetes environment
- `debug` is like `release` but enables `panic()` on all `DPanic` logs and enables BPF policy debug logs
- `debug-local` is like `debug` but disables the Kubernetes modules, allowing for ad-hoc debugging outside k8s cluster

Before building, update all submodules with:

```
git submodule update --init --recursive
```

Then do one of:

```
make               # release build
make debug         # debug build
make debug-local   # debug-local build
```

The binary will be output under `artifacts/amd64/cloud-defend`.

## Building a Container

Like all Kubernetes applications, Cloud Defend is deployed in a container. The
build steps above _only_ build the binary. There are three types of containers
that can be built:

- The `vanilla` container contains and invokes `cloud-defend` directly
- The `standalone` container runs `cloud-defend` via the [Elastic Agent](https://www.elastic.co/elastic-agent) in [standalone mode](https://www.elastic.co/guide/en/fleet/current/install-standalone-elastic-agent.html)
- The `fleet-managed` container runs `cloud-defend` via an Elastic Agent managed by a [fleet server](https://www.elastic.co/guide/en/fleet/current/fleet-server.html). This is what most users of the Elastic stack will be familiar with.

To build a container, first build the binary as per the instructions above,
then do one of:

```
make build-vanilla-container
make build-standalone-container
make build-fleet-managed-container
```

To push the container to your registry of choice, use one of:

```
CONTAINER_IMAGE=example.com/library/cloud-defend:latest make push-vanilla-container
CONTAINER_IMAGE=example.com/library/cloud-defend:latest make push-standlone-container
CONTAINER_IMAGE=example.com/library/cloud-defend:latest make push-fleet-managed-container
```

substituting `example.com/library/cloud-defend:latest` with the path to your registry.

## Deploying

Step-by-step guides for deploying each type of container can be found in the
[`docs/`](docs) directory:

- [Vanilla deploys](docs/deploying-vanilla.md)
- [Standalone agent deploys](docs/deploying-standalone-agent.md)
- [Fleet-managed agent deploys](docs/deploying-fleet-managed-agent.md)

## Codebase Layout

```
LICENSE.txt
Makefile
NOTICE.txt
README.md
catalog-info.yaml
cmd
├── eventdumper          # Thin wrapper around BPF probes used in integration tests
├── generators           # Code invoked via go:generate at build time
│   ├── ecs
│   └── policy
└── main.go              # Entry point
deploy                   # Kubernetes deployment yaml and Dockerfiles
├── cluster
├── containers           # Dockerfiles for building Cloud Defend container images
└── kubernetes           # Kubernetes deployment yaml
docs
example-config.yaml      # Sample configuration file
go.mod
go.sum
licenses
logos
modules                  # Main body of Cloud Defend functionality, each module generally runs as its own goroutine
├── api                  # Debugging API
├── config               # Elastic Agent and on disk configuration manager
├── es                   # Elasticsearch communication code
├── events               # Event enrichment code
├── kubernetes           # Kubernetes API code
├── metrics              # Metrics (cpu/memory etc.) measurement code
├── sensor               # BPF sensor code
│   ├── probes           # Kernelspace BPF code
│   └─── proto           # BPF event deserialization code
└── service              # Interfaces used by all modules
pkg
├── buildinfo
├── cloud                # Cloud-provider specific (e.g. GKE, EKS) information retrieval code
├── diagnostic
├── ecs                  # Elastic common schema object definitions
├── endian
├── processdb            # Userspace process database
├── procfs               # Procfs scraping code
└── timeutils
test                     # Integration testing code
├── integration          # Code for running integration tests on actual Kubernetes clusters
└── mkt                  # "Multi kernel tester", integration tests that run on multiple kernels via a lightweight VM
tools
versions.json
```

## License

Cloud Defend is licensed under various licenses. See the
[LICENSE.txt](LICENSE.txt) file and the [licenses](licenses) directory for
details.
