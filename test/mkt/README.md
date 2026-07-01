# Cloud Defend eBPF Multi-Kernel Tester

This directory contains infrastructure that allows us to run tests against our
eBPF probes on multiple kernels.

For more info, refer to: https://github.com/elastic/ebpf/blob/main/testing/README.md

## Running Tests

Before running tests, you will need to have built eventdumper, the testrunner, the initramfs and the test binaries with:

```sh
make clean
CLANG=clang make generate
make build-mkt
```

To run tests, you will need to have a directory containing all the kernel
images you want to test. Then invoke:

```
./run_tests.sh <packaged artifacts directory> <kernel images>
```
e.g.
```
./run_tests.sh ../../artifacts ./kernel_builder/kernels/bin/x86_64/linux-x86_64-5.15
```

or, if the tests need to run on the local kernel:
```
./run_tests.sh ../../artifacts
```

## Building Kernels

https://github.com/elastic/ebpf/blob/main/testing/README.md#building-kernels
