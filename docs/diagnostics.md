# Diagnostics


### Agent managed (fleet/standalone)

In agent-managed deployments, diagnostics can be requested by going to `hamburger in upper left -> Fleet`. There will be a list of agents, click on the `Action` menù of the desired agent and `Request diagnostics .zip`.
Once the download is complete and the content is unzipped, `cloud-defend` diagnostics will be available at `./components/cloud_defend-control-*/cloud_defend-control-*/cloud-defend.tar.gz`.


### Vanilla mode

Once started, the application will start an API server (by default on `localhost:5000`).

To request a diagnostics dump, run `curl -X POST localhost:5000/diagnostics/dump` which will create a tar archive at the path indicated in the response:

```
➜  /tmp curl -X POST localhost:5000/diagnostics/dump
diagnostic file available at /tmp/cloud-defend-diagnostics-2840609275/diagnostics.tar.gz
```

Once unpacked, the archive will contain a lot of diagnostic files:

```
➜  cloud-defend-diagnostics-2840609275 ls
go_debug_gc_stats        go_profile_goroutine.pprof  go_runtime_mem_stats      system_proc_cmdline    system_proc_kallsyms  system_proc_mounts       system_proc_uptime             system_sys_kernel_lsm
go_profile_allocs.pprof  go_profile_heap.pprof       go_runtime_num_goroutine  system_proc_cpuinfo    system_proc_meminfo   system_proc_stat         system_proc_version
go_profile_block.pprof   go_profile_mutex.pprof      system_proc_bootconfig    system_proc_diskstats  system_proc_modules   system_proc_sys_boot_id  system_proc_version_signature
```

Almost all of them are text files:

```
➜  cloud-defend-diagnostics-2840609275 cat system_proc_mounts
Diagnostic system_proc_mounts created at 2023-01-11 15:52:42.429943419 +0100 CET m=+0.012685551

proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
devtmpfs /dev devtmpfs rw,nosuid,size=4096k,nr_inodes=1048576,mode=755,inode64 0 0
securityfs /sys/kernel/security securityfs rw,nosuid,nodev,noexec,relatime 0 0
tmpfs /dev/shm tmpfs rw,nosuid,nodev,inode64 0 0
devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000 0 0
tmpfs /run tmpfs rw,nosuid,nodev,size=6497192k,nr_inodes=819200,mode=755,inode64 0 0
cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot 0 0
pstore /sys/fs/pstore pstore rw,nosuid,nodev,noexec,relatime 0 0
efivarfs /sys/firmware/efi/efivars efivarfs rw,nosuid,nodev,noexec,relatime 0 0
bpf /sys/fs/bpf bpf rw,nosuid,nodev,noexec,relatime,mode=700 0 0
...
```

Some of them are `.pprof` files which are meant to be read by the [pprof](https://pkg.go.dev/runtime/pprof) tool:

```
➜  cloud-defend-diagnostics-2840609275 go tool pprof -top go_profile_allocs.pprof
File: cmd
Type: alloc_space
Time: Jan 11, 2023 at 3:52pm (CET)
Showing nodes accounting for 274.63MB, 96.30% of 285.18MB total
Dropped 79 nodes (cum <= 1.43MB)
      flat  flat%   sum%        cum   cum%
   65.33MB 22.91% 22.91%   127.92MB 44.86%  github.com/cilium/ebpf/btf.copier.copy
   62.28MB 21.84% 44.75%    62.28MB 21.84%  os.ReadFile
   39.55MB 13.87% 58.61%    39.55MB 13.87%  github.com/cilium/ebpf/btf.copyMembers (inline)
   13.92MB  4.88% 63.50%    13.92MB  4.88%  github.com/cilium/ebpf/btf.indexTypes
   11.97MB  4.20% 67.69%    18.29MB  6.41%  github.com/cilium/ebpf/btf.inflateRawTypes
   11.04MB  3.87% 71.57%    11.04MB  3.87%  fmt.(*buffer).writeString (inline)
   11.04MB  3.87% 75.44%    22.08MB  7.74%  fmt.Sprint
   11.04MB  3.87% 79.31%    95.40MB 33.45%  github.com/elastic/cloud-defend/pkg/diagnostic.(*diags).registerFile
      11MB  3.86% 83.16%       11MB  3.86%  github.com/cilium/ebpf/btf.(*FuncProto).copy
    7.10MB  2.49% 85.66%    10.10MB  3.54%  github.com/cilium/ebpf/btf.readTypes
    4.07MB  1.43% 87.08%     5.76MB  2.02%  github.com/cilium/ebpf/btf.inflateRawTypes.func3
    3.04MB  1.07% 88.15%     3.04MB  1.07%  github.com/cilium/ebpf/btf.(*typeDeque).push
       3MB  1.05% 89.20%        3MB  1.05%  runtime.allocm
       3MB  1.05% 90.25%        3MB  1.05%  encoding/binary.Read
       3MB  1.05% 91.30%    41.55MB 14.57%  github.com/cilium/ebpf/btf.(*Struct).copy
    2.98MB  1.05% 92.35%     5.48MB  1.92%  github.com/cilium/ebpf/btf.readStringTable
    2.50MB  0.88% 93.23%     2.50MB  0.88%  bufio.(*Scanner).Text (inline)
    2.24MB  0.79% 94.01%     2.24MB  0.79%  github.com/cilium/ebpf/btf.inflateRawTypes.func1 (partial-inline)
       2MB   0.7% 94.71%        2MB   0.7%  github.com/cilium/ebpf/btf.(*Enum).copy
       2MB   0.7% 95.42%        2MB   0.7%  github.com/cilium/ebpf/btf.(*Pointer).copy
    1.50MB  0.53% 95.94%     1.50MB  0.53%  github.com/cilium/ebpf/btf.(*Array).copy
    0.52MB  0.18% 96.12%     1.52MB  0.53%  k8s.io/apimachinery/pkg/runtime.(*Scheme).AddKnownTypeWithName
    0.51MB  0.18% 96.30%   176.72MB 61.97%  github.com/cilium/ebpf.newProgramWithOptions
...
```

```
➜  cloud-defend-diagnostics-2840609275 go tool pprof -web go_profile_heap.pprof
```

![pprof_web](https://user-images.githubusercontent.com/9884419/216110354-9f114701-5874-4b3b-a413-2a266d416e46.png)


To create and copy locally a diagnostics package, run:

```
kubectl -ndefault exec -it cloud-defend-7p7wf -- apt -y install curl
kubectl -ndefault exec -it cloud-defend-7p7wf -- curl -XPOST localhost:5000/diagnostics/dump  <-- this command will output the archive name
kubectl cp cloud-defend-7p7wf:/tmp/cloud-defend-diagnostics-838162519/diagnostics.tar.gz diagnostics.tar.gz
```

## Common issues

### BPF LSM is disabled

Verify BPF LSM is enabled:

```
sudo cat /sys/kernel/security/lsm
lockdown,capability,bpf
```

If it's not enabled, add/edit this line to `/etc/default/grub`, followed by a reboot.

```
# GRUB_CMDLINE_LINUX="lsm=lockdown,capability,bpf"
```

Run the above check again to validate BPF LSM is enabled.
