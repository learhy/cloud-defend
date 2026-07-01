// Licensed to Elasticsearch B.V. under one or more contributor
// license agreements. See the NOTICE file distributed with
// this work for additional information regarding copyright
// ownership. Elasticsearch B.V. licenses this file to you under
// the Apache License, Version 2.0 (the "License"); you may
// not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package diagnostic

import (
	"fmt"
	"strings"
	"time"
)

type Kind string

const (
	KindLogs                       Kind = "cloud_defend.log"
	KindErrorLogs                  Kind = "cloud_defend_error.log"
	KindCloudMetadata              Kind = "cloud_metadata"
	KindConfigFilePrevious         Kind = "config_file_previous"
	KindConfigFile                 Kind = "config_file"
	KindSystemProcMounts           Kind = "system_proc_mounts"
	KindSystemProcMeminfo          Kind = "system_proc_meminfo"
	KindSystemProcCpuinfo          Kind = "system_proc_cpuinfo"
	KindSystemProcUptime           Kind = "system_proc_uptime"
	KindSystemProcVersion          Kind = "system_proc_version"
	KindSystemProcVersionSignature Kind = "system_proc_version_signature"
	KindSystemProcCmdline          Kind = "system_proc_cmdline"
	KindSystemSysKernelLSM         Kind = "system_sys_kernel_lsm"
	KindSystemTracePipe            Kind = "system_trace_pipe"
	KindKubernetesServicePods      Kind = "kubernetes_service_pods"
	KindKubernetesPods             Kind = "kubernetes_pods"
	KindKubernetesNodes            Kind = "kubernetes_nodes"
	KindKubernetesEvents           Kind = "kubernetes_events"
	KindKubernetesConfigMaps       Kind = "kubernetes_configmaps"
	KindGoRuntimeMemStats          Kind = "go_runtime_mem_stats"
	KindGoRuntimeNumGoroutine      Kind = "go_runtime_num_goroutine"
	KindGoDebugGCStats             Kind = "go_debug_gc_stats"
	KindGoPprofHeap                Kind = "go_profile_heap.pprof"
	KindGoPprofAllocs              Kind = "go_profile_allocs.pprof"
	KindGoPprofGoroutine           Kind = "go_profile_goroutine.pprof"
	KindGoPprofBlock               Kind = "go_profile_block.pprof"
	KindGoPprofMutex               Kind = "go_profile_mutex.pprof"
	KindBPFVerifierLog             Kind = "bpf_verifier_log"
)

func (k Kind) skipHeader() bool {
	return strings.HasSuffix(string(k), ".pprof")
}

type diagnostic struct {
	data    string
	created time.Time
}

type log struct {
	logger  string
	level   int8
	created time.Time
	message string
}

func (l log) String() string {
	return fmt.Sprintf("%v %s(%s): %s", l.created, l.logger, level(l.level), l.message)
}

func level(l int8) string {
	switch l {
	case -1:
		return "DEBUG"
	case 0:
		return "INFO"
	case 1:
		return "WARNING"
	case 2:
		return "ERROR"
	case 3:
		return "FATAL"
	case 4:
		return "PANIC"
	case 5:
		return "DPANIC"
	default:
		return "INVALID"
	}
}
