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
	"bytes"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"runtime/pprof"

	"github.com/davecgh/go-spew/spew"
)

var filepaths = map[Kind]string{
	KindSystemProcMounts:           "/proc/mounts",
	KindSystemProcMeminfo:          "/proc/meminfo",
	KindSystemProcCpuinfo:          "/proc/cpuinfo",
	KindSystemProcUptime:           "/proc/uptime",
	KindSystemProcVersion:          "/proc/version",
	KindSystemProcVersionSignature: "/proc/version_signature",
	KindSystemProcCmdline:          "/proc/cmdline",
	KindSystemSysKernelLSM:         "/sys/kernel/security/lsm",
	KindSystemTracePipe:            "/sys/kernel/debug/tracing/trace",
}

func (d *diags) collectSystemDiagnostics() {
	for k, fpath := range filepaths {
		d.registerFile(k, fpath)
	}
}

func (d *diags) collectApplicationDiagnostics() {
	runtime.GC()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	d.Register(KindGoRuntimeMemStats, spew.Sdump(ms))
	d.Register(KindGoRuntimeNumGoroutine, runtime.NumGoroutine())

	var gcs debug.GCStats
	debug.ReadGCStats(&gcs)
	d.Register(KindGoDebugGCStats, spew.Sdump(gcs))

	d.registerPprof(KindGoPprofHeap, "heap")
	d.registerPprof(KindGoPprofAllocs, "allocs")
	d.registerPprof(KindGoPprofGoroutine, "goroutine")
	d.registerPprof(KindGoPprofBlock, "block")
	d.registerPprof(KindGoPprofMutex, "mutex")
}

func (d *diags) registerPprof(k Kind, prof string) {
	var buf bytes.Buffer
	if err := pprof.Lookup(prof).WriteTo(&buf, 0); err != nil {
		d.Register(k, fmt.Sprintf("pprof lookup for %s: %v", prof, err))
		return
	}
	d.Register(k, buf.String())
}

func (d *diags) registerFile(k Kind, fpath string) {
	content, err := os.ReadFile(fpath)
	if err != nil {
		d.Register(k, fmt.Sprintf("read %s: %v", fpath, err))
		return
	}
	d.Register(k, string(content))
}
