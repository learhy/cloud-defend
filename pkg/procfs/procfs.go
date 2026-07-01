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

package procfs

import (
	"strconv"
	"strings"
	"time"

	p "github.com/prometheus/procfs"

	"github.com/elastic/cloud-defend/modules/sensor/proto"
	"github.com/elastic/cloud-defend/pkg/log"
	"github.com/elastic/cloud-defend/pkg/timeutils"

	"golang.org/x/sys/unix"
)

func MajorTty(ttyNr uint32) uint16 {
	return uint16((ttyNr >> 8) & 0xff)
}

func MinorTty(ttyNr uint32) uint16 {
	return uint16(((ttyNr & 0xfff00000) >> 20) | (ttyNr & 0xff))
}

// this interface exists so that we can inject a mock procfs reader for deterministic testing
type Reader interface {
	GetBootTime() (time.Time, error)
	GetExe(pid uint32) (string, error)
	GetEnviron(pid uint32) (map[string]string, error)
	GetCwd(pid uint32) (string, error)
	GetStat(pid uint32) (Stat, error)
	GetAllProcesses() ([]ProcessInfo, error)
}

type ProcfsReader struct {
	logger log.Logger
}

func NewProcfsReader(logger log.Logger) ProcfsReader {
	return ProcfsReader{
		logger: logger.Named("procfs"),
	}
}

type Stat p.ProcStat

type ProcessInfo struct {
	Pids       proto.PidInfo
	Creds      proto.CredInfo
	CTty       proto.TtyDev
	Argv       []string
	Cwd        string
	Env        map[string]string
	Filename   string
	CGroupPath string
}

func credsFromProc(proc p.Proc) (proto.CredInfo, error) {
	status, err := proc.NewStatus()
	if err != nil {
		return proto.CredInfo{}, err
	}

	ruid, err := strconv.Atoi(status.UIDs[0])
	if err != nil {
		return proto.CredInfo{}, err
	}

	euid, err := strconv.Atoi(status.UIDs[1])
	if err != nil {
		return proto.CredInfo{}, err
	}

	suid, err := strconv.Atoi(status.UIDs[2])
	if err != nil {
		return proto.CredInfo{}, err
	}

	rgid, err := strconv.Atoi(status.GIDs[0])
	if err != nil {
		return proto.CredInfo{}, err
	}

	egid, err := strconv.Atoi(status.GIDs[1])
	if err != nil {
		return proto.CredInfo{}, err
	}

	sgid, err := strconv.Atoi(status.GIDs[2])
	if err != nil {
		return proto.CredInfo{}, err
	}

	// procfs library doesn't grab CapEff or CapPrm, make the direct syscall
	hdr := unix.CapUserHeader{
		Version: unix.LINUX_CAPABILITY_VERSION_3,
		Pid:     int32(proc.PID),
	}
	var data [2]unix.CapUserData
	err = unix.Capget(&hdr, &data[0])
	if err != nil {
		return proto.CredInfo{}, err
	}
	permitted := uint64(data[1].Permitted) << 32
	permitted += uint64(data[0].Permitted)
	effective := uint64(data[1].Effective) << 32
	effective += uint64(data[0].Effective)

	return proto.CredInfo{
		Ruid:         uint32(ruid),
		Euid:         uint32(euid),
		Suid:         uint32(suid),
		Rgid:         uint32(rgid),
		Egid:         uint32(egid),
		Sgid:         uint32(sgid),
		CapPermitted: permitted,
		CapEffective: effective,
	}, nil
}

// returns empty slice on error
func (r ProcfsReader) GetAllProcesses() ([]ProcessInfo, error) {
	procs, err := p.AllProcs()
	if err != nil {
		return nil, err
	}

	ret := make([]ProcessInfo, 0)
	for _, proc := range procs {
		pid := uint32(proc.PID)

		// All other info can be best effort, but failing to get pid info and
		// start time is needed to register the process in the database
		stat, err := proc.Stat()
		if err != nil {
			r.logger.Errorf("failed to read /proc/%d/stat: %v", pid, err)
			continue
		}

		argv, err := proc.CmdLine()
		if err != nil {
			argv = []string{}
		}

		exe, err := proc.Executable()
		if err != nil {
			if len(argv) > 0 {
				r.logger.Debugf("pid %d: got executable from cmdline: %s", pid, argv[0])
				exe = argv[0]
			} else {
				r.logger.Debugf("pid %d: failed to get executable path: %v", pid, err)
				exe = ""
			}
		}

		environ, err := r.GetEnviron(pid)
		if err != nil {
			environ = nil
		}

		cwd, err := proc.Cwd()
		if err != nil {
			cwd = ""
		}

		creds, err := credsFromProc(proc)
		if err != nil {
			creds = proto.CredInfo{}
		}

		cGroupPath := ""
		cgroups, err := proc.Cgroups()
		if err == nil {
		out:
			// Find the cgroup path from the PID controller.
			// NOTE: This does not support the unified hierarchy from cgroup v2, as bpf also does not currently support it.
			// When support is added for unified hierarchies, it should be added in bpf and userspace at the same time.
			// (Currently all supported cgroup v2 systems (GKE) are working as they send backwards compatible v1 hierarchies as well)
			for _, cgroup := range cgroups {
				for _, controller := range cgroup.Controllers {
					if controller == "pids" {
						cGroupPath = cgroup.Path
						break out
					}
				}
			}
		}

		startTimeNs := timeutils.TicksToNs(stat.Starttime)
		ret = append(ret, ProcessInfo{
			Pids: proto.PidInfo{
				StartTimeNs: startTimeNs,
				Tid:         pid,
				Tgid:        pid,
				Ppid:        uint32(stat.PPID),
				Pgid:        uint32(stat.PGRP),
				Sid:         uint32(stat.Session),
			},
			Creds: creds,
			CTty: proto.TtyDev{
				Major: MajorTty(uint32(stat.TTY)),
				Minor: MinorTty(uint32(stat.TTY)),
			},
			Cwd:        cwd,
			Argv:       argv,
			Env:        environ,
			Filename:   exe,
			CGroupPath: cGroupPath,
		})
	}

	return ret, nil
}

func (r ProcfsReader) GetBootTime() (time.Time, error) {
	fs, err := p.NewDefaultFS()
	if err != nil {
		return time.Time{}, err
	}

	stat, err := fs.Stat()
	if err != nil {
		return time.Time{}, err
	}

	return time.Unix(int64(stat.BootTime), 0), nil
}

func (r ProcfsReader) GetExe(pid uint32) (string, error) {
	proc, err := p.NewProc(int(pid))
	if err != nil {
		return "", err
	}

	return proc.Executable()
}

func (r ProcfsReader) GetCwd(pid uint32) (string, error) {
	proc, err := p.NewProc(int(pid))
	if err != nil {
		return "", err
	}

	return proc.Cwd()
}

func (r ProcfsReader) GetEnviron(pid uint32) (map[string]string, error) {
	proc, err := p.NewProc(int(pid))
	if err != nil {
		return nil, err
	}

	flatEnviron, err := proc.Environ()
	if err != nil {
		return nil, err
	}

	ret := make(map[string]string)
	for _, entry := range flatEnviron {
		index := strings.Index(entry, "=")
		if index == -1 {
			continue
		}

		ret[entry[0:index]] = entry[index:]
	}

	return ret, nil
}

func (r ProcfsReader) GetStat(pid uint32) (Stat, error) {
	proc, err := p.NewProc(int(pid))
	if err != nil {
		return Stat{}, err
	}

	ret, err := proc.Stat()
	return Stat(ret), err
}
