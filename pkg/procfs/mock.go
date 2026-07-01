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
	"time"

	"github.com/elastic/cloud-defend/modules/sensor/proto"
	"github.com/elastic/cloud-defend/pkg/timeutils"
)

type MockReader struct {
	entries map[uint32]MockEntry
}

type MockEntry struct {
	Exe     string
	Environ map[string]string
	Stat    Stat
	Cwd     string
}

func NewMockReader() *MockReader {
	return &MockReader{
		entries: make(map[uint32]MockEntry),
	}
}

func (mock *MockReader) GetBootTime() (time.Time, error) {
	return time.Time{}, nil
}

func (mock *MockReader) AddEntry(pid uint32, entry MockEntry) {
	mock.entries[pid] = entry
}

func (mock *MockReader) GetExe(pid uint32) (string, error) {
	return mock.entries[pid].Exe, nil
}

func (mock *MockReader) GetEnviron(pid uint32) (map[string]string, error) {
	return mock.entries[pid].Environ, nil
}

func (mock *MockReader) GetCwd(pid uint32) (string, error) {
	return mock.entries[pid].Cwd, nil
}

func (mock *MockReader) GetStat(pid uint32) (Stat, error) {
	return mock.entries[pid].Stat, nil
}

// doesn't return anything right now
func (mock *MockReader) GetAllProcesses() ([]ProcessInfo, error) {
	ret := make([]ProcessInfo, 0)

	for pid, entry := range mock.entries {
		ret = append(ret, ProcessInfo{
			Pids: proto.PidInfo{
				StartTimeNs: timeutils.TicksToNs(entry.Stat.Starttime),
				Tid:         pid,
				Tgid:        pid,
				Ppid:        uint32(entry.Stat.PPID),
				Pgid:        uint32(entry.Stat.PGRP),
				Sid:         uint32(entry.Stat.Session),
			},
			Cwd:      entry.Cwd,
			Env:      entry.Environ,
			Filename: entry.Exe,
		})
	}

	return ret, nil
}
