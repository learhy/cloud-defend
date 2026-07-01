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

package infra

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/opencontainers/runc/libcontainer/cgroups"
	"github.com/opencontainers/runc/libcontainer/cgroups/fs2"
	"github.com/stretchr/testify/require"
)

// This is a JSON type printed by the test binaries
type TestPidInfo struct {
	Tid          int64  `json:"tid"`
	Tgid         int64  `json:"tgid"`
	Ppid         int64  `json:"ppid"`
	Pgid         int64  `json:"pgid"`
	Sid          int64  `json:"sid"`
	CapPermitted uint64 `json:"cap_permitted,string"`
	CapEffective uint64 `json:"cap_effective,string"`
}

const (
	policyPath       = "/tmp/cloud_defend.yaml"
	k8sResourcesPath = "/tmp/fake-k8s.yaml"
)

type Output struct {
	Err            error
	Stdout, Stderr bytes.Buffer
}

var (
	cgBase = "/sys/fs/cgroup"
	cgFake = filepath.Join(
		cgBase,
		"kubepods.slice",
		"kubepods-burstable.slice",
		"kubepods-burstable-pod1acba065_6b90_4e7c_8222_ac920e8d19cc.slice",
		"cri-containerd-58ddb344496acfeb34e5bb4d4f7bbdc6754f7a47ba59d6b45a6727f892373391.scope",
	)
	cgOnce sync.Once
)

func RunCommand(t *testing.T, path string, args ...string) Output {
	t.Helper()
	var out Output

	cmd := exec.Command(path, args...)
	cmd.Stdout = &out.Stdout
	cmd.Stderr = &out.Stderr
	out.Err = cmd.Run()

	return out
}

func InCgroup(t *testing.T, f func(t *testing.T)) {
	t.Helper()

	cgOnce.Do(func() {
		cgm, err := cgroups.GetCgroupMounts(true)
		require.Nil(t, err)
		if len(cgm) > 0 {
			return
		}
		require.NoError(t, syscall.Mount("cgroup2", cgBase, "cgroup2", uintptr(0), ""))
	})

	mgr, err := fs2.NewManager(nil, cgFake)
	require.NoError(t, err)
	require.NoError(t, mgr.Apply(os.Getpid()))

	f(t)

	rootMgr, err := fs2.NewManager(nil, cgBase)
	require.NoError(t, err)
	require.NoError(t, rootMgr.Apply(os.Getpid()))

	require.NoError(t, mgr.Destroy())
}

func RunTestBin(t *testing.T, name string, args ...string) ([]byte, error) {
	t.Helper()
	return exec.Command(filepath.Join(Cfg.TestBinsDirPath, name), args...).CombinedOutput()
}

func WritePolicyToDisk(t *testing.T, policy string) {
	t.Helper()

	// The policy passed in is just the stuff under security-context in the
	// config. We prepend dummy values for the rest of the config so that the
	// binary accepts it
	header := `
elasticsearch:
  api_key: ""
  hosts:
    - ""
data_streams:
  alerts: cloud_defend.alerts
  file: cloud_defend.file
  process: cloud_defend.process
  metrics: cloud_defend.metrics
package_policy:
  package_policy_id: ""
  package_policy_revision: 2
security-policy:`

	var sb strings.Builder
	sb.Write([]byte(header))
	sb.Write([]byte("\n"))
	// Policy needs to be indented 2 spaces to be under security-policy
	sb.Write([]byte(strings.ReplaceAll(policy, "\n", "\n  ")))

	WriteFile(t, policyPath, []byte(sb.String()), 0o775)
}

func WriteFile(t *testing.T, name string, data []byte, perm fs.FileMode) {
	t.Helper()
	require.Nil(t, os.WriteFile(name, data, perm))
	syscall.Sync()
}

func RemoveFile(t *testing.T, name string) {
	t.Helper()
	err := os.Remove(name)
	require.True(t, err == nil || os.IsNotExist(err))
	syscall.Sync()
}

func MkdirAll(t *testing.T, path string, perm fs.FileMode) {
	t.Helper()
	require.Nil(t, os.MkdirAll(path, perm))
}

func RemoveAll(t *testing.T, path string) {
	t.Helper()
	require.Nil(t, os.RemoveAll(path))
}

func FileExists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Stat(path)
	return err == nil
}

func CopyFile(t *testing.T, oldPath, newPath string) {
	t.Helper()

	b, err := os.ReadFile(oldPath)
	require.Nil(t, err)
	require.Nil(t, os.WriteFile(newPath, b, 0o775))
}
