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

package tests

import (
	"fmt"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/elastic/cloud-defend/modules/sensor/proto"
	mkt "github.com/elastic/cloud-defend/test/mkt/testrunner/infra"
)

type operationsTestSpec struct {
	Name       string
	Operations string
	EventType  proto.Type
	HookPoint  proto.HookPoint
	SetupFunc  func(t *testing.T, path string)
	TestFunc   func(t *testing.T, path string) error
}

func operationsTestFromSpec(ts operationsTestSpec) mkt.Test {
	k8sResources := `
fake_resources:
  pods:
    - uid: "1acba065_6b90_4e7c_8222_ac920e8d19cc"
      labels:
        first: "cloud-defend-label"
      annotations:
        second: "cloud-defend-annotation"
      spec:
        name: "fake-resource-1"
        namespace: "default"
        node_name: "node-1"
        containers:
          "container-1":
            name: "container-1"
            image_name_short: "nginx"
      status:
        host_ip: 1.2.3.4
        container_statuses:
          "container-1":
            "name": "container-1"
            "id": "58ddb344496acfeb34e5bb4d4f7bbdc6754f7a47ba59d6b45a6727f892373391"
            "image_hash": "qwerty1"`

	policyTmpl := `
file:
  selectors:
  - name: selector1
    targetFilePath: [ /etc/test/file ]
    operation: [ %s ]
  responses:
  - match: [ selector1 ]
    actions: [ alert, block ]`

	return mkt.Test{
		Policy:       fmt.Sprintf(policyTmpl, ts.Operations),
		K8sResources: k8sResources,
		Setup: func(t *testing.T, ed *mkt.EventDumper, cfg mkt.Config) {
			ts.SetupFunc(t, testFilePath)
		},
		Run: func(t *testing.T, m *mkt.EventDumper, cfg mkt.Config) {
			mkt.InCgroup(t, func(t *testing.T) {
				err := ts.TestFunc(t, testFilePath)
				require.ErrorIs(t, err, unix.EPERM)
			})

			event := m.NextEventWithFilename(t, ts.EventType, testFilePath)
			require.Equal(t, ts.HookPoint, event.Meta.HookPoint)

			require.Equal(t, false, event.Meta.Log)
			require.Equal(t, true, event.Meta.Alert)
			require.Equal(t, true, event.Meta.Block)

			eventBody := event.Body.(map[string]any)
			require.Equal(t, eventBody["filename"], testFilePath)
		},
	}
}

func init() {
	testSpecs := []operationsTestSpec{
		{
			Name:       "create_file",
			Operations: "createFile",
			EventType:  proto.FileCreateFile,
			HookPoint:  proto.LsmPathMknod,
			SetupFunc: func(t *testing.T, path string) {
				RecreateTestDir(t)
			},
			TestFunc: func(t *testing.T, path string) error {
				fd, err := syscall.Creat(path, 0o555)
				syscall.Close(fd)
				return err
			},
		},
		{
			Name:       "modify_file",
			Operations: "modifyFile",
			EventType:  proto.FileModifyFile,
			HookPoint:  proto.LsmFileOpen,
			SetupFunc: func(t *testing.T, path string) {
				RecreateTestDir(t)

				fd, err := syscall.Creat(path, 0o666)
				require.NoError(t, err)
				syscall.Close(fd)
			},
			TestFunc: func(t *testing.T, path string) error {
				fd, err := syscall.Open(path, syscall.O_RDWR, 0)
				syscall.Close(fd)
				return err
			},
		},
		{
			Name:       "delete_file",
			Operations: "deleteFile",
			EventType:  proto.FileDeleteFile,
			HookPoint:  proto.LsmPathUnlink,
			SetupFunc: func(t *testing.T, path string) {
				RecreateTestDir(t)

				fd, err := syscall.Creat(path, 0o666)
				require.NoError(t, err)
				syscall.Close(fd)
			},
			TestFunc: func(t *testing.T, path string) error {
				return syscall.Unlink(path)
			},
		},
		{
			Name:       "create_executable",
			Operations: "createExecutable",
			EventType:  proto.FileCreateExecutable,
			HookPoint:  proto.LsmPathChmod,
			SetupFunc: func(t *testing.T, path string) {
				RecreateTestDir(t)

				fd, err := syscall.Creat(path, 0o666)
				require.NoError(t, err)
				syscall.Close(fd)
			},
			TestFunc: func(t *testing.T, path string) error {
				return syscall.Chmod(path, 0o755)
			},
		},
		{
			Name:       "modify_executable",
			Operations: "modifyExecutable",
			EventType:  proto.FileModifyExecutable,
			HookPoint:  proto.LsmFileOpen,
			SetupFunc: func(t *testing.T, path string) {
				RecreateTestDir(t)

				fd, err := syscall.Creat(path, 0o777)
				require.NoError(t, err)
				syscall.Close(fd)
			},
			TestFunc: func(t *testing.T, path string) error {
				fd, err := syscall.Open(path, syscall.O_RDWR, 0)
				syscall.Close(fd)
				return err
			},
		},
	}

	for _, ts := range testSpecs {
		mkt.Register(fmt.Sprintf("file_operations_%s", ts.Name), operationsTestFromSpec(ts))
	}
}
