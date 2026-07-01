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
	"encoding/json"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/elastic/cloud-defend/modules/sensor/proto"
	mkt "github.com/elastic/cloud-defend/test/mkt/testrunner/infra"
)

func init() {
	k8sRes := `
fake_resources:
  pods:
    - uid: "1acba065_6b90_4e7c_8222_ac920e8d19cc"
      spec:
        name: "fake-resource-1"
        node_name: "node-1"
        containers:
          "container-1":
            name: "container-1"
      status:
        host_ip: 1.2.3.4
        container_statuses:
          "container-1":
            "name": "container-1"
            "id": "58ddb344496acfeb34e5bb4d4f7bbdc6754f7a47ba59d6b45a6727f892373391"
            "image_hash": "qwerty1"`

	policy := `
file:
  selectors:
  - name: no_create_exe
    operation: [ createExecutable ]
    targetFilePath: [ /etc/test/non-executable ]
  responses:
  - match: [ no_create_exe ]
    actions: [ alert, block ]
`

	// The probes should check the paths in the policy against _namespace relative_
	// (not chroot-relative) paths. The do_chroot binary performs a chroot to
	// argv[1], then tries to create an executable. The policy above specifies the
	// namespace relative path (/etc/test/non-executable). This test ensures:
	//
	// 1) Policy is run correctly (i.e. the action is blocked and alerted on)
	// 2) The  filename field in the passed up event is namespace relative
	test := mkt.Test{
		Policy:       policy,
		K8sResources: k8sRes,
		Setup: func(t *testing.T, ed *mkt.EventDumper, cfg mkt.Config) {
			RecreateTestDir(t)
		},
		Run: func(t *testing.T, m *mkt.EventDumper, cfg mkt.Config) {
			var binData struct {
				ParentInfo mkt.TestPidInfo `json:"parent_info"`
				Err        uint32          `json:"err"`
			}

			mkt.InCgroup(t, func(t *testing.T) {
				output, err := mkt.RunTestBin(t, "do_chroot", tmpTestDir)
				require.NoError(t, err)

				if err := json.Unmarshal(output, &binData); err != nil {
					t.Logf("could not unmarshal json (%s): %s", output, err)
					t.FailNow()
				}

				require.Equal(t, unix.EPERM, syscall.Errno(binData.Err))
			})

			event := m.NextEventWithFilename(t, proto.FileCreateExecutable, nonExecutablePath)

			require.Equal(t, proto.LsmPathChmod, event.Meta.HookPoint)
			require.False(t, event.Meta.Log)
			require.True(t, event.Meta.Alert)
			require.True(t, event.Meta.Block)

			eventBody := event.Body.(map[string]any)
			require.Equal(t, eventBody["filename"], nonExecutablePath)
		},
	}
	mkt.Register("chroot_paths_are_ns_relative", test)
}
