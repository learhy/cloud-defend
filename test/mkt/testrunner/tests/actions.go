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
	"errors"
	"fmt"
	"io/fs"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/elastic/cloud-defend/modules/sensor/proto"
	mkt "github.com/elastic/cloud-defend/test/mkt/testrunner/infra"
)

type actionsTestSpec struct {
	Name    string
	Actions string
	Log     bool
	Alert   bool
	Block   bool
}

var actionsK8sResources = `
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

func fileTestFromSpec(ts actionsTestSpec) mkt.Test {
	policyTmpl := `
file:
  selectors:
  - name: match_create_exe
    targetFilePath: [ /etc/test/non-executable ]
  responses:
  - match: [ match_create_exe ]
    actions: [ %s ]`

	return mkt.Test{
		Policy:       fmt.Sprintf(policyTmpl, ts.Actions),
		K8sResources: actionsK8sResources,
		Setup: func(t *testing.T, ed *mkt.EventDumper, cfg mkt.Config) {
			RecreateTestDir(t)
			mkt.WriteFile(t, nonExecutablePath, []byte{}, 0o644)
		},
		Run: func(t *testing.T, m *mkt.EventDumper, cfg mkt.Config) {
			mkt.InCgroup(t, func(t *testing.T) {
				err := syscall.Chmod(nonExecutablePath, 0o755)
				if ts.Block {
					require.ErrorIs(t, err, unix.EPERM)
				} else {
					require.Nil(t, err)
				}
			})

			event := m.NextEventWithFilename(t, proto.FileCreateExecutable, nonExecutablePath)
			require.Equal(t, proto.LsmPathChmod, event.Meta.HookPoint)

			require.Equal(t, ts.Log, event.Meta.Log)
			require.Equal(t, ts.Alert, event.Meta.Alert)
			require.Equal(t, ts.Block, event.Meta.Block)

			eventBody := event.Body.(map[string]any)
			require.Equal(t, eventBody["filename"], nonExecutablePath)
		},
	}
}

func forkTestFromSpec(ts actionsTestSpec) mkt.Test {
	policyTmpl := `
process:
  selectors:
  - name: match_fork
    processName: [ fork_status ]
    operation: [ fork ]
  responses:
  - match: [ match_fork ]
    actions: [ %s ]`

	return mkt.Test{
		Policy:       fmt.Sprintf(policyTmpl, ts.Actions),
		K8sResources: actionsK8sResources,
		Setup:        func(t *testing.T, ed *mkt.EventDumper, cfg mkt.Config) {},
		Run: func(t *testing.T, m *mkt.EventDumper, cfg mkt.Config) {
			var binData struct {
				ParentInfo mkt.TestPidInfo `json:"parent_info"`
				Err        uint32          `json:"err"`
			}

			mkt.InCgroup(t, func(t *testing.T) {
				output, err := mkt.RunTestBin(t, "fork_status")
				require.NoError(t, err)

				if err := json.Unmarshal(output, &binData); err != nil {
					t.Logf("could not unmarshal json (%s): %s", output, err)
					t.FailNow()
				}
			})

			event := m.NextEventFiltered(t, func(ev proto.Event) bool {
				if ev.Meta.Type != proto.ProcessFork {
					return false
				}

				pPid, ok := ev.Body.(map[string]any)["parent_pids"].(map[string]any)["tgid"].(float64)
				return ok && uint32(pPid) == uint32(binData.ParentInfo.Tgid)
			})

			if ts.Block {
				require.Equal(t, proto.LsmTaskAlloc, event.Meta.HookPoint)

				require.False(t, event.Meta.Log)
				require.False(t, event.Meta.Alert)
				require.True(t, event.Meta.Block)
			} else {
				require.Equal(t, proto.TracepointSchedProcessFork, event.Meta.HookPoint)

				require.Equal(t, ts.Log, event.Meta.Log)
				require.Equal(t, ts.Alert, event.Meta.Alert)
				require.False(t, event.Meta.Block)
			}
		},
	}
}

func execTestFromSpec(ts actionsTestSpec) mkt.Test {
	policyTmpl := `
process:
  selectors:
  - name: match_exec
    operation: [ exec ]
  responses:
  - match: [ match_exec ]
    actions: [ %s ]`

	return mkt.Test{
		Policy:       fmt.Sprintf(policyTmpl, ts.Actions),
		K8sResources: actionsK8sResources,
		Setup:        func(t *testing.T, ed *mkt.EventDumper, cfg mkt.Config) {},
		Run: func(t *testing.T, m *mkt.EventDumper, cfg mkt.Config) {
			mkt.InCgroup(t, func(t *testing.T) {
				_, err := mkt.RunTestBin(t, "do_nothing")

				if ts.Block {
					var perr *fs.PathError
					if errors.As(err, &perr) {
						require.Equal(t, perr.Err, unix.EPERM)
					} else {
						t.Logf("expected EPERM, got error: %v", err)
						t.FailNow()
					}
				} else {
					require.Nil(t, err)
				}
			})

			event := m.NextExecFromProcessName(t, "do_nothing")

			if ts.Block {
				require.Equal(t, proto.LsmBprmCheckSecurity, event.Meta.HookPoint)

				require.False(t, event.Meta.Log)
				require.False(t, event.Meta.Alert)
				require.True(t, event.Meta.Block)
			} else {
				require.Equal(t, proto.TracepointSchedProcessExec, event.Meta.HookPoint)

				require.Equal(t, ts.Log, event.Meta.Log)
				require.Equal(t, ts.Alert, event.Meta.Alert)
				require.False(t, event.Meta.Block)
			}
		},
	}
}

func init() {
	testSpecs := []actionsTestSpec{
		{
			Name:    "log",
			Actions: "log",
			Log:     true,
		},
		{
			Name:    "log_alert",
			Actions: "log, alert",
			Log:     true,
			Alert:   true,
		},
		{
			Name:    "log_alert_block",
			Actions: "log, alert, block",
			Log:     true,
			Alert:   true,
			Block:   true,
		},
		{
			Name:    "log_block",
			Actions: "log, block",
			Log:     true,
			Block:   true,
		},
		{
			Name:    "alert_block",
			Actions: "alert, block",
			Alert:   true,
			Block:   true,
		},
	}

	for _, ts := range testSpecs {
		mkt.Register(fmt.Sprintf("file_actions_%s", ts.Name), fileTestFromSpec(ts))
		mkt.Register(fmt.Sprintf("process_actions_fork_%s", ts.Name), forkTestFromSpec(ts))
		mkt.Register(fmt.Sprintf("process_actions_exec_%s", ts.Name), execTestFromSpec(ts))
	}
}
