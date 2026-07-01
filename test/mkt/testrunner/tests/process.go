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
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/elastic/cloud-defend/modules/sensor/proto"
	mkt "github.com/elastic/cloud-defend/test/mkt/testrunner/infra"
)

type processTestSpec struct {
	Name           string
	Policy         []string
	ExecutableName string
	ExecutablePath string
}

func processTestFromSpec(ts processTestSpec) mkt.Test {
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
process:
  selectors:
  - name: selector1
    operation: [ exec ]
{{- range .Policy}}
    {{.}}
{{- end}}
  responses:
  - match: [ selector1 ]
    actions: [ block ]`

	return mkt.Test{
		Policy:       mustExecuteTemplate(policyTmpl, ts),
		K8sResources: k8sResources,
		Setup: func(t *testing.T, ed *mkt.EventDumper, cfg mkt.Config) {
			RecreateTestDir(t)
			mkt.CopyFile(t, filepath.Join(cfg.TestBinsDirPath, ts.ExecutableName), ts.ExecutablePath)
		},
		Run: func(t *testing.T, m *mkt.EventDumper, cfg mkt.Config) {
			mkt.InCgroup(t, func(t *testing.T) {
				out := mkt.RunCommand(t, ts.ExecutablePath)
				require.ErrorIs(t, out.Err, unix.EPERM)
			})

			event := m.NextExecFromProcessName(t, ts.ExecutableName)
			require.Equal(t, proto.LsmBprmCheckSecurity, event.Meta.HookPoint)
			require.False(t, event.Meta.Log)
			require.False(t, event.Meta.Alert)
			require.True(t, event.Meta.Block)

			eventBody := event.Body.(map[string]any)
			require.Equal(t, eventBody["filename"], ts.ExecutablePath)
		},
	}
}

func init() {
	executableName := "do_nothing"
	executablePath := filepath.Join(tmpTestDir, executableName)
	// Assumes no one setproctitles, should be good enough
	ourExecutable := filepath.Base(os.Args[0])

	specs := []processTestSpec{
		{
			Name:           "process_executable",
			Policy:         []string{fmt.Sprintf("processExecutable: [ %s ]", executablePath)},
			ExecutableName: executableName,
			ExecutablePath: executablePath,
		},
		{
			Name:           "process_name",
			Policy:         []string{fmt.Sprintf("processName: [ %s ]", ourExecutable)},
			ExecutableName: executableName,
			ExecutablePath: executablePath,
		},
	}

	for _, ts := range specs {
		mkt.Register(ts.Name, processTestFromSpec(ts))
	}
}
