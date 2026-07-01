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

	"github.com/elastic/cloud-defend/modules/sensor/proto"
	mkt "github.com/elastic/cloud-defend/test/mkt/testrunner/infra"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

type volumeMountsTestSpec struct {
	Name          string
	Policy        []string
	VolumeMounts  []string
	ShouldSucceed bool
}

func volumeMountsTestFromSpec(ts volumeMountsTestSpec, policy, k8sResources string) mkt.Test {
	return mkt.Test{
		Policy:       policy,
		K8sResources: k8sResources,
		Setup: func(t *testing.T, ed *mkt.EventDumper, cfg mkt.Config) {
			RecreateTestDir(t)
			mkt.WriteFile(t, nonExecutablePath, []byte{}, 0o644)
		},
		Run: func(t *testing.T, m *mkt.EventDumper, cfg mkt.Config) {
			mkt.InCgroup(t, func(t *testing.T) {
				err := syscall.Chmod(nonExecutablePath, 0o755)
				if ts.ShouldSucceed {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, unix.EPERM)
				}
			})

			if ts.ShouldSucceed {
				return // No event will be generated
			}

			event := m.NextEventWithFilename(t, proto.FileCreateExecutable, nonExecutablePath)
			require.Equal(t, proto.LsmPathChmod, event.Meta.HookPoint)
			require.False(t, event.Meta.Log)
			require.True(t, event.Meta.Alert)
			require.True(t, event.Meta.Block)

			eventBody := event.Body.(map[string]any)
			require.Equal(t, eventBody["filename"], nonExecutablePath)
		},
	}
}

func init() {
	k8sResourcesTmplStr := `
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
            volume_mounts:
{{- range $i, $vm := .VolumeMounts}}
              - name: vm_{{$i}}
                read_only: false
                mount_path: {{$vm}}
{{- end}}
      status:
        host_ip: 1.2.3.4
        container_statuses:
          "container-1":
            "name": "container-1"
            "id": "58ddb344496acfeb34e5bb4d4f7bbdc6754f7a47ba59d6b45a6727f892373391"
            "image_hash": "qwerty1"`

	policyTmplStr := `
file:
  selectors:
  - name: no_create_exe
    targetFilePath: [ /etc/test/non-executable ]
{{- range .Policy}}
    {{.}}
{{- end}}
  responses:
  - match: [ no_create_exe ]
    actions: [ alert, block ]`

	testSpecs := []volumeMountsTestSpec{
		{
			Name:          "volume_mount_true_1",
			Policy:        []string{"ignoreVolumeMounts: true"},
			VolumeMounts:  []string{tmpTestDir},
			ShouldSucceed: true,
		},
		{
			Name:          "volume_mount_true_2",
			Policy:        []string{"ignoreVolumeMounts: true"},
			VolumeMounts:  []string{tmpTestDir, "/run/somepath"},
			ShouldSucceed: true,
		},
		{
			Name:          "volume_mount_true_3",
			Policy:        []string{"ignoreVolumeMounts: true"},
			VolumeMounts:  []string{"/hostpath", tmpTestDir, "/run/somepath"},
			ShouldSucceed: true,
		},
		{
			Name:          "volume_mount_false_1",
			Policy:        []string{"ignoreVolumeMounts: false"},
			VolumeMounts:  []string{tmpTestDir},
			ShouldSucceed: false,
		},
		{
			Name:          "volume_mount_false_2",
			Policy:        []string{"ignoreVolumeMounts: false"},
			VolumeMounts:  []string{tmpTestDir, "/hostpath"},
			ShouldSucceed: false,
		},
		{
			Name:          "volume_mount_false_3",
			Policy:        []string{"ignoreVolumeMounts: false"},
			VolumeMounts:  []string{"/run/somemount", tmpTestDir, "/hostpath"},
			ShouldSucceed: false,
		},
		{
			Name:          "volume_file_true_1",
			Policy:        []string{"ignoreVolumeFiles: true"},
			VolumeMounts:  []string{nonExecutablePath},
			ShouldSucceed: true,
		},
		{
			Name:          "volume_file_true_2",
			Policy:        []string{"ignoreVolumeFiles: true"},
			VolumeMounts:  []string{"/hostpath", nonExecutablePath},
			ShouldSucceed: true,
		},
		{
			Name:          "volume_file_true_3",
			Policy:        []string{"ignoreVolumeFiles: true"},
			VolumeMounts:  []string{"/run/somemount", nonExecutablePath, "/hostpath"},
			ShouldSucceed: true,
		},
		{
			Name:          "volume_file_false_1",
			Policy:        []string{"ignoreVolumeFiles: false"},
			VolumeMounts:  []string{nonExecutablePath},
			ShouldSucceed: false,
		},
		{
			Name:          "volume_file_false_2",
			Policy:        []string{"ignoreVolumeFiles: false"},
			VolumeMounts:  []string{"/run/somepath", nonExecutablePath},
			ShouldSucceed: false,
		},
		{
			Name:          "volume_file_false_3",
			Policy:        []string{"ignoreVolumeFiles: false"},
			VolumeMounts:  []string{"/run/somepath", "/hostpath", nonExecutablePath},
			ShouldSucceed: false,
		},
		{
			Name:          "volume_file_true_with_volume_directory_mount",
			Policy:        []string{"ignoreVolumeFiles: true"},
			VolumeMounts:  []string{tmpTestDir},
			ShouldSucceed: false,
		},
		{
			Name:          "volume_file_false_with_volume_directory_mount",
			Policy:        []string{"ignoreVolumeFiles: false"},
			VolumeMounts:  []string{tmpTestDir},
			ShouldSucceed: false,
		},
	}

	for _, ts := range testSpecs {
		policy := mustExecuteTemplate(policyTmplStr, ts)
		k8sRes := mustExecuteTemplate(k8sResourcesTmplStr, ts)

		mkt.Register(fmt.Sprintf("volume_mounts_%s", ts.Name), volumeMountsTestFromSpec(ts, policy, k8sRes))
	}
}
