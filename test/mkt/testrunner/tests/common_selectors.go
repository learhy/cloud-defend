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
	"fmt"
	"strconv"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elastic/cloud-defend/modules/sensor/proto"
	mkt "github.com/elastic/cloud-defend/test/mkt/testrunner/infra"
)

type testSpec struct {
	Name                string
	Policy              []string
	ContainerProperties []string
	PodSpecProperties   []string
	PodMeta             []string
}

func init() {
	k8sResourcesTmplStr := `
fake_resources:
  pods:
    - uid: "1acba065_6b90_4e7c_8222_ac920e8d19cc"
{{- range.PodMeta}}
      {{.}}
{{- end}}
      spec:
        name: "fake-resource-1"
{{- range .PodSpecProperties }}
        {{.}}
{{- end}}
        node_name: "node-1"
        containers:
          "container-1":
            name: "container-1"
{{- range .ContainerProperties }}
            {{.}}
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
    operation: [ createExecutable ]
    targetFilePath: [ /etc/test/non-executable ]
{{- range .Policy}}
    {{.}}
{{- end}}
  responses:
  - match: [ no_create_exe ]
    actions: [ alert ]
process:
  selectors:
  - name: process_selector
    operation: [ fork, exec ]
{{- range .Policy}}
    {{.}}
{{- end}}
  responses:
  - match: [ process_selector ]
    actions: [ alert ]
`

	testSpecs := []testSpec{
		{
			Name:                "container_image_name_1",
			Policy:              []string{"containerImageName: [ nginx ]"},
			ContainerProperties: []string{"image_name_short: nginx"},
		},
		{
			Name:                "container_image_name_2",
			Policy:              []string{"containerImageName: [ redis, nginx ]"},
			ContainerProperties: []string{"image_name_short: redis"},
		},
		{
			Name:                "container_image_name_3",
			Policy:              []string{"containerImageName: [ apache, redis, nginx ]"},
			ContainerProperties: []string{"image_name_short: nginx"},
		},
		{
			Name:                "container_image_full_name_1",
			Policy:              []string{"containerImageFullName: [ docker.io/library/nginx ]"},
			ContainerProperties: []string{"image_name_long: docker.io/library/nginx"},
		},
		{
			Name:                "container_image_full_name_2",
			Policy:              []string{"containerImageFullName: [ docker.io/library/redis, docker.io/library/nginx ]"},
			ContainerProperties: []string{"image_name_long: docker.io/library/redis"},
		},
		{
			Name:                "container_image_full_name_3",
			Policy:              []string{"containerImageFullName: [ docker.io/library/redis, example.com/something, docker.io/library/nginx ]"},
			ContainerProperties: []string{"image_name_long: example.com/something"},
		},
		{
			Name:                "container_image_tag_1",
			Policy:              []string{"containerImageTag: [ v1.2.3 ]"},
			ContainerProperties: []string{"image_tag: v1.2.3"},
		},
		{
			Name:                "container_image_tag_2",
			Policy:              []string{"containerImageTag: [ latest, v1.2.3 ]"},
			ContainerProperties: []string{"image_tag: v1.2.3"},
		},
		{
			Name:                "container_image_tag_3",
			Policy:              []string{"containerImageTag: [ latest, v1.2.3, v2.0.0 ]"},
			ContainerProperties: []string{"image_tag: v2.0.0"},
		},
		{
			Name:              "kubernetes_namespace_1",
			Policy:            []string{"kubernetesNamespace: [ some-namespace ]"},
			PodSpecProperties: []string{"namespace: some-namespace"},
		},
		{
			Name:              "kubernetes_namespace_2",
			Policy:            []string{"kubernetesNamespace: [ default, some-namespace ]"},
			PodSpecProperties: []string{"namespace: some-namespace"},
		},
		{
			Name:              "kubernetes_namespace_3",
			Policy:            []string{"kubernetesNamespace: [ default, some-namespace, kube-system ]"},
			PodSpecProperties: []string{"namespace: kube-system"},
		},
		{
			Name:    "kubernetes_pod_label_1_1",
			Policy:  []string{"kubernetesPodLabel: [ \"env:production\" ]"},
			PodMeta: []string{"labels: { env: production }"},
		},
		{
			Name:    "kubernetes_pod_label_1_2",
			Policy:  []string{"kubernetesPodLabel: [ \"region:us-2\" ]"},
			PodMeta: []string{"labels: { env: production, region: us-2 }"},
		},
		{
			Name:    "kubernetes_pod_label_1_3",
			Policy:  []string{"kubernetesPodLabel: [ \"foo:bar\" ]"},
			PodMeta: []string{"labels: { env: production, region: us-2, foo: bar }"},
		},
		{
			Name:    "kubernetes_pod_label_2_1",
			Policy:  []string{"kubernetesPodLabel: [ \"bar:baz\", \"env:production\" ]"},
			PodMeta: []string{"labels: { env: production }"},
		},
		{
			Name:    "kubernetes_pod_label_2_2",
			Policy:  []string{"kubernetesPodLabel: [ \"bar:baz\", \"region:us-2\" ]"},
			PodMeta: []string{"labels: { env: production, region: us-2 }"},
		},
		{
			Name:    "kubernetes_pod_label_2_3",
			Policy:  []string{"kubernetesPodLabel: [ \"bar:baz\", \"foo:bar\" ]"},
			PodMeta: []string{"labels: { env: production, region: us-2, foo: bar }"},
		},
		{
			Name:    "kubernetes_pod_label_wildcard_1_1",
			Policy:  []string{"kubernetesPodLabel: [ \"region:us-*\" ]"},
			PodMeta: []string{"labels: { region: us-2 }"},
		},
		{
			Name:    "kubernetes_pod_label_wildcard_2_2",
			Policy:  []string{"kubernetesPodLabel: [ \"bar:something*\", \"region:us-*\" ]"},
			PodMeta: []string{"labels: { region: us-2, env: production }"},
		},
		{
			Name:    "kubernetes_pod_label_wildcard_only_star_after_colon",
			Policy:  []string{"kubernetesPodLabel: [ \"bar:*\" ]"},
			PodMeta: []string{"labels: { bar: baz }"},
		},
		{
			Name:   "kubernetes_cluster_id",
			Policy: []string{"kubernetesClusterId: [ \"f3dae3e4f9a34b65878e64d25801abcfdc118c2537a44a0b8c0eeb10af38524b\" ] "}, // Mocked cluster ID
		},
		{
			Name:   "kubernetes_cluster_name",
			Policy: []string{"kubernetesClusterName: [ \"fake-cluster-name\" ] "}, // Mocked cluster name
		},
		{
			Name:   "kubernetes_pod_name",
			Policy: []string{"kubernetesPodName: [ \"fake-resource-1\" ] "},
		},
	}

	for _, ts := range testSpecs {
		policy := mustExecuteTemplate(policyTmplStr, ts)
		k8sRes := mustExecuteTemplate(k8sResourcesTmplStr, ts)

		createExecutableTest := mkt.Test{
			Policy:       policy,
			K8sResources: k8sRes,
			Setup: func(t *testing.T, ed *mkt.EventDumper, cfg mkt.Config) {
				RecreateTestDir(t)
				mkt.WriteFile(t, nonExecutablePath, []byte{}, 0o644)
			},
			Run: func(t *testing.T, m *mkt.EventDumper, cfg mkt.Config) {
				mkt.InCgroup(t, func(t *testing.T) {
					require.Nil(t, syscall.Chmod(nonExecutablePath, 0o755))
				})

				event := m.NextEventWithFilename(t, proto.FileCreateExecutable, nonExecutablePath)
				require.Equal(t, proto.LsmPathChmod, event.Meta.HookPoint)
				require.False(t, event.Meta.Log)
				require.True(t, event.Meta.Alert)
				require.False(t, event.Meta.Block)

				eventBody := event.Body.(map[string]any)
				require.Equal(t, eventBody["filename"], nonExecutablePath)
			},
		}
		mkt.Register(fmt.Sprintf("create_executable_match_%s", ts.Name), createExecutableTest)

		execTest := mkt.Test{
			Policy:       policy,
			K8sResources: k8sRes,
			Setup:        func(t *testing.T, ed *mkt.EventDumper, cfg mkt.Config) {},
			Run: func(t *testing.T, m *mkt.EventDumper, cfg mkt.Config) {
				mkt.InCgroup(t, func(t *testing.T) {
					_, err := mkt.RunTestBin(t, "do_nothing")
					require.Nil(t, err)
				})

				event := m.NextExecFromProcessName(t, "do_nothing")

				capPermitted, _ := event.Body.(map[string]any)["creds"].(map[string]any)["cap_permitted"].(string)
				u64CapPermitted, _ := strconv.ParseUint(capPermitted, 10, 64)
				capEffective, _ := event.Body.(map[string]any)["creds"].(map[string]any)["cap_effective"].(string)
				u64CapEffective, _ := strconv.ParseUint(capEffective, 10, 64)

				require.Equal(t, uint64(0x000001ffffffffff), u64CapPermitted)
				require.Equal(t, uint64(0x000001ffffffffff), u64CapEffective)

				require.Equal(t, proto.TracepointSchedProcessExec, event.Meta.HookPoint)
				require.False(t, event.Meta.Log)
				require.True(t, event.Meta.Alert)
				require.False(t, event.Meta.Block)
			},
		}
		mkt.Register(fmt.Sprintf("exec_match_%s", ts.Name), execTest)

		forkTest := mkt.Test{
			Policy:       policy,
			K8sResources: k8sRes,
			Setup:        func(t *testing.T, ed *mkt.EventDumper, cfg mkt.Config) {},
			Run: func(t *testing.T, m *mkt.EventDumper, cfg mkt.Config) {
				var pidInfo struct {
					ParentInfo mkt.TestPidInfo `json:"parent_info"`
					ChildPid   uint32          `json:"child_pid"`
				}

				mkt.InCgroup(t, func(t *testing.T) {
					output, err := mkt.RunTestBin(t, "fork")
					require.Nil(t, err)

					if err := json.Unmarshal(output, &pidInfo); err != nil {
						t.Logf("could not unmarshal json (%s): %s", output, err)
						t.FailNow()
					}
				})

				event := m.NextEventFiltered(t, func(ev proto.Event) bool {
					if ev.Meta.Type != proto.ProcessFork {
						return false
					}

					cPid, ok := ev.Body.(map[string]any)["child_pids"].(map[string]any)["tgid"].(float64)
					return ok && uint32(cPid) == pidInfo.ChildPid
				})

				capPermitted, _ := event.Body.(map[string]any)["creds"].(map[string]any)["cap_permitted"].(string)
				u64CapPermitted, _ := strconv.ParseUint(capPermitted, 10, 64)
				capEffective, _ := event.Body.(map[string]any)["creds"].(map[string]any)["cap_effective"].(string)
				u64CapEffective, _ := strconv.ParseUint(capEffective, 10, 64)

				require.Equal(t, uint64(0x00000000ffffffff), u64CapPermitted)
				require.Equal(t, uint64(0x00000000f0f0f0f0), u64CapEffective)
				require.Equal(t, proto.TracepointSchedProcessFork, event.Meta.HookPoint)
				require.False(t, event.Meta.Log)
				require.True(t, event.Meta.Alert)
				require.False(t, event.Meta.Block)
			},
		}
		mkt.Register(fmt.Sprintf("fork_match_%s", ts.Name), forkTest)
	}
}
