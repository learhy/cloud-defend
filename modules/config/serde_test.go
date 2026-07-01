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

package config

import (
	"testing"

	"github.com/elastic/cloud-defend/pkg/buildinfo"
	"github.com/elastic/cloud-defend/pkg/semver"
	"github.com/stretchr/testify/assert"
	yaml "gopkg.in/yaml.v3"
)

func TestYamlPolicyDeserialization(t *testing.T) {
	testPolicy := `
file:
  selectors:
    - name: default
      operation: [createExecutable, modifyExecutable]

    - name: customSelector
      operation: [createExecutable]
      containerImageName: [nginx]
      containerImageTag: [latest]
      kubernetesPodName: [pod-123]
      kubernetesPodLabel: ["env:production", "region:us-*"]
      targetFilePath: [/usr/bin]

    - name: usrBin
      targetFilePath:
        - /usr/bin/**

    - name: ignoreVolumeMounts
      targetFilePath:
        - /etc/**
      ignoreVolumeMounts: true

    - name: ignoreVolumeFiles
      targetFilePath:
        - /etc/**
      ignoreVolumeFiles: true

  responses:
    - match: [customSelector]
      exclude: [usrBin]
      actions: [block]

    - match: [default]
      actions: [alert]

process:
  selectors:
    - name: default
      operation: [fork, exec]

    - name: nginx
      processName: [nginx]

    - name: interactive
      sessionLeaderInteractive: true
      kubernetesNamespace: [default]

    - name: echo
      processExecutable: [/bin/echo]

  responses:
    - match: [default]
      exclude: [echo]
      actions: [log]

    - match: [interactive]
      exclude: [nginx]
      actions: [alert]
`
	setPolicySchemaVersion(t)

	var policy PolicyConfig
	err := yaml.Unmarshal([]byte(testPolicy), &policy)
	assert.Nil(t, err)

	// file
	// ====
	assert.Equal(t, "default", policy.File.Selectors[0].Name)
	assert.ElementsMatch(t, []FilePolicyOperation{CreateExecutable, ModifyExecutable}, policy.File.Selectors[0].Operation)

	assert.Equal(t, "customSelector", policy.File.Selectors[1].Name)
	assert.Equal(t, CreateExecutable, policy.File.Selectors[1].Operation[0])
	assert.Equal(t, "nginx", policy.File.Selectors[1].ContainerImageName[0])
	assert.Equal(t, "/usr/bin", policy.File.Selectors[1].TargetFilePath[0])
	assert.Equal(t, "pod-123", policy.File.Selectors[1].KubernetesPodName[0])
	assert.Equal(t, "env:production", policy.File.Selectors[1].KubernetesPodLabel[0])
	assert.Equal(t, "region:us-*", policy.File.Selectors[1].KubernetesPodLabel[1])

	assert.Equal(t, "usrBin", policy.File.Selectors[2].Name)
	assert.Equal(t, "/usr/bin/**", policy.File.Selectors[2].TargetFilePath[0])

	assert.Equal(t, "ignoreVolumeMounts", policy.File.Selectors[3].Name)
	assert.Equal(t, "/etc/**", policy.File.Selectors[3].TargetFilePath[0])
	assert.True(t, policy.File.Selectors[3].IgnoreVolumeMounts)
	assert.False(t, policy.File.Selectors[3].IgnoreVolumeFiles)

	assert.Equal(t, "ignoreVolumeFiles", policy.File.Selectors[4].Name)
	assert.Equal(t, "/etc/**", policy.File.Selectors[4].TargetFilePath[0])
	assert.False(t, policy.File.Selectors[4].IgnoreVolumeMounts)
	assert.True(t, policy.File.Selectors[4].IgnoreVolumeFiles)

	assert.Equal(t, "customSelector", policy.File.Responses[0].Match[0])
	assert.Equal(t, "usrBin", policy.File.Responses[0].Exclude[0])
	assert.Equal(t, Block, policy.File.Responses[0].Actions[0])

	assert.Equal(t, "default", policy.File.Responses[1].Match[0])
	assert.Equal(t, Alert, policy.File.Responses[1].Actions[0])

	// process
	// =======
	assert.Equal(t, "default", policy.Process.Selectors[0].Name)
	assert.ElementsMatch(t, []ProcessPolicyOperation{Fork, Exec}, policy.Process.Selectors[0].Operation)

	assert.Equal(t, "nginx", policy.Process.Selectors[1].Name)
	assert.Equal(t, "nginx", policy.Process.Selectors[1].ProcessName[0])

	assert.Equal(t, "interactive", policy.Process.Selectors[2].Name)
	assert.NotNil(t, policy.Process.Selectors[2].SessionLeaderInteractive)
	assert.True(t, *policy.Process.Selectors[2].SessionLeaderInteractive)
	assert.Equal(t, "default", policy.Process.Selectors[2].KubernetesNamespace[0])

	assert.Equal(t, "echo", policy.Process.Selectors[3].Name)
	assert.Equal(t, "/bin/echo", policy.Process.Selectors[3].ProcessExecutable[0])

	assert.Equal(t, "default", policy.Process.Responses[0].Match[0])
	assert.Equal(t, "echo", policy.Process.Responses[0].Exclude[0])
	assert.Equal(t, Log, policy.Process.Responses[0].Actions[0])

	assert.Equal(t, "interactive", policy.Process.Responses[1].Match[0])
	assert.Equal(t, "nginx", policy.Process.Responses[1].Exclude[0])
	assert.Equal(t, Alert, policy.Process.Responses[1].Actions[0])
}

func TestValidContainerImageNames(t *testing.T) {
	testPolicy := `
file:
  selectors:
    - name: domainContainerImageName
      operation: [ createExecutable ]
      containerImageFullName: [ docker.io/library/nginx ]

    - name: domainContainerImageNameWithPort
      operation: [ createExecutable ]
      containerImageFullName: [ docker.io:8080/library/nginx ]

    - name: ipv4ContainerImageName
      operation: [ createExecutable ]
      containerImageFullName: [ 127.0.0.1/library/nginx ]

    - name: ipv4ContainerImageNameWithPort
      operation: [ createExecutable ]
      containerImageFullName: [ 127.0.0.1:1234/library/nginx ]

    - name: ipv6ContainerImageName
      operation: [ createExecutable ]
      containerImageFullName: [ "[2001:0db8:85a3:0000:0000:8a2e:0370:7334]/library/nginx" ]

    - name: ipv6ContainerImageNameWithPort
      operation: [ createExecutable ]
      containerImageFullName: [ "[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:8080/library/nginx" ]

    - name: shortIpv6ContainerImageName
      operation: [ createExecutable ]
      containerImageFullName: [ "[::1]/library/nginx" ]

    - name: domainContainerImageNameWithSeparator
      operation: [ createExecutable ]
      containerImageFullName: [ gke.gcr.io/kube-proxy-amd64 ]

    - name: domainContainerImageNameWithSeparator2
      operation: [ createExecutable ]
      containerImageFullName: [ gke.gcr.io/kube_proxy_amd64 ]

    - name: domainContainerImageNameWithSeparator3
      operation: [ createExecutable ]
      containerImageFullName: [ gke.gcr.io/kube.proxy.amd64 ]

  responses:
    - match: [domainContainerImageName, domainContainerImageNameWithPort, ipv4ContainerImageName, ipv4ContainerImageNameWithPort, ipv6ContainerImageName, ipv6ContainerImageNameWithPort, domainContainerImageNameWithSeparator, domainContainerImageNameWithSeparator2, domainContainerImageNameWithSeparator3]
      actions: [log]
process:
  selectors:
    - name: domainContainerImageName
      operation: [ exec ]
      containerImageFullName: [ docker.io/library/nginx ]

    - name: domainContainerImageNameWithPort
      operation: [ exec ]
      containerImageFullName: [ docker.io:8080/library/nginx ]

    - name: ipv4ContainerImageName
      operation: [ exec ]
      containerImageFullName: [ 127.0.0.1/library/nginx ]

    - name: ipv4ContainerImageNameWithPort
      operation: [ exec ]
      containerImageFullName: [ 127.0.0.1:1234/library/nginx ]

    - name: ipv6ContainerImageName
      operation: [ exec ]
      containerImageFullName: [ "[2001:0db8:85a3:0000:0000:8a2e:0370:7334]/library/nginx" ]

    - name: ipv6ContainerImageNameWithPort
      operation: [ exec ]
      containerImageFullName: [ "[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:8080/library/nginx" ]

    - name: shortIpv6ContainerImageName
      operation: [ exec ]
      containerImageFullName: [ "[::1]/library/nginx" ]

    - name: domainContainerImageNameWithSeparator
      operation: [ exec ]
      containerImageFullName: [ gke.gcr.io/kube-proxy-amd64 ]

    - name: domainContainerImageNameWithSeparator2
      operation: [ exec ]
      containerImageFullName: [ gke.gcr.io/kube_proxy_amd64 ]

    - name: domainContainerImageNameWithSeparator3
      operation: [ exec ]
      containerImageFullName: [ gke.gcr.io/kube.proxy.amd64 ]

  responses:
    - match: [ domainContainerImageName, domainContainerImageNameWithPort, ipv4ContainerImageName, ipv4ContainerImageNameWithPort, ipv6ContainerImageName, ipv6ContainerImageNameWithPort, domainContainerImageNameWithSeparator, domainContainerImageNameWithSeparator2, domainContainerImageNameWithSeparator3 ]
      actions: [log]
`
	setPolicySchemaVersion(t)

	var policy PolicyConfig
	err := yaml.Unmarshal([]byte(testPolicy), &policy)
	assert.Nil(t, err)

	assert.Equal(t, policy.File.Selectors[0].Name, "domainContainerImageName")
	assert.ElementsMatch(t, policy.File.Selectors[0].Operation, []FilePolicyOperation{CreateExecutable})
	assert.Equal(t, policy.File.Selectors[0].ContainerImageFullName[0], "docker.io/library/nginx")

	assert.Equal(t, policy.File.Selectors[1].Name, "domainContainerImageNameWithPort")
	assert.ElementsMatch(t, policy.File.Selectors[1].Operation, []FilePolicyOperation{CreateExecutable})
	assert.Equal(t, policy.File.Selectors[1].ContainerImageFullName[0], "docker.io:8080/library/nginx")

	assert.Equal(t, policy.File.Selectors[2].Name, "ipv4ContainerImageName")
	assert.ElementsMatch(t, policy.File.Selectors[2].Operation, []FilePolicyOperation{CreateExecutable})
	assert.Equal(t, policy.File.Selectors[2].ContainerImageFullName[0], "127.0.0.1/library/nginx")

	assert.Equal(t, policy.File.Selectors[3].Name, "ipv4ContainerImageNameWithPort")
	assert.ElementsMatch(t, policy.File.Selectors[3].Operation, []FilePolicyOperation{CreateExecutable})
	assert.Equal(t, policy.File.Selectors[3].ContainerImageFullName[0], "127.0.0.1:1234/library/nginx")

	assert.Equal(t, policy.File.Selectors[4].Name, "ipv6ContainerImageName")
	assert.ElementsMatch(t, policy.File.Selectors[4].Operation, []FilePolicyOperation{CreateExecutable})
	assert.Equal(t, policy.File.Selectors[4].ContainerImageFullName[0], "[2001:0db8:85a3:0000:0000:8a2e:0370:7334]/library/nginx")

	assert.Equal(t, policy.File.Selectors[5].Name, "ipv6ContainerImageNameWithPort")
	assert.ElementsMatch(t, policy.File.Selectors[5].Operation, []FilePolicyOperation{CreateExecutable})
	assert.Equal(t, policy.File.Selectors[5].ContainerImageFullName[0], "[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:8080/library/nginx")

	assert.Equal(t, policy.File.Selectors[6].Name, "shortIpv6ContainerImageName")
	assert.ElementsMatch(t, policy.File.Selectors[6].Operation, []FilePolicyOperation{CreateExecutable})
	assert.Equal(t, policy.File.Selectors[6].ContainerImageFullName[0], "[::1]/library/nginx")

	assert.Equal(t, policy.Process.Selectors[0].Name, "domainContainerImageName")
	assert.ElementsMatch(t, policy.Process.Selectors[0].Operation, []ProcessPolicyOperation{Exec})
	assert.Equal(t, policy.Process.Selectors[0].ContainerImageFullName[0], "docker.io/library/nginx")

	assert.Equal(t, policy.Process.Selectors[1].Name, "domainContainerImageNameWithPort")
	assert.ElementsMatch(t, policy.Process.Selectors[1].Operation, []ProcessPolicyOperation{Exec})
	assert.Equal(t, policy.Process.Selectors[1].ContainerImageFullName[0], "docker.io:8080/library/nginx")

	assert.Equal(t, policy.Process.Selectors[2].Name, "ipv4ContainerImageName")
	assert.ElementsMatch(t, policy.Process.Selectors[2].Operation, []ProcessPolicyOperation{Exec})
	assert.Equal(t, policy.Process.Selectors[2].ContainerImageFullName[0], "127.0.0.1/library/nginx")

	assert.Equal(t, policy.Process.Selectors[3].Name, "ipv4ContainerImageNameWithPort")
	assert.ElementsMatch(t, policy.Process.Selectors[3].Operation, []ProcessPolicyOperation{Exec})
	assert.Equal(t, policy.Process.Selectors[3].ContainerImageFullName[0], "127.0.0.1:1234/library/nginx")

	assert.Equal(t, policy.Process.Selectors[4].Name, "ipv6ContainerImageName")
	assert.ElementsMatch(t, policy.Process.Selectors[4].Operation, []ProcessPolicyOperation{Exec})
	assert.Equal(t, policy.Process.Selectors[4].ContainerImageFullName[0], "[2001:0db8:85a3:0000:0000:8a2e:0370:7334]/library/nginx")

	assert.Equal(t, policy.Process.Selectors[5].Name, "ipv6ContainerImageNameWithPort")
	assert.ElementsMatch(t, policy.Process.Selectors[5].Operation, []ProcessPolicyOperation{Exec})
	assert.Equal(t, policy.Process.Selectors[5].ContainerImageFullName[0], "[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:8080/library/nginx")

	assert.Equal(t, policy.Process.Selectors[6].Name, "shortIpv6ContainerImageName")
	assert.ElementsMatch(t, policy.Process.Selectors[6].Operation, []ProcessPolicyOperation{Exec})
	assert.Equal(t, policy.Process.Selectors[6].ContainerImageFullName[0], "[::1]/library/nginx")

	assert.Equal(t, policy.Process.Selectors[7].Name, "domainContainerImageNameWithSeparator")
	assert.ElementsMatch(t, policy.Process.Selectors[7].Operation, []ProcessPolicyOperation{Exec})
	assert.Equal(t, policy.Process.Selectors[7].ContainerImageFullName[0], "gke.gcr.io/kube-proxy-amd64")

	assert.Equal(t, policy.Process.Selectors[8].Name, "domainContainerImageNameWithSeparator2")
	assert.ElementsMatch(t, policy.Process.Selectors[8].Operation, []ProcessPolicyOperation{Exec})
	assert.Equal(t, policy.Process.Selectors[8].ContainerImageFullName[0], "gke.gcr.io/kube_proxy_amd64")

	assert.Equal(t, policy.Process.Selectors[9].Name, "domainContainerImageNameWithSeparator3")
	assert.ElementsMatch(t, policy.Process.Selectors[9].Operation, []ProcessPolicyOperation{Exec})
	assert.Equal(t, policy.Process.Selectors[9].ContainerImageFullName[0], "gke.gcr.io/kube.proxy.amd64")
}

func TestFIMSelectorRestrictions(t *testing.T) {
	// For safety reasons, any response containing a matching selector that
	// specifies a FIM operation (either explicitly or implicitly via omission)
	// must _either_:
	//
	// 1) Specify a targetFilePath in _every_ matching selector
	// 2) Specify a targetFilePath in _at least one_ excluding selector
	testPolicy := `
file:
  selectors:
    - name: restrictiveFIMSelector1
      targetFilePath: [ /usr/bin/** ]
      operation: [ createFile ]

    - name: restrictiveFIMSelector2
      targetFilePath: [ /lib/** ]

    - name: unrestrictiveFIMSelector1
      containerImageName: [ nginx ]
      operation: [ createFile ]

    - name: unrestrictiveFIMSelector2
      containerImageName: [ redis ]

  responses:
    - match: [ restrictiveFIMSelector1 ]
      exclude: [ unrestrictiveFIMSelector1, unrestrictiveFIMSelector2 ]
      actions: [ block ]

    - match: [ unrestrictiveFIMSelector1, unrestrictiveFIMSelector2 ]
      exclude: [ restrictiveFIMSelector1 ]
      actions: [ block ]

    - match: [ restrictiveFIMSelector1 ]
      exclude: [ restrictiveFIMSelector2 ]
      actions: [ block ]

    # These would not be allowed if actions specified block, but is since it doesn't
    - match: [ unrestrictiveFIMSelector1 ]
      exclude: [ ]
      actions: [ alert ]

    - match: [ unrestrictiveFIMSelector1 ]
      exclude: [ unrestrictiveFIMSelector2 ]
      actions: [ log ]
`
	setPolicySchemaVersion(t)

	var policy PolicyConfig
	err := yaml.Unmarshal([]byte(testPolicy), &policy)
	assert.Nil(t, err) // Just make sure the validation logic doesn't incorrectly throw an error
}

func TestNonFIMSelectorsNotSubjectToBlockRestrictions(t *testing.T) {
	// The restrictions tested in TestFIMSelectorRestrictions should
	// not apply to responses that don't reference any FIM selectors
	// in their match sets
	testPolicy := `
file:
  selectors:
    - name: restrictiveNonFIMSelector1
      targetFilePath: [ /usr/bin/** ]
      operation: [ createExecutable ]

    - name: restrictiveNonFIMSelector2
      targetFilePath: [ /lib/** ]
      operation: [ modifyExecutable ]

    - name: unrestrictiveNonFIMSelector1
      containerImageName: [ nginx ]
      operation: [ modifyExecutable ]

    - name: unrestrictiveNonFIMSelector2
      containerImageName: [ redis ]
      operation: [ createExecutable ]

    - name: unrestrictiveFIMSelector1
      containerImageName: [ nginx ]
      operation: [ createFile ]

  responses:
    - match: [ unrestrictiveNonFIMSelector1 ]
      exclude: [ unrestrictiveFIMSelector1 ]
      actions: [ block ]

    - match: [ unrestrictiveNonFIMSelector1 ]
      exclude: [ unrestrictiveNonFIMSelector2 ]
      actions: [ block ]
`
	setPolicySchemaVersion(t)

	var policy PolicyConfig
	err := yaml.Unmarshal([]byte(testPolicy), &policy)
	assert.Nil(t, err) // Just make sure the validation logic doesn't incorrectly throw an error
}

func TestValidTargetFilePath(t *testing.T) {
	testPolicy := `
file:
  selectors:
    - name: nostar
      targetFilePath: [ /usr/bin/something ]
    - name: star
      targetFilePath: [ /usr/bin/* ]
    - name: starstar
      targetFilePath: [ /usr/bin/** ]
    - name: slashstarstar
      targetFilePath: [ /** ]
    - name: slashstar
      targetFilePath: [ /* ]
  responses:
    - match: [ nostar, starstar, slashstarstar, slashstar ]
      exclude: [ star ]
      actions: [ alert ]
`
	setPolicySchemaVersion(t)

	var policy PolicyConfig
	err := yaml.Unmarshal([]byte(testPolicy), &policy)
	assert.Nil(t, err)

	assert.Equal(t, "nostar", policy.File.Selectors[0].Name)
	assert.Equal(t, "/usr/bin/something", policy.File.Selectors[0].TargetFilePath[0])

	assert.Equal(t, "star", policy.File.Selectors[1].Name)
	assert.Equal(t, "/usr/bin/*", policy.File.Selectors[1].TargetFilePath[0])

	assert.Equal(t, "starstar", policy.File.Selectors[2].Name)
	assert.Equal(t, "/usr/bin/**", policy.File.Selectors[2].TargetFilePath[0])

	assert.Equal(t, "slashstarstar", policy.File.Selectors[3].Name)
	assert.Equal(t, "/**", policy.File.Selectors[3].TargetFilePath[0])

	assert.Equal(t, "slashstar", policy.File.Selectors[4].Name)
	assert.Equal(t, "/*", policy.File.Selectors[4].TargetFilePath[0])

	assert.Equal(t, policy.File.Responses[0].Match, []string{"nostar", "starstar", "slashstarstar", "slashstar"})
	assert.Equal(t, policy.File.Responses[0].Exclude, []string{"star"})
}

func TestValidProcessExecutable(t *testing.T) {
	testPolicy := `
process:
  selectors:
    - name: nostar
      processExecutable: [ /usr/bin/something ]
    - name: star
      processExecutable: [ /usr/bin/* ]
    - name: starstar
      processExecutable: [ /usr/bin/** ]
    - name: slashstarstar
      processExecutable: [ /** ]
    - name: slashstar
      processExecutable: [ /* ]
  responses:
    - match: [ nostar, starstar, slashstarstar, slashstar ]
      exclude: [ star ]
      actions: [ alert ]
`
	setPolicySchemaVersion(t)

	var policy PolicyConfig
	err := yaml.Unmarshal([]byte(testPolicy), &policy)
	assert.Nil(t, err)

	assert.Equal(t, "nostar", policy.Process.Selectors[0].Name)
	assert.Equal(t, "/usr/bin/something", policy.Process.Selectors[0].ProcessExecutable[0])

	assert.Equal(t, "star", policy.Process.Selectors[1].Name)
	assert.Equal(t, "/usr/bin/*", policy.Process.Selectors[1].ProcessExecutable[0])

	assert.Equal(t, "starstar", policy.Process.Selectors[2].Name)
	assert.Equal(t, "/usr/bin/**", policy.Process.Selectors[2].ProcessExecutable[0])

	assert.Equal(t, "slashstarstar", policy.Process.Selectors[3].Name)
	assert.Equal(t, "/**", policy.Process.Selectors[3].ProcessExecutable[0])

	assert.Equal(t, "slashstar", policy.Process.Selectors[4].Name)
	assert.Equal(t, "/*", policy.Process.Selectors[4].ProcessExecutable[0])

	assert.Equal(t, policy.Process.Responses[0].Match, []string{"nostar", "starstar", "slashstarstar", "slashstar"})
	assert.Equal(t, policy.Process.Responses[0].Exclude, []string{"star"})
}

func TestKubernetesPodLabelValidation(t *testing.T) {
	testPolicy := `
file:
  selectors:
    - name: selector1
      operation: [ createExecutable ]
      kubernetesPodLabel: [ "label:", "label2:*", "label3:value3", "label4:value4*" ]
  responses:
    - match: [ selector1 ]
      exclude: [ ]
      actions: [ alert ]
`
	setPolicySchemaVersion(t)

	var policy PolicyConfig
	err := yaml.Unmarshal([]byte(testPolicy), &policy)
	assert.Nil(t, err)

	// "label:"         -> *only* match the empty string for the value
	// "label2:*"       -> Match *any* label value
	// "label3:value3"  -> Only match the string "value3"
	// "label4:value4*" -> Match any label starting with "value4"
	assert.Equal(t, "label:", policy.File.Selectors[0].KubernetesPodLabel[0])
	assert.Equal(t, "label2:*", policy.File.Selectors[0].KubernetesPodLabel[1])
	assert.Equal(t, "label3:value3", policy.File.Selectors[0].KubernetesPodLabel[2])
	assert.Equal(t, "label4:value4*", policy.File.Selectors[0].KubernetesPodLabel[3])
}

func TestProcessBlockingPolicy(t *testing.T) {
	testPolicy := `
process:
  selectors:
    - name: exec_ls
      operation: [ exec ]
      containerImageName: [ nginx ]
      processExecutable: [ /bin/ls, /usr/bin/ls ]
    - name: interactive_fork_from_bash
      operation: [ fork ]
      sessionLeaderInteractive: true
      containerImageName: [ nginx ]
      processName: [ bash ]
  responses:
    - match: [ exec_ls, interactive_fork_from_bash ]
      exclude: [ ]
      actions: [ alert, block ]
`
	setPolicySchemaVersion(t)

	var policy PolicyConfig
	err := yaml.Unmarshal([]byte(testPolicy), &policy)
	assert.Nil(t, err)

	assert.Equal(t, "exec_ls", policy.Process.Selectors[0].Name)
	assert.ElementsMatch(t, []ProcessPolicyOperation{Exec}, policy.Process.Selectors[0].Operation)
	assert.ElementsMatch(t, []string{"nginx"}, policy.Process.Selectors[0].ContainerImageName)
	assert.ElementsMatch(t, []string{"/bin/ls", "/usr/bin/ls"}, policy.Process.Selectors[0].ProcessExecutable)

	assert.Equal(t, "interactive_fork_from_bash", policy.Process.Selectors[1].Name)
	assert.ElementsMatch(t, []ProcessPolicyOperation{Fork}, policy.Process.Selectors[1].Operation)
	assert.ElementsMatch(t, []string{"nginx"}, policy.Process.Selectors[1].ContainerImageName)
	assert.ElementsMatch(t, []string{"bash"}, policy.Process.Selectors[1].ProcessName)

	assert.ElementsMatch(t, []string{"exec_ls", "interactive_fork_from_bash"}, policy.Process.Responses[0].Match)
	assert.Equal(t, len(policy.Process.Responses[0].Exclude), 0)
	assert.ElementsMatch(t, []PolicyAction{Alert, Block}, policy.Process.Responses[0].Actions)
}

func TestYamlPolicyDeserializationError(t *testing.T) {
	tests := []struct {
		name   string
		policy string
		err    string
	}{
		{
			"file: non existent selector",
			`
file:
  selectors:
    - name: customSelector
      operation: [createExecutable]
  responses:
    - match: [customSelector2]
      exclude: []
      actions: [block]
`,
			"response #0 references non-existent selector customSelector2",
		},
		{
			"process: non existent selector",
			`
process:
  selectors:
    - name: customSelector
      operation: [exec]
  responses:
    - match: [customSelector2]
      exclude: []
      actions: [log]
`,
			"response #0 references non-existent selector customSelector2",
		},
		{
			"file: non existent operation",
			`
file:
  selectors:
    - name: customSelector
      operation: [createExecutable, messUpExecutable]
  responses:
    - match: [customSelector]
      exclude: []
      actions: [block]
`,
			"jsonschema: '/file/selectors/0/operation/1' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/operation/items/enum: value must be one of \"createExecutable\", \"modifyExecutable\", \"createFile\", \"modifyFile\", \"deleteFile\"",
		},
		{
			"process: non existent operation",
			`
process:
  selectors:
    - name: customSelector
      operation: [exec, messUpExecutable]
  responses:
    - match: [customSelector]
      exclude: []
      actions: [log]
`,
			"jsonschema: '/process/selectors/0/operation/1' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/process/properties/selectors/items/$ref/properties/operation/items/enum: value must be one of \"fork\", \"exec\"",
		},
		{
			"file: empty selector",
			`
file:
  selectors:
    - name: default
  responses:
    - match: [default]
      actions: [alert]
`,
			"jsonschema: '/file/selectors/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/anyOf/0/required: missing properties: 'operation'",
		},
		{
			"process: empty selector",
			`
process:
  selectors:
    - name: default
  responses:
    - match: [default]
      actions: [alert]
`,
			"jsonschema: '/process/selectors/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/process/properties/selectors/items/$ref/anyOf/0/required: missing properties: 'operation'",
		},
		{
			"file: both ignoreVolumeMounts and ignoreVolumeFiles are present",
			`
file:
  selectors:
    - name: customSelector
      ignoreVolumeMounts: true
      ignoreVolumeFiles: true
      targetFilePath: ["/etc"]
  responses:
    - match: [customSelector]
      actions: [block]
`,
			"jsonschema: '/file/selectors/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/dependencies/ignoreVolumeMounts/not: not failed",
		},
		{
			"file: containerImageFullName is a full container image name",
			`
file:
  selectors:
    - name: customSelector
      containerImageName: [ docker.io/library/nginx ]
      targetFilePath: ["/etc"]
  responses:
    - match: [customSelector]
      actions: [block]
`,
			"jsonschema: '/file/selectors/0/containerImageName/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/containerImageName/items/pattern: does not match pattern",
		},
		{
			"process: containerImageFullName is a full container image name",
			`
process:
  selectors:
    - name: customSelector
      containerImageName: [ docker.io/library/nginx ]
      targetFilePath: ["/etc"]
  responses:
    - match: [customSelector]
      actions: [log]
`,
			"jsonschema: '/process/selectors/0/containerImageName/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/process/properties/selectors/items/$ref/properties/containerImageName/items/pattern: does not match pattern",
		},
		{
			"file: containerImageName is a short container image name",
			`
file:
  selectors:
    - name: customSelector
      containerImageFullName: [ nginx ]
      targetFilePath: ["/etc"]
  responses:
    - match: [customSelector]
      actions: [block]
`,
			"jsonschema: '/file/selectors/0/containerImageFullName/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/containerImageFullName/items/pattern: does not match pattern",
		},
		{
			"process: containerImageName is a short container image name",
			`
process:
  selectors:
    - name: customSelector
      containerImageFullName: [ nginx ]
  responses:
    - match: [customSelector]
      actions: [log]
`,
			"jsonschema: '/process/selectors/0/containerImageFullName/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/process/properties/selectors/items/$ref/properties/containerImageFullName/items/pattern: does not match pattern",
		},
		{
			"file: containerImageName contains a tag",
			`
file:
  selectors:
    - name: customSelector
      containerImageName: [ nginx:latest ]
      targetFilePath: ["/etc"]
  responses:
    - match: [customSelector]
      actions: [block]
`,
			"jsonschema: '/file/selectors/0/containerImageName/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/containerImageName/items/pattern: does not match pattern",
		},
		{
			"process: containerImageName contains a tag",
			`
process:
  selectors:
    - name: customSelector
      containerImageName: [ nginx:latest ]
  responses:
    - match: [customSelector]
      actions: [log]
`,
			"jsonschema: '/process/selectors/0/containerImageName/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/process/properties/selectors/items/$ref/properties/containerImageName/items/pattern: does not match pattern",
		},
		{
			"file: containerImageName contains uppercase letters",
			`
file:
  selectors:
    - name: customSelector
      containerImageName: [ Nginx ]
      targetFilePath: ["/etc"]
  responses:
    - match: [customSelector]
      actions: [block]
`,
			"jsonschema: '/file/selectors/0/containerImageName/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/containerImageName/items/pattern: does not match pattern",
		},
		{
			"process: containerImageName contains uppercase letters",
			`
process:
  selectors:
    - name: customSelector
      containerImageName: [ Nginx ]
  responses:
    - match: [customSelector]
      actions: [log]
`,
			"jsonschema: '/process/selectors/0/containerImageName/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/process/properties/selectors/items/$ref/properties/containerImageName/items/pattern: does not match pattern",
		},
		{
			"file: containerImageFullName contains uppercase letters in the path",
			`
file:
  selectors:
    - name: customSelector
      containerImageFullName: [ docker.io/library/Nginx:latest ]
      targetFilePath: ["/etc"]
  responses:
    - match: [customSelector]
      actions: [block]
`,
			"jsonschema: '/file/selectors/0/containerImageFullName/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/containerImageFullName/items/pattern: does not match pattern",
		},
		{
			"process: containerImageFullName contains uppercase letters in the path",
			`
process:
  selectors:
    - name: customSelector
      containerImageFullName: [ docker.io/library/Nginx:latest ]
  responses:
    - match: [customSelector]
      actions: [log]
`,
			"jsonschema: '/process/selectors/0/containerImageFullName/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/process/properties/selectors/items/$ref/properties/containerImageFullName/items/pattern: does not match pattern",
		},
		{
			"file: containerImageFullName contains a tag",
			`
file:
  selectors:
    - name: customSelector
      containerImageFullName: [ docker.io/library/nginx:latest ]
      targetFilePath: ["/etc"]
  responses:
    - match: [customSelector]
      actions: [block]
`,
			"jsonschema: '/file/selectors/0/containerImageFullName/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/containerImageFullName/items/pattern: does not match pattern",
		},
		{
			"process: containerImageFullName contains a tag",
			`
process:
  selectors:
    - name: customSelector
      containerImageFullName: [ docker.io/library/nginx:latest ]
  responses:
    - match: [customSelector]
      actions: [log]
`,
			"jsonschema: '/process/selectors/0/containerImageFullName/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/process/properties/selectors/items/$ref/properties/containerImageFullName/items/pattern: does not match pattern",
		},
		{
			"file: both containerImageFullName and containerImageName are specified",
			`
file:
  selectors:
    - name: customSelector
      containerImageFullName: [ docker.io/library/nginx ]
      containerImageName: [ redis ]
      targetFilePath: ["/etc"]
  responses:
    - match: [customSelector]
      actions: [block]
`,
			"jsonschema: '/file/selectors/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/dependencies/containerImageFullName/not: not failed",
		},
		{
			"process: both containerImageFullName and containerImageName are specified",
			`
process:
  selectors:
    - name: customSelector
      containerImageFullName: [ docker.io/library/nginx ]
      containerImageName: [ redis ]
  responses:
    - match: [customSelector]
      actions: [log]
`,
			"jsonschema: '/process/selectors/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/process/properties/selectors/items/$ref/dependencies/containerImageFullName/not: not failed",
		},
		{
			"file: containerImageFullName has a malformed ipv6 address",
			`
file:
  selectors:
    - name: customSelector
      containerImageFullName: [ "[::ffee::]/library/nginx:latest" ]
      targetFilePath: ["/etc"]
  responses:
    - match: [customSelector]
      actions: [block]
`,
			"jsonschema: '/file/selectors/0/containerImageFullName/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/containerImageFullName/items/pattern: does not match pattern",
		},
		{
			"process: containerImageFullName has a malformed ipv6 address",
			`
process:
  selectors:
    - name: customSelector
      containerImageFullName: [ "[::ffee::]/library/nginx:latest" ]
  responses:
    - match: [customSelector]
      actions: [log]
`,
			"jsonschema: '/process/selectors/0/containerImageFullName/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/process/properties/selectors/items/$ref/properties/containerImageFullName/items/pattern: does not match pattern",
		},
		{
			"kubernetesPodLabel does not specify a k/v pair",
			`
file:
  selectors:
    - name: customSelector
      kubernetesPodLabel: [ "somestring" ]
  responses:
    - match: [customSelector]
      actions: [alert]
`,
			"jsonschema: '/file/selectors/0/kubernetesPodLabel/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/kubernetesPodLabel/items/pattern: does not match pattern",
		},
		{
			"kubernetesPodLabel has a wildcard not at the end of the string",
			`
file:
  selectors:
    - name: customSelector
      kubernetesPodLabel: [ "somestr*ing:" ]
  responses:
    - match: [customSelector]
      actions: [alert]
`,
			"jsonschema: '/file/selectors/0/kubernetesPodLabel/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/kubernetesPodLabel/items/pattern: does not match pattern",
		},
		{
			"kubernetesPodLabel has two wildcards at the end of the string",
			`
file:
  selectors:
    - name: customSelector
      kubernetesPodLabel: [ "somestring:somelabel-**" ]
  responses:
    - match: [customSelector]
      actions: [alert]
`,
			"jsonschema: '/file/selectors/0/kubernetesPodLabel/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/kubernetesPodLabel/items/pattern: does not match pattern",
		},
		{
			"kubernetesPodLabel has a space between the colon and label value",
			`
file:
  selectors:
    - name: customSelector
      kubernetesPodLabel: [ "somestring: somelabel" ]
  responses:
    - match: [customSelector]
      actions: [alert]
`,
			"jsonschema: '/file/selectors/0/kubernetesPodLabel/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/kubernetesPodLabel/items/pattern: does not match pattern",
		},
		{
			"process: kubernetesPodLabel is an empty string",
			`
file:
  selectors:
    - name: customSelector
      kubernetesPodLabel: [ "" ]
  responses:
    - match: [customSelector]
      actions: [alert]
`,
			"jsonschema: '/file/selectors/0/kubernetesPodLabel/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/kubernetesPodLabel/items/pattern: does not match pattern",
		},
		{
			"process: targetFilePath ends in '/'",
			`
file:
  selectors:
    - name: customSelector
      targetFilePath: [ /usr/bin/ ]
  responses:
    - match: [customSelector]
      actions: [alert]
`,
			"jsonschema: '/file/selectors/0/targetFilePath/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/targetFilePath/items/pattern: does not match pattern",
		},
		{
			"process: targetFilePath ends with more than 2 wildcards",
			`
file:
  selectors:
    - name: customSelector
      targetFilePath: [ /usr/bin/*** ]
  responses:
    - match: [customSelector]
      actions: [alert]
`,
			"jsonschema: '/file/selectors/0/targetFilePath/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/targetFilePath/items/pattern: does not match pattern",
		},
		{
			"targetFilePath is a relative path",
			`
file:
  selectors:
    - name: customSelector
      targetFilePath: [ some/path ]
  responses:
    - match: [customSelector]
      actions: [alert]
`,
			"jsonschema: '/file/selectors/0/targetFilePath/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/targetFilePath/items/pattern: does not match pattern",
		},
		{
			"targetFilePath has a wildcard somewhere other than the end",
			`
file:
  selectors:
    - name: customSelector
      targetFilePath: [ /usr*/bin ]
  responses:
    - match: [customSelector]
      actions: [alert]
`,
			"jsonschema: '/file/selectors/0/targetFilePath/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/targetFilePath/items/pattern: does not match pattern",
		},
		{
			"processExecutable ends in '/'",
			`
process:
  selectors:
    - name: customSelector
      processExecutable: [ /usr/bin/ ]
  responses:
    - match: [customSelector]
      actions: [alert]
`,
			"jsonschema: '/process/selectors/0/processExecutable/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/process/properties/selectors/items/$ref/properties/processExecutable/items/pattern: does not match pattern",
		},
		{
			"processExecutable ends with more than 2 wildcards",
			`
process:
  selectors:
    - name: customSelector
      processExecutable: [ /usr/bin/*** ]
  responses:
    - match: [customSelector]
      actions: [alert]
`,
			"jsonschema: '/process/selectors/0/processExecutable/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/process/properties/selectors/items/$ref/properties/processExecutable/items/pattern: does not match pattern",
		},
		{
			"processExecutable is a relative path",
			`
process:
  selectors:
    - name: customSelector
      processExecutable: [ some/path ]
  responses:
    - match: [customSelector]
      actions: [alert]
`,
			"jsonschema: '/process/selectors/0/processExecutable/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/process/properties/selectors/items/$ref/properties/processExecutable/items/pattern: does not match pattern",
		},
		{
			"processExecutable has a wildcard somewhere other than the end",
			`
process:
  selectors:
    - name: customSelector
      processExecutable: [ /usr*/bin ]
  responses:
    - match: [customSelector]
      actions: [alert]
`,
			"jsonschema: '/process/selectors/0/processExecutable/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/process/properties/selectors/items/$ref/properties/processExecutable/items/pattern: does not match pattern",
		},
		{
			"a selector with the same name occurs twice",
			`
file:
  selectors:
    - name: customSelector
      targetFilePath: [ /usr/bin/** ]
    - name: customSelector
      targetFilePath: [ /usr/bin/** ]
  responses:
    - match: [customSelector]
      actions: [alert]
`,
			"validate file policy namespace: selector customSelector occurs more than one time",
		},
		{
			"targetFilePath is longer than 256 chars",
			`
file:
  selectors:
    - name: customSelector
      targetFilePath: [ /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ]
  responses:
    - match: [customSelector]
      actions: [alert]
`,
			"is longer than 255 chars (256)",
		},
		{
			"targetFilePath is longer than 256 chars (removed 1 'a', added one '🤡')",
			`
file:
  selectors:
    - name: customSelector
      targetFilePath: [ /🤡aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ]
  responses:
    - match: [customSelector]
      actions: [alert]
`,
			"is longer than 255 chars (259)",
		},
		{
			"processName is longer than 15 chars",
			`
process:
  selectors:
    - name: customSelector
      processName: [ abcdefghijklmnopqrstuvwxyz* ]
  responses:
    - match: [customSelector]
      actions: [alert]
`,
			"is longer than 15 chars (27)",
		},
		{
			"blocking response doesn't specify a targetFilePath in every match selector",
			`
file:
  selectors:
    - name: customSelector1
      containerImageName: [ something ]
    - name: customSelector2
      containerImageName: [ somethingelse ]
    - name: customSelector3
      containerImageName: [ alsosomethingelse ]
  responses:
    - match: [ customSelector1, customSelector2 ]
      exclude: [ customSelector3 ]
      actions: [block]
`,
			"blocking response 0 requires targetFilePath in either all matches or at least one exclude",
		},
		{
			"targetFilePath is empty",
			`
file:
  selectors:
    - name: customSelector1
      targetFilePath: [ "" ]
  responses:
    - match: [ customSelector1 ]
      actions: [ alert ]
`,
			"jsonschema: '/file/selectors/0/targetFilePath/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/file/properties/selectors/items/$ref/properties/targetFilePath/items/minLength: length must be >= 1, but got 0",
		},
		{
			"processExecutable is empty",
			`
process:
  selectors:
    - name: customSelector1
      processExecutable: [ "" ]
  responses:
    - match: [ customSelector1 ]
      actions: [ alert ]
`,
			"jsonschema: '/process/selectors/0/processExecutable/0' does not validate with https://elastic.co/cloud-defend/policy-schema.json#/properties/process/properties/selectors/items/$ref/properties/processExecutable/items/minLength: length must be >= 1, but got 0",
		},
	}

	setPolicySchemaVersion(t)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var policy PolicyConfig
			err := yaml.Unmarshal([]byte(tt.policy), &policy)
			assert.ErrorContains(t, err, tt.err)
		})
	}
}

func TestValidateSliceLengths(t *testing.T) {
	sl := []string{"a", "bb", "ccc"}
	assert.Nil(t, validateSliceLengths(sl, 4))
	assert.NotNil(t, validateSliceLengths(sl, 2))
}

func TestPolicyVersionIncompatible(t *testing.T) {
	tests := []struct {
		name   string
		policy string
		err    string
	}{
		{
			"major too big",
			`
version: 2.0.0
file:
  selectors:
    - name: default
      operation: [createExecutable]
  responses:
    - match: [default]
      actions: [block]
`,
			"policy schema version is incompatible",
		},
		{
			"minor too big",
			`
version: 1.2.0
file:
  selectors:
    - name: default
      operation: [createExecutable]
  responses:
    - match: [default]
      actions: [block]
`,
			"",
		},
		{
			"patch too big",
			`
version: 1.0.2
file:
  selectors:
    - name: default
      operation: [createExecutable]
  responses:
    - match: [default]
      actions: [block]
`,
			"",
		},
		{
			"unmarshal doesnt crash on incompatible version",
			`
version: 2.0.0
file:
  selectors:
    - name: default
      operation: [createExecutable]
  responses:
    - match: [default]
      actions: [blockz]
`,
			"policy schema version is incompatible",
		},
		{
			"minor too big and yaml unmarshal error",
			`
version: 1.2.0
file:
  selectors:
    - name: default
      operation: [createExecutable]
  responses:
    - match: [default]
      actions: [blockz]
`,
			"value must be one of",
		},
		{
			"patch too big and yaml unmarshal error",
			`
version: 1.0.2
file:
  selectors:
    - name: default
      operation: [createExecutable]
  responses:
    - match: [default]
      actions: [blockz]
`,
			"value must be one of",
		},
	}

	firstConfigApplied = false
	setPolicySchemaVersion(t)

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			var policy PolicyConfig
			err := yaml.Unmarshal([]byte(tt.policy), &policy)
			if tt.err == "" {
				assert.Nil(t, err)
			} else {
				assert.ErrorContains(t, err, tt.err)
			}
		})
	}
}

func setPolicySchemaVersion(t *testing.T) {
	buildinfo.SetPolicySchemaVersion(semver.Version{
		Major: 1, Minor: 0, Patch: 0,
	})
}

func TestIgnoreIncompatiblePolicy(t *testing.T) {
	firstConfigApplied = true
	defer func() { firstConfigApplied = false }()

	policy := `
  version: 2.0.0
  file:
    selectors:
      - name: default
        operation: [createExecutable]
    responses:
      - match: [default]
        actions: [block]
  `

	var p PolicyConfig
	err := yaml.Unmarshal([]byte(policy), &p)
	assert.ErrorIs(t, err, ErrIgnoreNewPolicy)
}
