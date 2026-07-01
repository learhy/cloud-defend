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
	"fmt"

	"golang.org/x/exp/slices"
)

type (
	FilePolicyOperation    uint32
	ProcessPolicyOperation uint32
	PolicyAction           uint32
)

const (
	CreateExecutable FilePolicyOperation = iota
	ModifyExecutable
	CreateFile
	ModifyFile
	DeleteFile
)

const (
	Fork ProcessPolicyOperation = iota
	Exec
)

const (
	Alert PolicyAction = iota
	Block
	Log
)

// golangci-lint will complain about KubernetesClusterId not being named
// KubernetesClusterID below, but the policy generator outputs code that
// accesses that field and assumes totally uniform UpperCamelCase. Instead of
// creating an ugly special-case in the policy generator, just rename it
// and disable the lint check.
type BaseSelectorConfig struct {
	Name                   string   `yaml:"name" json:"name"`
	ContainerImageName     []string `yaml:"containerImageName" json:"containerImageName"`
	ContainerImageFullName []string `yaml:"containerImageFullName" json:"containerImageFullName"`
	ContainerImageTag      []string `yaml:"containerImageTag" json:"containerImageTag"`
	KubernetesClusterId    []string `yaml:"kubernetesClusterId" json:"kubernetesClusterId"` //nolint:staticcheck
	KubernetesClusterName  []string `yaml:"kubernetesClusterName" json:"kubernetesClusterName"`
	KubernetesNamespace    []string `yaml:"kubernetesNamespace" json:"kubernetesNamespace"`
	KubernetesPodLabel     []string `yaml:"kubernetesPodLabel" json:"kubernetesPodLabel"`
	KubernetesPodName      []string `yaml:"kubernetesPodName" json:"kubernetesPodName"`
}

type FileSelectorConfig struct {
	BaseSelectorConfig `yaml:",inline" json:",inline"`
	Operation          []FilePolicyOperation `yaml:"operation" json:"operation"`
	TargetFilePath     []string              `yaml:"targetFilePath" json:"targetFilePath"`
	IgnoreVolumeMounts bool                  `yaml:"ignoreVolumeMounts" json:"ignoreVolumeMounts"`
	IgnoreVolumeFiles  bool                  `yaml:"ignoreVolumeFiles" json:"ignoreVolumeFiles"`
}

type ProcessSelectorConfig struct {
	BaseSelectorConfig       `yaml:",inline" json:",inline"`
	Operation                []ProcessPolicyOperation `yaml:"operation" json:"operation"`
	ProcessExecutable        []string                 `yaml:"processExecutable" json:"processExecutable"`
	ProcessName              []string                 `yaml:"processName" json:"processName"`
	SessionLeaderInteractive *bool                    `yaml:"sessionLeaderInteractive" json:"sessionLeaderInteractive"`
}

type ResponseConfig struct {
	Match   []string       `yaml:"match" json:"match"`
	Exclude []string       `yaml:"exclude" json:"exclude"`
	Actions []PolicyAction `yaml:"actions" json:"actions"`
}

type FilePolicyNamespace struct {
	Selectors []FileSelectorConfig `yaml:"selectors" json:"selectors"`
	Responses []ResponseConfig     `yaml:"responses" json:"responses"`
}

func (ns FilePolicyNamespace) Validate() error {
	checks := []func() error{
		ns.ValidateSelectorNamesUnique,
		ns.ValidateSelectorReferencesValid,
		ns.ValidateSelectorLengthLimits,
		ns.ValidateFIMSafeguards,
	}

	for _, check := range checks {
		if err := check(); err != nil {
			return err
		}
	}

	return nil
}

func (ns FilePolicyNamespace) findSelector(name string) (FileSelectorConfig, error) {
	for _, sc := range ns.Selectors {
		if sc.Name == name {
			return sc, nil
		}
	}
	return FileSelectorConfig{}, fmt.Errorf("could not find file selector %s", name)
}

func (ns FilePolicyNamespace) ValidateSelectorNamesUnique() error {
	// Ensure that all selector names are unique
	selectorNames := make(map[string]struct{})
	for _, sc := range ns.Selectors {
		if _, ok := selectorNames[sc.Name]; ok {
			return fmt.Errorf("selector %s occurs more than one time", sc.Name)
		}

		selectorNames[sc.Name] = struct{}{}
	}

	return nil
}

func (ns FilePolicyNamespace) ValidateSelectorReferencesValid() error {
	// Ensure that all selectors referenced in `Responses` correspond to a selector defined in `Selectors`
	for i, rc := range ns.Responses {
		for _, match := range rc.Match {
			if _, err := ns.findSelector(match); err != nil {
				return fmt.Errorf("response #%d references non-existent selector %s", i, match)
			}
		}
		for _, exclusion := range rc.Exclude {
			if _, err := ns.findSelector(exclusion); err != nil {
				return fmt.Errorf("response #%d references non-existent selector as an exclusion %s", i, exclusion)
			}
		}
	}

	return nil
}

func (ns FilePolicyNamespace) ValidateSelectorLengthLimits() error {
	// Ensure that all selector properties are within length limits
	for i, sc := range ns.Selectors {
		limits := map[int][][]string{
			255: {
				sc.TargetFilePath,
			},
			511: {
				sc.ContainerImageName,
				sc.ContainerImageFullName,
				sc.ContainerImageTag,
				sc.KubernetesClusterId,
				sc.KubernetesClusterName,
				sc.KubernetesNamespace,
				sc.KubernetesPodLabel,
				sc.KubernetesPodName,
			},
		}

		for maxLen, selectors := range limits {
			for _, selector := range selectors {
				if err := validateSliceLengths(selector, maxLen); err != nil {
					return fmt.Errorf("file selector #%d: %w", i, err)
				}
			}
		}
	}

	return nil
}

func (ns FilePolicyNamespace) responsesReferencingFIMOperations() ([]ResponseConfig, error) {
	var ret []ResponseConfig
	fimOps := []FilePolicyOperation{CreateFile, ModifyFile, DeleteFile}

	for _, resp := range ns.Responses {
	selLoop:
		for _, selName := range resp.Match {
			sel, err := ns.findSelector(selName)
			if err != nil {
				return []ResponseConfig{}, err
			}

			// A selector references a FIM operation either implicitly (via
			// omitting the operation field altogether, thus matching every
			// operation), or explicitly including one.
			if len(sel.Operation) == 0 {
				ret = append(ret, resp)
				break
			} else {
				for _, op := range sel.Operation {
					if slices.Contains(fimOps, op) {
						ret = append(ret, resp)
						break selLoop
					}
				}
			}
		}
	}

	return ret, nil
}

func (ns FilePolicyNamespace) ValidateFIMSafeguards() error {
	// We impose restrictions on blocking responses that reference FIM
	// selectors in their match set given they're easy to cause damage with
	// inadvertently. Blocking responses must _either_ specify a targetFilePath
	// in _each_ matching selector, or _at least one_ excluding selector
	resps, err := ns.responsesReferencingFIMOperations()
	if err != nil {
		return err
	}

	for i, rc := range resps {
		if !slices.Contains(rc.Actions, Block) {
			continue
		}

		matchesRestrictive := true
		for _, sn := range rc.Match {
			sel, err := ns.findSelector(sn)
			if err != nil {
				return fmt.Errorf("get selector: %v", err)
			}

			if len(sel.TargetFilePath) == 0 {
				matchesRestrictive = false
				break
			}
		}

		excludesRestrictive := false
		for _, sn := range rc.Exclude {
			sel, err := ns.findSelector(sn)
			if err != nil {
				return fmt.Errorf("get selector: %v", err)
			}

			if len(sel.TargetFilePath) > 0 {
				excludesRestrictive = true
				break
			}
		}

		if !matchesRestrictive && !excludesRestrictive {
			return fmt.Errorf("blocking response %d requires targetFilePath in either all matches or at least one exclude", i)
		}
	}

	return nil
}

type ProcessPolicyNamespace struct {
	Selectors []ProcessSelectorConfig `yaml:"selectors" json:"selectors"`
	Responses []ResponseConfig        `yaml:"responses" json:"responses"`
}

func (ns ProcessPolicyNamespace) Validate() error {
	checks := []func() error{
		ns.ValidateSelectorNamesUnique,
		ns.ValidateSelectorReferencesValid,
		ns.ValidateSelectorLengthLimits,
	}

	for _, check := range checks {
		if err := check(); err != nil {
			return err
		}
	}

	return nil
}

func (ns ProcessPolicyNamespace) findSelector(name string) (ProcessSelectorConfig, error) {
	for _, sc := range ns.Selectors {
		if sc.Name == name {
			return sc, nil
		}
	}
	return ProcessSelectorConfig{}, fmt.Errorf("could not find process selector %s", name)
}

func (ns ProcessPolicyNamespace) ValidateSelectorNamesUnique() error {
	// Ensure that all selector names are unique
	selectorNames := make(map[string]struct{})
	for _, sc := range ns.Selectors {
		if _, ok := selectorNames[sc.Name]; ok {
			return fmt.Errorf("selector %s occurs more than one time", sc.Name)
		}

		selectorNames[sc.Name] = struct{}{}
	}

	return nil
}

func (ns ProcessPolicyNamespace) ValidateSelectorReferencesValid() error {
	// Ensure that all selectors referenced in `Responses` correspond to a selector defined in `Selectors`
	for i, rc := range ns.Responses {
		for _, match := range rc.Match {
			if _, err := ns.findSelector(match); err != nil {
				return fmt.Errorf("response #%d references non-existent selector %s", i, match)
			}
		}
		for _, exclusion := range rc.Exclude {
			if _, err := ns.findSelector(exclusion); err != nil {
				return fmt.Errorf("response #%d references non-existent selector as an exclusion %s", i, exclusion)
			}
		}
	}

	return nil
}

func (ns ProcessPolicyNamespace) ValidateSelectorLengthLimits() error {
	// Ensure that all selector properties are within length limits
	for i, sc := range ns.Selectors {
		limits := map[int][][]string{
			15: {
				sc.ProcessName,
			},
			511: {
				sc.ContainerImageName,
				sc.ContainerImageFullName,
				sc.ContainerImageTag,
				sc.KubernetesClusterId,
				sc.KubernetesClusterName,
				sc.KubernetesNamespace,
				sc.KubernetesPodLabel,
				sc.KubernetesPodName,
				sc.ProcessExecutable,
			},
		}

		for maxLen, selectors := range limits {
			for _, selector := range selectors {
				if err := validateSliceLengths(selector, maxLen); err != nil {
					return fmt.Errorf("process selector #%d: %w", i, err)
				}
			}
		}
	}

	return nil
}

type PolicyConfig struct {
	Version string                 `yaml:"version" json:"version"`
	File    FilePolicyNamespace    `yaml:"file" json:"file"`
	Process ProcessPolicyNamespace `yaml:"process" json:"process"`
}

type ElasticsearchConfig struct {
	Hosts    []string `yaml:"hosts" json:"hosts"`
	APIKey   string   `yaml:"api_key" json:"api_key"`
	Username string   `yaml:"username" json:"username"`
	Password string   `yaml:"password" json:"password"`
}

type IndexesConfig struct {
	Alerts    string `yaml:"alerts" json:"alerts"`
	File      string `yaml:"file" json:"file"`
	Process   string `yaml:"process" json:"process"`
	Metrics   string `yaml:"metrics" json:"metrics"`
	Heartbeat string `yaml:"heartbeat" json:"heartbeat"`
}

type PackagePolicyConfig struct {
	ID       string `yaml:"id" json:"id"`
	Revision int    `yaml:"revision" json:"revision"`
}

type AgentInfo struct {
	ID      string
	Version string
}

type Config struct {
	Elasticsearch ElasticsearchConfig `yaml:"elasticsearch" json:"elasticsearch"`
	Indexes       IndexesConfig       `yaml:"indexes" json:"indexes"`
	PackagePolicy PackagePolicyConfig `yaml:"package" json:"package"`
	Policy        PolicyConfig        `yaml:"security-policy" json:"security-policy"`
	Agent         AgentInfo
}
