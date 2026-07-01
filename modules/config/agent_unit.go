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
	"errors"
	"fmt"
	"sync"

	eacc "github.com/elastic/elastic-agent-client/v7/pkg/client"
	"gopkg.in/yaml.v3"
)

const (
	// The name of the dataset in the cloud-defend/control input containing the
	// blocking/alerting policy. This is currently put under the alerts stream
	policyDataset = "cloud_defend.alerts"
	// Expected names of the output and input units given to us by the agent.
	// We error-out if these do not match.
	expectedInput  = "cloud_defend/control"
	expectedOutput = "elasticsearch"
)

var onceStartupFailed sync.Once

type (
	units struct {
		sync.RWMutex
		input, output *eacc.Unit
	}
	CloudDefendState struct {
		UnitState   eacc.UnitState
		Message     string
		Payload     map[string]any
		FromStartup bool
	}
)

func (c *agentConfigManager) addUnit(unit *eacc.Unit) error {
	c.units.Lock()
	defer c.units.Unlock()

	expected := unit.Expected()
	if unit.Type() == eacc.UnitTypeOutput {
		if expected.Config.Type != expectedOutput {
			return fmt.Errorf("invalid output: %s (must be %s)", expected.Config.Type, expectedOutput)
		}
		if err := c.handleOutputUnitUpdate(unit); err != nil {
			return err
		}
		c.units.output = unit
		return nil
	}

	if expected.Config.Type != expectedInput {
		return fmt.Errorf("invalid input: %s (must be %s)", expected.Config.Type, expectedInput)
	}
	if err := c.handleInputUnitUpdate(unit); err != nil {
		return err
	}
	c.units.input = unit
	return nil
}

func (c *agentConfigManager) deleteUnit(unit *eacc.Unit) {
	c.units.Lock()
	defer c.units.Unlock()

	if unit.Type() == eacc.UnitTypeOutput {
		c.handleOutputUnitDelete(unit)
		c.units.output = nil
		return
	}
	c.handleInputUnitDelete(unit)
	c.units.input = nil
}

func (c *agentConfigManager) handleUnitChange(change eacc.UnitChanged) {
	switch change.Type {
	case eacc.UnitChangedAdded, eacc.UnitChangedModified:
		if err := c.addUnit(change.Unit); err != nil {
			c.updateUnitState(
				change.Unit,
				NewCloudDefendState(
					eacc.UnitStateFailed,
					"Unhealthy",
					false,
					err,
				),
			)
			c.logger.Errorf("error applying unit change: %v", err)
			return
		}

		if c.startupFailed {
			c.logger.Error("cannot apply config: startup failed")
			onceStartupFailed.Do(func() {
				c.updateUnitState(change.Unit, c.firstUnitState)
			})
			return
		}

		// Notify subscribed modules, if errors are reported, report them to agent
		configErrors := c.broadcastConfigUpdate()
		if len(configErrors) == 0 {
			c.updateUnitState(
				change.Unit,
				NewCloudDefendState(
					eacc.UnitStateHealthy,
					"Healthy",
					false,
					nil,
				),
			)
			return
		}
		c.updateUnitState(
			change.Unit,
			NewCloudDefendState(
				eacc.UnitStateFailed,
				fmt.Sprintf("Unhealthy: config update: %d failures", len(configErrors)),
				false,
				mergeErrors(configErrors),
			),
		)
	case eacc.UnitChangedRemoved:
		c.deleteUnit(change.Unit)
	}
}

func (c *agentConfigManager) UpdateCloudDefendState(state CloudDefendState) {
	if c.units.input == nil {
		// Startup hasn't happened yet, keep the state in the config manager
		// and set it once the input unit has been added.
		c.firstUnitState = state
		if state.FromStartup && state.UnitState == eacc.UnitStateFailed {
			c.startupFailed = true
		}
		return
	}

	c.units.RLock()
	defer c.units.RUnlock()
	c.updateUnitState(c.units.input, state)
}

func (c *agentConfigManager) updateUnitState(unit *eacc.Unit, state CloudDefendState) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()

	unitName := unit.Expected().Config.Type
	if err := unit.UpdateState(state.UnitState, state.Message, state.Payload); err != nil {
		c.logger.Errorf("failed to update unit state for %s: %v", unitName, err)
	}
}

func (c *agentConfigManager) handleOutputUnitUpdate(unit *eacc.Unit) error {
	config := unit.Expected().Config.Source.AsMap()
	es := ElasticsearchConfig{}

	if apiKey, apiKeyOk := config["api_key"].(string); !apiKeyOk {
		username, usernameOK := config["username"].(string)
		password, passwordOK := config["password"].(string)

		if !usernameOK || !passwordOK {
			// Don't put the stringified unit in the error message here as it
			// could contain creds and the error will be logged
			return errors.New("neither api key nor username/pw found in elasticsearch output")
		}

		es.Username = username
		es.Password = password
	} else {
		es.APIKey = apiKey
	}

	hosts, ok := config["hosts"].([]interface{})
	if !ok {
		return errors.New("could not get hosts key from elasticsearch output")
	}
	for _, h := range hosts {
		ha, ok := h.(string)
		if !ok {
			return fmt.Errorf("item in hosts array is not a string: %v", h)
		}
		es.Hosts = append(es.Hosts, ha)
	}

	c.cfg.Elasticsearch = es
	return nil
}

func (c *agentConfigManager) handleOutputUnitDelete(unit *eacc.Unit) {
	c.cfg.Elasticsearch = ElasticsearchConfig{}
}

func (c *agentConfigManager) handleInputUnitUpdate(unit *eacc.Unit) error {
	config := unit.Expected().Config.Source.AsMap()

	streams, ok := config["streams"].([]interface{})
	if !ok {
		return errors.New("'streams' element of unit is not a slice")
	}

	packagePolicyID, ok := config["package_policy_id"].(string)
	if !ok {
		return errors.New("'package_policy_id' element of unit does not exist or is not a string")
	}

	packagePolicyRevision, ok := config["revision"].(float64)
	if !ok {
		return errors.New("'revision' element of unit does not exist or is not an int")
	}

	namespace, ok := config["data_stream"].(map[string]any)["namespace"].(string)
	if !ok {
		return errors.New("'data_stream.namespace' element does not exist or is not a string")
	}

	for _, streamIf := range streams {
		stream, ok := streamIf.(map[string]any)
		if !ok {
			return fmt.Errorf("item in unit streams element is not a map: %v", streamIf)
		}

		dataset, ok := stream["data_stream"].(map[string]any)["dataset"].(string)
		if !ok {
			return fmt.Errorf("could not find 'data_stream.dataset' in stream: %+v", stream)
		}

		typ, ok := stream["data_stream"].(map[string]any)["type"].(string)
		if !ok {
			return fmt.Errorf("could not find 'data_stream.type' in stream: %+v", stream)
		}

		// One "special" stream has the policy under it, the rest just define
		// output indexes
		if dataset == policyDataset {
			if err := c.updatePolicy(stream); err != nil {
				if errors.Is(err, ErrIgnoreNewPolicy) {
					return nil
				}
				return fmt.Errorf("input unit update: policy: %v", err)
			}
		}

		if err := c.updateIndex(typ, dataset, namespace); err != nil {
			return fmt.Errorf("input unit update: index %s: %v", dataset, err)
		}
	}

	c.updatePackagePolicy(packagePolicyID, int(packagePolicyRevision))

	return nil
}

func (c *agentConfigManager) handleInputUnitDelete(unit *eacc.Unit) {
	c.cfg.Policy = PolicyConfig{}
	c.cfg.Indexes = IndexesConfig{}
	c.cfg.PackagePolicy = PackagePolicyConfig{}
}

func (c *agentConfigManager) updatePackagePolicy(policyID string, policyRevision int) {
	c.cfg.PackagePolicy.ID = policyID
	c.cfg.PackagePolicy.Revision = policyRevision
}

func (c *agentConfigManager) updatePolicy(stream map[string]any) error {
	policyMap, ok := stream["security-policy"]
	if !ok {
		return fmt.Errorf("'security-policy' key not found in stream: %v", stream)
	}

	// Marshal the policy a yaml, then unmarshal to our custom type. It's a bit
	// ugly, but is better than having to implement another unmarshaller.
	policyYAML, err := yaml.Marshal(policyMap)
	if err != nil {
		return fmt.Errorf("marshal policy: %v", err)
	}

	var policy PolicyConfig
	if err := yaml.Unmarshal(policyYAML, &policy); err != nil {
		if errors.Is(err, ErrIncompatibleVersion) {
			c.UpdateCloudDefendState(CloudDefendState{
				UnitState: eacc.UnitStateFailed,
				Message:   "Policy schema version is unsupported!",
			})
		}
		if errors.Is(err, ErrIgnoreNewPolicy) {
			return err
		}
		return fmt.Errorf("unmarshal policy: %v", err)
	}

	c.cfg.Policy = policy
	return nil
}

func (c *agentConfigManager) updateIndex(typ, dataset, namespace string) error {
	// Given the cloud_defend/control input unit "unit", the index name for index i is:
	// ${unit.streams[i].data_stream.type}-${unit.streams[i].data_stream.dataset}-${unit.data_stream.namespace}
	index := fmt.Sprintf("%s-%s-%s", typ, dataset, namespace)

	switch dataset {
	case "cloud_defend.alerts":
		c.cfg.Indexes.Alerts = index
	case "cloud_defend.file":
		c.cfg.Indexes.File = index
	case "cloud_defend.process":
		c.cfg.Indexes.Process = index
	case "cloud_defend.metrics":
		c.cfg.Indexes.Metrics = index
	case "cloud_defend.heartbeat":
		c.cfg.Indexes.Heartbeat = index
	default:
		return fmt.Errorf("invalid data stream dataset in integration policy: %s", dataset)
	}

	return nil
}

func NewCloudDefendState(unitState eacc.UnitState, message string, fromStartup bool, err error) CloudDefendState {
	var state CloudDefendState

	if err != nil {
		var e *Error
		if errors.As(err, &e) {
			state.Payload = e.payload
			state.Payload["component"] = e.component
			state.Payload["doclink"] = e.doclink
		} else {
			state.Payload = map[string]any{"error": err.Error()}
		}
	} else {
		state.Payload = map[string]any{}
	}

	state.UnitState = unitState
	state.Message = message
	state.FromStartup = fromStartup

	return state
}
