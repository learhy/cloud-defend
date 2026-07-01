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
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	eacc "github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/elastic-agent-client/v7/pkg/client/mock"
	"github.com/elastic/elastic-agent-client/v7/pkg/proto"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/elastic/cloud-defend/pkg/diagnostic"
	"github.com/elastic/cloud-defend/pkg/log"
)

const inputUnitJSON = `
{
  "data_stream": {
    "namespace": "default"
  },
  "id": "cloud_defend/control-cloud_defend-a002c410-dbdb-11ed-9e6f-97026273a08f",
  "meta": {
    "package": {
      "name": "cloud_defend",
      "version": "1.0.2"
    }
  },
  "name": "cloud_defend-1",
  "package_policy_id": "a002c410-dbdb-11ed-9e6f-97026273a08f",
  "policy": {
    "revision": 2
  },
  "revision": 1,
  "streams": [
    {
      "data_stream": {
        "dataset": "cloud_defend.alerts",
        "type": "logs"
      },
      "id": "cloud_defend/control-cloud_defend.alerts-a002c410-dbdb-11ed-9e6f-97026273a08f",
      "security-policy": {
        "file": {
          "responses": [
            {
              "actions": [
                "alert"
              ],
              "match": [
                "executableModifications"
              ]
            }
          ],
          "selectors": [
            {
              "name": "executableModifications",
              "operation": [
                "modifyExecutable"
              ]
            }
          ]
        },
        "process": {
          "responses": [
            {
              "actions": [
                "alert"
              ],
              "match": [
                "interactiveExecs"
              ]
            }
          ],
          "selectors": [
            {
              "name": "interactiveExecs",
              "operation": [
                "exec"
              ],
              "sessionLeaderInteractive": true
            }
          ]
        }
      }
    },
    {
      "data_stream": {
        "dataset": "cloud_defend.file",
        "type": "logs"
      },
      "file-config": null,
      "id": "cloud_defend/control-cloud_defend.file-a002c410-dbdb-11ed-9e6f-97026273a08f"
    },
    {
      "data_stream": {
        "dataset": "cloud_defend.metrics",
        "type": "metrics"
      },
      "hosts": null,
      "id": "cloud_defend/control-cloud_defend.metrics-a002c410-dbdb-11ed-9e6f-97026273a08f",
      "metricsets": [
        "cloud_defend"
      ],
      "period": "24h"
    },
    {
      "data_stream": {
        "dataset": "cloud_defend.process",
        "type": "logs"
      },
      "id": "cloud_defend/control-cloud_defend.process-a002c410-dbdb-11ed-9e6f-97026273a08f",
      "process-config": null
    }
  ],
  "type": "cloud_defend/control"
}
`

const outputUnitJSONAPIKey = `
{
  "api_key": "myapikey",
  "hosts": [
    "https://elasticsearch.example.com:443"
  ],
  "type": "elasticsearch"
}
`

const outputUnitJSONUsernamePW = `
{
  "username": "myusername",
  "password": "correct_horse_battery_staple",
  "hosts": [
    "https://elasticsearch.example.com:443"
  ],
  "type": "elasticsearch"
}
`

var (
	trueVal               = true
	expectedPackagePolicy = PackagePolicyConfig{
		ID:       "a002c410-dbdb-11ed-9e6f-97026273a08f",
		Revision: 1,
	}
	expectedIndexes = IndexesConfig{
		Alerts:  "logs-cloud_defend.alerts-default",
		File:    "logs-cloud_defend.file-default",
		Process: "logs-cloud_defend.process-default",
		Metrics: "metrics-cloud_defend.metrics-default",
	}
	expectedAgentInfo = AgentInfo{
		ID:      "unittest-agent",
		Version: "v1.2.3",
	}
	expectedPolicy = PolicyConfig{
		File: FilePolicyNamespace{
			Selectors: []FileSelectorConfig{
				{
					BaseSelectorConfig: BaseSelectorConfig{
						Name: "executableModifications",
					},
					Operation: []FilePolicyOperation{ModifyExecutable},
				},
			},
			Responses: []ResponseConfig{
				{
					Match:   []string{"executableModifications"},
					Actions: []PolicyAction{Alert},
				},
			},
		},
		Process: ProcessPolicyNamespace{
			Selectors: []ProcessSelectorConfig{
				{
					BaseSelectorConfig: BaseSelectorConfig{
						Name: "interactiveExecs",
					},
					Operation:                []ProcessPolicyOperation{Exec},
					SessionLeaderInteractive: &trueVal,
				},
			},
			Responses: []ResponseConfig{
				{
					Match:   []string{"interactiveExecs"},
					Actions: []PolicyAction{Alert},
				},
			},
		},
	}
)

type mockConfigurableService struct {
	ch chan Config
}

func (m *mockConfigurableService) Started() bool {
	return true
}

func (m *mockConfigurableService) HandleConfigEvent(cfg Config) *Error {
	m.ch <- cfg
	return nil
}

func newStubAgentWithUnits(t *testing.T, inputUnitJSON, outputUnitJSON string) mock.StubServerV2 {
	// We need the input/output units as protobuf objects. Instead of manually
	// constructing them with a proto struct literal (super gross), marshal the
	// JSON above to proto.
	var outputUnitProto structpb.Struct
	err := json.Unmarshal([]byte(outputUnitJSON), &outputUnitProto)
	require.NoError(t, err)

	var inputUnitProto structpb.Struct
	err = json.Unmarshal([]byte(inputUnitJSON), &inputUnitProto)
	require.NoError(t, err)

	return mock.StubServerV2{
		CheckinV2Impl: func(observed *proto.CheckinObserved) *proto.CheckinExpected {
			return &proto.CheckinExpected{
				Units: []*proto.UnitExpected{
					{
						Id:             mock.NewID(),
						Type:           proto.UnitType_INPUT,
						State:          proto.State_HEALTHY,
						LogLevel:       proto.UnitLogLevel_INFO,
						ConfigStateIdx: 1,
						Config: &proto.UnitExpectedConfig{
							Type:   "cloud_defend/control",
							Name:   "my-integration-policy-name",
							Source: &inputUnitProto,
						},
					},
					{
						Id:             mock.NewID(),
						Type:           proto.UnitType_OUTPUT,
						State:          proto.State_HEALTHY,
						LogLevel:       proto.UnitLogLevel_INFO,
						ConfigStateIdx: 2,
						Config: &proto.UnitExpectedConfig{
							Type:   "elasticsearch",
							Source: &outputUnitProto,
						},
					},
				},
				AgentInfo: &proto.CheckinAgentInfo{
					Id:       "unittest-agent",
					Version:  "v1.2.3",
					Snapshot: false,
				},
			}
		},
		ActionImpl: func(response *proto.ActionResponse) error {
			// Not tested
			return nil
		},
	}
}

func newAgentConfigManagerForLocalServer(ctx context.Context, srv mock.StubServerV2) (ConfigManager, error) {
	logger := log.New(log.Options{Testing: true})

	client := eacc.NewV2(fmt.Sprintf(":%d", srv.Port), "abc123", eacc.VersionInfo{}, grpc.WithTransportCredentials(insecure.NewCredentials()))
	return NewAgentConfigManager(ctx, client, logger, diagnostic.NewNopRegistry())
}

func getConfigWithTimeout(t *testing.T, ch <-chan Config, timeout time.Duration) Config {
	select {
	case <-time.After(timeout):
		t.Fatal("timed out waiting for config")
	case config := <-ch:
		return config
	}

	return Config{} // never hit but needs to be here
}

func TestAgentConfigManagerWithAPIKey(t *testing.T) {
	setPolicySchemaVersion(t)
	srv := newStubAgentWithUnits(t, inputUnitJSON, outputUnitJSONAPIKey)
	require.NoError(t, srv.Start())
	defer srv.Stop()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg, err := newAgentConfigManagerForLocalServer(ctx, srv)
	require.NoError(t, err)

	cs := &mockConfigurableService{ch: make(chan Config, 16)}
	cfg.RegisterConfigHandler(cs)

	go cfg.Start() //nolint:errcheck

	// Because there are two units, we should get two config updates, ignore
	// the first (it will have a config only filled out with the first unit)
	_ = getConfigWithTimeout(t, cs.ch, 5*time.Second)
	c := getConfigWithTimeout(t, cs.ch, 5*time.Second)

	require.Equal(t, c,
		Config{
			Elasticsearch: ElasticsearchConfig{
				Hosts:    []string{"https://elasticsearch.example.com:443"},
				APIKey:   "myapikey",
				Username: "",
				Password: "",
			},
			Indexes:       expectedIndexes,
			PackagePolicy: expectedPackagePolicy,
			Policy:        expectedPolicy,
			Agent:         expectedAgentInfo,
		})
}

func TestAgentConfigManagerWithUsernameAndPW(t *testing.T) {
	setPolicySchemaVersion(t)
	srv := newStubAgentWithUnits(t, inputUnitJSON, outputUnitJSONUsernamePW)
	require.NoError(t, srv.Start())
	defer srv.Stop()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg, err := newAgentConfigManagerForLocalServer(ctx, srv)
	require.NoError(t, err)

	cs := &mockConfigurableService{
		ch: make(chan Config, 16),
	}
	cfg.RegisterConfigHandler(cs)

	go cfg.Start() //nolint:errcheck

	// Because there are two units, we should get two config updates, ignore
	// the first (it will have a config only filled out with the first unit)
	_ = getConfigWithTimeout(t, cs.ch, 5*time.Second)
	c := getConfigWithTimeout(t, cs.ch, 5*time.Second)

	require.Equal(t, c,
		Config{
			Elasticsearch: ElasticsearchConfig{
				Hosts:    []string{"https://elasticsearch.example.com:443"},
				APIKey:   "",
				Username: "myusername",
				Password: "correct_horse_battery_staple",
			},
			Indexes:       expectedIndexes,
			PackagePolicy: expectedPackagePolicy,
			Policy:        expectedPolicy,
			Agent:         expectedAgentInfo,
		})
}
