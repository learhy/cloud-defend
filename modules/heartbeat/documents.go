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

package heartbeat

import (
	"encoding/json"
	"time"

	"github.com/elastic/cloud-defend/pkg/ecs"
)

type HeartbeatDocument struct {
	ecs.Base
	AgentID            string `json:"agent.id,omitempty"`
	AgentVersion       string `json:"agent.version,omitempty"`
	BlockActionEnabled bool   `json:"cloud_defend.block_action_enabled,omitempty"`
}

func (hd HeartbeatDocument) MarshalToECS() ([]byte, error) {
	return json.Marshal(hd)
}

func (s *svc) NewHeartbeatDocument(timestamp time.Time, id string, version string, blockActionEnabled bool) *HeartbeatDocument {
	x := &HeartbeatDocument{}

	x.Timestamp = &timestamp
	x.AgentID = id
	x.AgentVersion = version
	x.BlockActionEnabled = blockActionEnabled

	return x
}
