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

package es

import (
	"encoding/json"

	"github.com/elastic/cloud-defend/pkg/ecs"
)

type Document interface {
	MarshalToECS() ([]byte, error)
}

type CommonFields struct {
	ecs.Base
	Agent       ecs.Agent       `json:"agent,omitempty"`
	Host        ecs.Host        `json:"host,omitempty"`
	CloudDefend ecs.CloudDefend `json:"cloud_defend,omitempty"`
}

type FileDocument struct {
	CommonFields

	Event        ecs.Event        `json:"event,omitempty"`
	Process      ecs.Process      `json:"process,omitempty"`
	File         ecs.File         `json:"file,omitempty"`
	Container    ecs.Container    `json:"container,omitempty"`
	Orchestrator ecs.Orchestrator `json:"orchestrator,omitempty"`
	Cloud        ecs.Cloud        `json:"cloud,omitempty"`
	User         ecs.User         `json:"user,omitempty"`
	Group        ecs.Group        `json:"group,omitempty"`
}

type ProcessDocument struct {
	CommonFields

	Event        ecs.Event        `json:"event,omitempty"`
	Process      ecs.Process      `json:"process,omitempty"`
	Container    ecs.Container    `json:"container,omitempty"`
	Orchestrator ecs.Orchestrator `json:"orchestrator,omitempty"`
	Cloud        ecs.Cloud        `json:"cloud,omitempty"`
	User         ecs.User         `json:"user,omitempty"`
	Group        ecs.Group        `json:"group,omitempty"`
}

func (pd ProcessDocument) MarshalToECS() ([]byte, error) {
	return json.Marshal(pd)
}

func (ad FileDocument) MarshalToECS() ([]byte, error) {
	return json.Marshal(ad)
}
