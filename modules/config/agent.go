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
	"sync"
	"time"

	eacc "github.com/elastic/elastic-agent-client/v7/pkg/client"

	"github.com/elastic/cloud-defend/modules/service"
	"github.com/elastic/cloud-defend/pkg/diagnostic"
	"github.com/elastic/cloud-defend/pkg/log"
)

type Configurable interface {
	Started() bool
	HandleConfigEvent(cfg Config) *Error
}

type ConfigManager interface {
	service.Interface
	RegisterConfigHandler(Configurable)
	UpdateCloudDefendState(CloudDefendState)
}

const (
	// This is what we report to agent as our integration name
	ReportedName = "cloud-defend"
)

// This needs to be a package var as it should be accessed by the policy's UnmarshalYAML
var firstConfigApplied bool

type agentConfigManager struct {
	ctx                  context.Context
	client               eacc.V2
	cfg                  Config
	dr                   diagnostic.Registry
	services             []Configurable
	logger               log.Logger
	units                *units
	stateMu              sync.Mutex
	ready, startupFailed bool
	firstUnitState       CloudDefendState
}

func NewAgentConfigManager(ctx context.Context, client eacc.V2, logger log.Logger, dr diagnostic.Registry) (ConfigManager, error) {
	return &agentConfigManager{
		ctx:      ctx,
		client:   client,
		logger:   logger,
		dr:       dr,
		services: make([]Configurable, 0),
		units:    &units{},
		firstUnitState: CloudDefendState{
			UnitState: eacc.UnitStateHealthy,
			Message:   "Healthy",
		},
	}, nil
}

func (c *agentConfigManager) Start() error {
	// Wait for configurable services to start first.
Outer:
	for {
		select {
		case <-c.ctx.Done():
			c.ready = true
			break Outer
		case <-time.After(time.Second):
			c.logger.Debug("waiting for configurable services to start or fail")
			for _, svc := range c.services {
				if !svc.Started() {
					continue Outer
				}
			}
			break Outer
		}
	}
	// Wait an additional second to let configurable services return an error
	// so a startup fail can be recorded.
	time.Sleep(time.Second)

	c.logger.Info("starting agent config manager")
	if err := c.client.Start(c.ctx); err != nil {
		return err
	}

	for {
		ai := c.client.AgentInfo()
		if ai == nil {
			c.logger.Info("no agent info, retrying in 1s")
			time.Sleep(time.Second)
			continue
		}

		c.logger.Infof("agent info received: id: %s, version: %s\n", ai.ID, ai.Version)

		c.cfg.Agent.ID = ai.ID
		c.cfg.Agent.Version = ai.Version
		break
	}

	c.ready = true
	for {
		select {
		case <-c.ctx.Done():
			c.ready = false
			c.logger.Info("agent is shutting down")
			return nil
		case err := <-c.client.Errors():
			if err != nil {
				c.logger.Errorf("agent error: %v", err)
			}
		case change := <-c.client.UnitChanges():
			c.handleUnitChange(change)
		}
	}
}

func (c *agentConfigManager) Stop() error { return nil }

func (c *agentConfigManager) RegisterConfigHandler(svc Configurable) {
	c.services = append(c.services, svc)
}

func (c *agentConfigManager) broadcastConfigUpdate() []Error {
	firstConfigApplied = true

	configErrors := make([]Error, 0)
	for _, svc := range c.services {
		if err := svc.HandleConfigEvent(c.cfg); err != nil {
			configErrors = append(configErrors, *err)
		}
	}

	c.registerConfigWithDiagnostics()

	return configErrors
}

func (c *agentConfigManager) registerConfigWithDiagnostics() {
	data, err := json.Marshal(&c.cfg)
	if err != nil {
		c.logger.Errorf("failed to marshal config into json: %+v", err)
		return
	}

	c.dr.Register(diagnostic.KindConfigFile, string(data))
}
