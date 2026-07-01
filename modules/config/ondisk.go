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
	"os"
	"os/signal"
	"syscall"

	"github.com/elastic/cloud-defend/pkg/diagnostic"
	"github.com/elastic/cloud-defend/pkg/log"
	yaml "gopkg.in/yaml.v3"
)

type onDiskConfigManager struct {
	ctx                context.Context
	filePath           string
	services           []Configurable
	logger             log.Logger
	cfg                Config
	dr                 diagnostic.Registry
	sighupPolicyReload bool
}

func NewOnDiskConfigManager(ctx context.Context, logger log.Logger, filePath string, dr diagnostic.Registry, sighupPolicyReload bool) (ConfigManager, error) {
	c := &onDiskConfigManager{
		ctx:                ctx,
		filePath:           filePath,
		services:           []Configurable{},
		logger:             logger,
		dr:                 dr,
		sighupPolicyReload: sighupPolicyReload,
	}

	return c, nil
}

func (c *onDiskConfigManager) Start() error {
	c.logger.Info("starting on disk config manager")
	if err := c.setConfigFromFile(); err != nil {
		return fmt.Errorf("initially set config from file: %v", err)
	}

	return c.sighupReloadConfigLoop()
}

func (c *onDiskConfigManager) Stop() error { return nil }

// no-op
func (c *onDiskConfigManager) UpdateCloudDefendState(_ CloudDefendState) {}

func (c *onDiskConfigManager) RegisterConfigHandler(svc Configurable) {
	c.services = append(c.services, svc)
}

func (c *onDiskConfigManager) setConfigFromFile() error {
	data, err := os.ReadFile(c.filePath)
	if err != nil {
		return fmt.Errorf("failed to read config file '%s': %v", c.filePath, err)
	}

	c.cfg = Config{}
	if err := yaml.Unmarshal(data, &c.cfg); err != nil {
		return fmt.Errorf("failed to parse config from file, err: %v", err)
	}

	// Probably best not to log the config here as it has the ES API key
	c.logger.Infof("successfully read config from %s", c.filePath)

	c.registerConfigWithDiagnostics()
	c.broadcastConfigUpdate()

	return nil
}

func (c *onDiskConfigManager) broadcastConfigUpdate() {
	c.logger.Info("broadcasting new config to modules")

	for _, svc := range c.services {
		if err := svc.HandleConfigEvent(c.cfg); err != nil {
			c.logger.Errorf("got error from service when updating config: %v", err)
		}
	}
}

func (c *onDiskConfigManager) registerConfigWithDiagnostics() {
	data, err := json.Marshal(&c.cfg)
	if err != nil {
		c.logger.Errorf("failed to marshal config into json: %+v", err)
		return
	}

	c.dr.Register(diagnostic.KindConfigFile, string(data))
}

func (c *onDiskConfigManager) sighupReloadConfigLoop() error {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGHUP)

	if c.sighupPolicyReload {
		// WARNING: This log cannot be changed as the MKT relies upon it to detect
		// when the config module has been initialized
		c.logger.Info("waiting for SIGHUP to reload config")
	}

	for {
		select {
		case <-c.ctx.Done():
			return nil
		case <-sigChan:
			if !c.sighupPolicyReload {
				c.logger.Debug("received SIGHUP but policy reload is disabled, ignoring")
				continue
			}

			if err := c.setConfigFromFile(); err != nil {
				return fmt.Errorf("reload config from file: %v", err)
			}

			// WARNING: This log cannot be changed as the MKT relies upon it to
			// detect when the config has been reloaded
			c.logger.Info("reloaded config due to SIGHUP")
		}
	}
}
