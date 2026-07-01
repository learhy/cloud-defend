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
	"context"
	"slices"
	"sync"
	"time"

	eacc "github.com/elastic/elastic-agent-client/v7/pkg/client"

	"github.com/elastic/cloud-defend/modules/config"
	"github.com/elastic/cloud-defend/modules/es"
	"github.com/elastic/cloud-defend/modules/service"
	"github.com/elastic/cloud-defend/pkg/log"
)

type HeartbeatService interface {
	service.Interface
	config.Configurable
	Beat(ctx context.Context) error
}

type svc struct {
	sync.Mutex
	ctx            context.Context
	logger         log.Logger
	ac             eacc.V2
	es             es.ESService
	cfgUpdate      chan struct{}
	blockingPolicy bool
}

func NewService(ctx context.Context, logger log.Logger, ac eacc.V2, ess es.ESService) (HeartbeatService, error) {
	return &svc{
		ctx:       ctx,
		logger:    logger,
		ac:        ac,
		cfgUpdate: make(chan struct{}),
		es:        ess,
	}, nil
}

func (s *svc) Start() error {
	s.logger.Info("starting heartbeat service")

	go func(ctx context.Context) {
		t := time.NewTicker(30 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.cfgUpdate:
				s.logger.Debug("sending heartbeat after config change")
				err := s.Beat(ctx)
				if err != nil {
					s.logger.Errorf("error sending heartbeat: %v", err)
				}
			case <-t.C:
				s.logger.Debug("sending heartbeat")
				err := s.Beat(ctx)
				if err != nil {
					s.logger.Errorf("error sending heartbeat: %v", err)
				}
			}
		}
	}(s.ctx)

	return nil
}

// Heartbeat service needs config from agent to start up
func (s *svc) Started() bool {
	return true
}

func (s *svc) HandleConfigEvent(cfg config.Config) *config.Error {
	s.Lock()
	defer s.Unlock()
	defer func() {
		s.cfgUpdate <- struct{}{}
	}()

	blockingPolicy := false
	for _, response := range cfg.Policy.File.Responses {
		blockingPolicy = blockingPolicy || slices.Contains(response.Actions, config.Block)
	}
	if !blockingPolicy {
		for _, response := range cfg.Policy.Process.Responses {
			blockingPolicy = blockingPolicy || slices.Contains(response.Actions, config.Block)
		}
	}

	s.blockingPolicy = blockingPolicy

	return nil
}

func (s *svc) Stop() error {
	return nil
}

func (s *svc) Beat(ctx context.Context) error {
	s.Lock()
	defer s.Unlock()
	return s.es.WriteHeartbeat(s.NewHeartbeatDocument(time.Now(), s.ac.AgentInfo().ID, s.ac.AgentInfo().Version, s.blockingPolicy))
}
