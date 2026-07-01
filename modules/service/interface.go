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

package service

import (
	"context"

	"github.com/elastic/cloud-defend/pkg/log"
	"github.com/oklog/run"
)

type Interface interface {
	Start() error
	Stop() error
}

type Repository struct {
	logger        log.Logger
	group         *run.Group
	errorCallback func(error)
	agentManaged  bool
}

func NewRepository(logger log.Logger, group *run.Group, agentManaged bool) *Repository {
	return &Repository{
		logger:        logger,
		group:         group,
		errorCallback: func(error) { logger.DPanic("errorCallback unset!") },
		agentManaged:  agentManaged,
	}
}

func (r *Repository) SetErrorCallback(cb func(error)) {
	r.errorCallback = cb
}

func (r *Repository) Add(ctx context.Context, cancel context.CancelFunc, name string, svc Interface) {
	r.group.Add(r.start(ctx, name, svc.Start), r.stop(cancel, name, svc.Stop))
}

func (r *Repository) start(ctx context.Context, name string, f func() error) func() error {
	return func() error {
		if err := f(); err != nil {
			r.logger.Errorf("service %s start (agent=%t): %v", name, r.agentManaged, err)

			// If this is the config-manager, exit with an error regardless.
			if name == "config-manager" {
				r.logger.Errorf("config-manager errored, exiting: %v", err)
				return err
			}

			// The agent would restart the process and cause a restart loop. Instead, go into failed state and
			// wait until context is cancelled, and which will cause the process to run idle.
			if r.agentManaged {
				r.logger.Error("agent-managed instance: setting unit state to unhealthy and running idle")
				r.errorCallback(err)
				<-ctx.Done()
			}
			return err
		}
		<-ctx.Done()
		return nil
	}
}

func (r *Repository) stop(cf context.CancelFunc, name string, f func() error) func(error) {
	return func(error) {
		if err := f(); err != nil {
			r.logger.Errorf("service %s stop: %v", name, err)
		}
		cf()
	}
}
