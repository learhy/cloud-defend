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

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"syscall"

	"github.com/oklog/run"

	"github.com/elastic/cloud-defend/modules/config"
	"github.com/elastic/cloud-defend/modules/sensor"
	"github.com/elastic/cloud-defend/modules/sensor/proto"
	"github.com/elastic/cloud-defend/modules/service"
	"github.com/elastic/cloud-defend/pkg/cloud"
	"github.com/elastic/cloud-defend/pkg/diagnostic"
	"github.com/elastic/cloud-defend/pkg/log"
)

var (
	defaultCloudDefendConfig       = "/tmp/cloud-defend.yaml"
	defaultFakeKubernetesResources = "/tmp/fake-k8s.yaml"
	initCompleted                  = false
)

func main() {
	var cf, kr string
	flag.StringVar(&cf, "config", defaultCloudDefendConfig, "Path to the config file")
	flag.StringVar(&kr, "k8s-resources", defaultFakeKubernetesResources, "Path to the fake k8s resources file")
	flag.Parse()

	if err := Run(cf, kr); err != nil {
		fmt.Printf("eventdumper: %v", err)
		os.Exit(1)
	}
}

func Run(cf, kr string) error {
	var g run.Group

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g.Add(run.SignalHandler(ctx, os.Interrupt, syscall.SIGINT, syscall.SIGTERM))

	logger := log.New(log.Options{Level: -1})
	dr := diagnostic.NewNopRegistry()
	r := service.NewRepository(logger, &g, false)

	errs := make(chan error)
	ks, err := NewFakeKubernetes(ctx, logger, kr)
	if err != nil {
		return fmt.Errorf("kubernetes service: %w", err)
	}
	r.Add(ctx, cancel, "kubernetes-fake", ks)
	loadFakeK8sResources := func() { _ = ks.LoadFakeResources(kr) }
	go ks.ListenReloadSIGUSR1(errs)

	snsr, err := sensor.NewService(ctx, logger, ks, cloud.NewMockFetcher(), dr)
	if err != nil {
		return fmt.Errorf("sensor service: %v", err)
	}
	r.Add(ctx, cancel, "ebpf-sensor", snsr)

	cfg, err := config.NewOnDiskConfigManager(ctx, logger, cf, dr, true)
	if err != nil {
		return fmt.Errorf("config service: %w", err)
	}
	cfg.RegisterConfigHandler(snsr)
	r.Add(ctx, cancel, "config-manager", cfg)

	ed := newEventDumper(ctx, cfg, logger, snsr)
	ed.Start(errs, []func(){loadFakeK8sResources})

	return g.Run()
}

type EventDumper struct {
	ctx    context.Context
	events <-chan proto.Event
	cfg    config.ConfigManager
	logger log.Logger
}

func newEventDumper(ctx context.Context, cfg config.ConfigManager, logger log.Logger, sensor sensor.SensorService) *EventDumper {
	return &EventDumper{
		ctx:    ctx,
		logger: logger,
		cfg:    cfg,
		events: sensor.CreateEventChannel(1024),
	}
}

func (ed *EventDumper) Start(errs chan error, initCallbacks []func()) {
	go func() {
		for {
			select {
			case event := <-ed.events:
				ed.handleSensorEvent(event, initCallbacks)
			case err := <-errs:
				fmt.Printf("error: %v\n", err)
				return
			case <-ed.ctx.Done():
				return
			}
		}
	}()
}

func (ed *EventDumper) handleSensorEvent(event proto.Event, initCallbacks []func()) {
	if !initCompleted {
		initCompleted = true
		for _, f := range initCallbacks {
			f()
		}
	}

	if err := json.NewEncoder(os.Stdout).Encode(event); err != nil {
		panic(err)
	}
}
