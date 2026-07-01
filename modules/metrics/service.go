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

package metrics

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/elastic/cloud-defend/modules/es"
	"github.com/elastic/cloud-defend/modules/service"
	"github.com/elastic/cloud-defend/pkg/log"
)

type MetricsService interface {
	service.Interface
	Upload(ctx context.Context) error
	IncrementMetric(MetricType)
	ReadAndResetMetric(MetricType) (int, error)
}

type svc struct {
	sync.RWMutex
	ctx          context.Context
	logger       log.Logger
	es           es.ESService
	metricValues map[MetricType]int
}

type MetricType int

const (
	SensorEvent MetricType = iota
	ProcessAlert
	FileAlert
)

func NewService(ctx context.Context, logger log.Logger, ess es.ESService) (MetricsService, error) {
	return &svc{
		ctx:          ctx,
		logger:       logger,
		es:           ess,
		metricValues: make(map[MetricType]int),
	}, nil
}

func (s *svc) Start() error {
	s.logger.Infof("starting metrics service")

	go func(ctx context.Context) {
		t := time.NewTicker(60 * 10 * time.Second)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.logger.Debug("uploading metrics")
				s.Lock()
				err := s.Upload(ctx)
				if err != nil {
					s.logger.Errorf("upload metrics: %v", err)
				}
				s.Unlock()
			}
		}
	}(s.ctx)

	return nil
}

func (s *svc) Stop() error {
	return nil
}

func (s *svc) Upload(ctx context.Context) error {
	return s.es.WriteMetrics(s.NewMetricsDocument(time.Now()))
}

func (s *svc) IncrementMetric(metric MetricType) {
	s.Lock()
	defer s.Unlock()

	s.metricValues[metric] += 1
}

func (s *svc) ReadAndResetMetric(metric MetricType) (int, error) {
	// Don't acquire service lock, this should be called from Upload, which is already locked
	if val, ok := s.metricValues[metric]; ok {
		s.metricValues[metric] = 0
		return val, nil
	}
	return 0, errors.New("metric value not set")
}
