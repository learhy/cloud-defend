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
	"encoding/json"
	"syscall"
	"time"

	"github.com/elastic/cloud-defend/pkg/ecs"
)

type SystemMetrics struct {
	Utime  int64 `json:"user-time,omitempty"`
	Stime  int64 `json:"system-time,omitempty"`
	MemRss int64 `json:"mem-rss,omitempty"`
}

type MetricsDocument struct {
	ecs.Base
	FileAlertCount    int           `json:"file-alert-count,omitempty"`
	SensorEventCount  int           `json:"sensor-event-count,omitempty"`
	DroppedEventCount int           `json:"dropped-event-count,omitempty"`
	System            SystemMetrics `json:"system-metrics"`
}

func (md MetricsDocument) MarshalToECS() ([]byte, error) {
	return json.Marshal(md)
}

func (s *svc) NewMetricsDocument(timestamp time.Time) *MetricsDocument {
	x := &MetricsDocument{}
	sm := SystemMetrics{}

	// Gather resource usage for current process
	u := &syscall.Rusage{}
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, u); err != nil {
		s.logger.Error(err)
	} else {
		sm.Utime = syscall.TimevalToNsec(u.Utime)
		sm.Stime = syscall.TimevalToNsec(u.Stime)
		sm.MemRss = u.Maxrss
	}

	x.Timestamp = &timestamp
	x.SensorEventCount, _ = s.ReadAndResetMetric(SensorEvent)
	x.FileAlertCount, _ = s.ReadAndResetMetric(FileAlert)
	x.System = sm

	return x
}
