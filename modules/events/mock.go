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

package events

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elastic/cloud-defend/modules/config"
	"github.com/elastic/cloud-defend/modules/es"
	"github.com/elastic/cloud-defend/modules/kubernetes"
	"github.com/elastic/cloud-defend/modules/metrics"
	"github.com/elastic/cloud-defend/modules/sensor/proto"
	"github.com/elastic/cloud-defend/pkg/cloud"
	"github.com/elastic/cloud-defend/pkg/log"
	"github.com/elastic/cloud-defend/pkg/processdb"
	"github.com/elastic/cloud-defend/pkg/procfs"
)

type testFixture struct {
	events chan proto.Event
	svc    *svc
}

func (a *testFixture) start(t *testing.T) {
	require.Nil(t, a.svc.Start())
}

func (a *testFixture) stop(t *testing.T) {
	require.Nil(t, a.svc.Stop())
}

func (a *testFixture) addPod(t *testing.T, uid string, pod kubernetes.Pod) {
	ks := a.svc.ks.(*mockKubernetesService)
	if _, ok := ks.pods[uid]; ok {
		require.FailNow(t, "pod already exists", uid)
	} else {
		ks.pods[uid] = pod
	}
}

func (a *testFixture) writeEvent(evt proto.Event) {
	a.events <- evt
}

func (a *testFixture) getDocWithTimeout(t *testing.T, c chan es.Document) []byte {
	var entry es.Document
	select {
	case res := <-c:
		entry = res
	case <-time.After(5 * time.Second):
		require.Fail(t, "failed to get document after 5 seconds")
	}

	raw, err := entry.MarshalToECS()
	require.Nil(t, err)

	return raw
}

func (a *testFixture) getProcessDoc(t *testing.T) []byte {
	return a.getDocWithTimeout(t, a.svc.es.(*mockElasticSearchService).processLogs)
}

func (a *testFixture) getFileDoc(t *testing.T) []byte {
	return a.getDocWithTimeout(t, a.svc.es.(*mockElasticSearchService).fileLogs)
}

func (a *testFixture) getAlertDoc(t *testing.T) []byte {
	return a.getDocWithTimeout(t, a.svc.es.(*mockElasticSearchService).alerts)
}

func cGroupPathFromPod(pod kubernetes.Pod, containerID string) string {
	if _, err := pod.GetContainer(containerID); err != nil {
		panic("pod doesn't have container " + containerID)
	}

	return fmt.Sprintf("/kubepods/burstable/pod%s/%s", pod.UID, containerID)
}

// Kubernetes
type mockKubernetesService struct {
	pods map[string]kubernetes.Pod
}

func (k *mockKubernetesService) Start() error                      { return nil }
func (k *mockKubernetesService) Stop() error                       { return nil }
func (k *mockKubernetesService) GetKubeSystemNamespaceUID() string { return "123-456-789" }
func (k *mockKubernetesService) GetClusterVersion() string         { return "9.99" }

func (k *mockKubernetesService) GetPod(uid string) (kubernetes.Pod, error) {
	if pod, ok := k.pods[uid]; ok {
		return pod, nil
	}

	return kubernetes.Pod{}, kubernetes.ErrPodNotFound
}

func (k *mockKubernetesService) GetPods() []kubernetes.Pod {
	pods := make([]kubernetes.Pod, 0)
	for _, pod := range k.pods {
		pods = append(pods, pod)
	}

	return pods
}
func (k *mockKubernetesService) RegisterUpdateHandler(h kubernetes.KubernetesUpdateHandler) {}

// Elasticsearch

type mockElasticSearchService struct {
	processLogs chan es.Document
	fileLogs    chan es.Document
	alerts      chan es.Document
}

func (e *mockElasticSearchService) Started() bool                                     { return true }
func (e *mockElasticSearchService) Start() error                                      { return nil }
func (e *mockElasticSearchService) Stop() error                                       { return nil }
func (e *mockElasticSearchService) HandleConfigEvent(cfg config.Config) *config.Error { return nil }

func (e *mockElasticSearchService) WriteProcessLogs(doc es.Document) error {
	e.processLogs <- doc
	return nil
}

func (e *mockElasticSearchService) WriteFileLogs(doc es.Document) error {
	e.fileLogs <- doc
	return nil
}

func (e *mockElasticSearchService) WriteAlerts(doc es.Document) error {
	e.alerts <- doc
	return nil
}

func (e *mockElasticSearchService) WriteMetrics(doc es.Document) error {
	panic("metrics are not tested")
}

func (e *mockElasticSearchService) WriteHeartbeat(doc es.Document) error {
	panic("heartbeat is not tested")
}

func newMockES() *mockElasticSearchService {
	return &mockElasticSearchService{
		processLogs: make(chan es.Document, 1024),
		fileLogs:    make(chan es.Document, 1024),
		alerts:      make(chan es.Document, 1024),
	}
}

// Metrics
type mockMetricsService struct {
	eventsWritten chan struct{}
}

func (m *mockMetricsService) Start() error                                      { return nil }
func (m *mockMetricsService) Stop() error                                       { return nil }
func (m *mockMetricsService) HandleConfigEvent(cfg config.Config) *config.Error { return nil }
func (m *mockMetricsService) Upload(ctx context.Context) error                  { return nil }
func (m *mockMetricsService) IncrementMetric(typ metrics.MetricType) {
	if typ == metrics.SensorEvent {
		m.eventsWritten <- struct{}{}
	}
}
func (m *mockMetricsService) ReadAndResetMetric(metrics.MetricType) (int, error) { return 0, nil }

func newTestFixture(ctx context.Context) *testFixture {
	return newTestFixtureWithLogger(ctx, log.New(log.Options{Testing: true}))
}

func newTestFixtureWithLogger(ctx context.Context, logger log.Logger) *testFixture {
	events := make(chan proto.Event, 1024)
	reader := procfs.NewMockReader()
	es := newMockES()
	ks := &mockKubernetesService{
		pods: make(map[string]kubernetes.Pod),
	}

	return &testFixture{
		events: events,

		svc: &svc{
			ctx:               ctx,
			logger:            logger,
			ks:                ks,
			es:                es,
			mtrs:              &mockMetricsService{eventsWritten: make(chan struct{}, 1024)},
			cf:                cloud.NewMockFetcher(),
			db:                processdb.NewSimpleDB(reader, logger),
			selectedProcesses: make(map[uint32]bool),
			bf:                newProcessBurstFilter(time.Second, logger, es),
			si:                newSysInfo(logger),
			wq:                newWaitQueue(500*time.Millisecond, 10, events, ks, logger),
		},
	}
}
