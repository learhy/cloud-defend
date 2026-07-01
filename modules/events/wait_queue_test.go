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
	"sync"
	"testing"
	"time"

	k8s "github.com/elastic/cloud-defend/modules/kubernetes"
	"github.com/elastic/cloud-defend/modules/sensor/proto"
	"github.com/elastic/cloud-defend/pkg/log"
	"github.com/stretchr/testify/require"
)

var (
	wqTestPod = k8s.Pod{
		UID: "cafe1234",
		Spec: k8s.PodSpec{
			Name:      "my-pod",
			NodeName:  "my-node-aws",
			Namespace: "not-default",
			Containers: map[string]k8s.Container{
				containerName: {
					Name:           containerName,
					ImageNameLong:  "docker.io/nginx",
					ImageNameShort: "nginx",
				},
			},
		},

		Status: k8s.PodStatus{
			ContainerStatuses: map[string]k8s.ContainerStatus{
				containerName: {
					ID:   containerID,
					Name: containerName,
				},
			},
		},
	}

	wqTestEvent = proto.Event{
		Meta: proto.Meta{
			Type:        proto.ProcessExec,
			TimestampNs: 2,
			HookPoint:   proto.TracepointSchedProcessExec,
			Log:         true,
			Alert:       false,
			Block:       false,
		},
		Body: proto.ProcessExecEvent{
			Pids: proto.PidInfo{
				StartTimeNs: 1,
				Tid:         pid,
				Tgid:        pid,
				Ppid:        1,
				Pgid:        pid,
				Sid:         pid,
			},
			Cwd:              cwd,
			Argv:             argv,
			Filename:         executable,
			PidsSsCgroupPath: cGroupPathFromPod(pod, containerID),
		},
	}
)

// Kubernetes
type mockLockableK8sService struct {
	sync.Mutex
	pods map[string]k8s.Pod
}

func (k *mockLockableK8sService) Start() error                                        { return nil }
func (k *mockLockableK8sService) Stop() error                                         { return nil }
func (k *mockLockableK8sService) GetKubeSystemNamespaceUID() string                   { return "123-456-789" }
func (k *mockLockableK8sService) GetClusterVersion() string                           { return "9.99" }
func (k *mockLockableK8sService) RegisterUpdateHandler(h k8s.KubernetesUpdateHandler) {}
func (k *mockLockableK8sService) GetPod(uid string) (k8s.Pod, error) {
	k.Lock()
	defer k.Unlock()

	if pod, ok := k.pods[uid]; ok {
		return pod, nil
	}

	return k8s.Pod{}, k8s.ErrPodNotFound
}

func (k *mockLockableK8sService) GetPods() []k8s.Pod {
	k.Lock()
	defer k.Unlock()

	pods := make([]k8s.Pod, 0)
	for _, pod := range k.pods {
		pods = append(pods, pod)
	}

	return pods
}

func (k *mockLockableK8sService) addPod(uid string, pod k8s.Pod) {
	k.Lock()
	defer k.Unlock()

	k.pods[uid] = pod
}

func TestWaitQueuePodPresent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ks := &mockLockableK8sService{
		pods: make(map[string]k8s.Pod),
	}
	ks.addPod(wqTestPod.UID, wqTestPod)

	sensorChan := make(chan proto.Event, 100)
	wq := newWaitQueue(time.Second, 120, sensorChan, ks, log.New(log.Options{Testing: true}))
	go wq.Run(ctx)

	sensorChan <- wqTestEvent

	select {
	case received := <-wq.C():
		require.Equal(t, received, wqTestEvent)
	case <-time.After(5 * time.Second):
		require.Fail(t, "timed out waiting for wait queue to output event")
	}
}

func TestWaitQueuePodNotPresentThenPresent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ks := &mockLockableK8sService{
		pods: make(map[string]k8s.Pod),
	}

	sensorChan := make(chan proto.Event, 100)
	wq := newWaitQueue(50*time.Millisecond, 120, sensorChan, ks, log.New(log.Options{Testing: true}))
	go wq.Run(ctx)

	sensorChan <- wqTestEvent

	// No pod is present, it should not be output
	select {
	case <-wq.C():
		require.Fail(t, "expected wait queue to output nothing")
	case <-time.After(500 * time.Millisecond):
		break
	}

	ks.addPod(wqTestPod.UID, wqTestPod)

	// Pod is now present, it should be output
	select {
	case received := <-wq.C():
		require.Equal(t, received, wqTestEvent)
	case <-time.After(5 * time.Second):
		require.Fail(t, "timed out waiting for wait queue to output event")
	}
}

func TestWaitQueueOutputsEventEventually(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ks := &mockLockableK8sService{
		pods: make(map[string]k8s.Pod),
	}

	sensorChan := make(chan proto.Event, 100)
	wq := newWaitQueue(100*time.Millisecond, 10, sensorChan, ks, log.New(log.Options{Testing: true}))
	go wq.Run(ctx)

	sensorChan <- wqTestEvent

	// No pod is present, the wait queue should give up and output the event
	// after 10 * 100ms = 1 second
	select {
	case received := <-wq.C():
		require.Equal(t, received, wqTestEvent)
	case <-time.After(5 * time.Second):
		require.Fail(t, "timed out waiting for wait queue to output event")
	}
}
