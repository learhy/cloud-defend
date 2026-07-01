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

package kubernetes

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/elastic/cloud-defend/pkg/log"
)

var fakeClientset = fake.NewSimpleClientset(
	&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "existing-pod-1",
			UID:       types.UID("1"),
			Namespace: "default",
		},
	},
	&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "existing-pod-2",
			UID:       types.UID("2"),
			Namespace: "default",
		},
	},
)

type mockKubernetesUpdateHandler struct {
	updates chan ServiceUpdate
}

func (m *mockKubernetesUpdateHandler) HandleKubernetesUpdate(u ServiceUpdate) error {
	m.updates <- u
	return nil
}

func newMockKubernetesUpdateHandler() *mockKubernetesUpdateHandler {
	return &mockKubernetesUpdateHandler{
		updates: make(chan ServiceUpdate, 32),
	}
}

func newMockKubernetesServicer() KubernetesService {
	return &svc{
		logger: log.New(log.Options{Testing: true}),
		ctx:    context.Background(),
		pods:   make(map[string]Pod),
		client: fakeClientset,
	}
}

func TestService(t *testing.T) {
	mock := newMockKubernetesServicer()

	// Start the informer.
	if err := mock.Start(); err != nil {
		t.Fatal(err)
	}

	// Expect the two existing pods.
	pods := mock.GetPods()
	assert.Equal(t, 2, len(pods))

	// Create event handler
	uh := newMockKubernetesUpdateHandler()

	// Subscribe a client.
	mock.RegisterUpdateHandler(uh)

	// Assert client gets "pod exists" updates.
	first := <-uh.updates
	assert.Equal(t, PodActionExists, first.Action)
	second := <-uh.updates
	assert.Equal(t, PodActionExists, second.Action)

	// Create a new pod.
	_, _ = fakeClientset.CoreV1().Pods("default").Create(
		context.TODO(),
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				UID:       types.UID("3"),
				Name:      "pod-name-1",
				Namespace: "default",
			},
		},
		metav1.CreateOptions{},
	)

	// Assert client gets "pod add" updates.
	third := <-uh.updates
	assert.Equal(t, "pod-name-1", third.Pod.Spec.Name)
	assert.Equal(t, PodActionAdd, third.Action)

	// Assert pod gets registered.
	pods = mock.GetPods()
	assert.Equal(t, 3, len(pods))
}
