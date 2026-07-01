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
	"os"
	"os/signal"
	"syscall"

	"gopkg.in/yaml.v3"
	corev1 "k8s.io/api/core/v1"
	k8s "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	k8sMod "github.com/elastic/cloud-defend/modules/kubernetes"
	"github.com/elastic/cloud-defend/pkg/log"
)

const (
	fakeClusterID      = "f3dae3e4f9a34b65878e64d25801abcfdc118c2537a44a0b8c0eeb10af38524b"
	fakeClusterVersion = "v99"
)

type FakeKubernetesService interface {
	k8sMod.KubernetesService
	LoadFakeResources(f string) error
	ListenReloadSIGUSR1(errs chan error)
}

type fakeSvc struct {
	ctx                    context.Context
	logger                 log.Logger
	client                 k8s.Interface
	services               []k8sMod.KubernetesUpdateHandler
	pods                   map[string]k8sMod.Pod
	configMaps             map[string]*corev1.ConfigMap
	secrets                map[string]*corev1.Secret
	kubeSystemNamespaceUID string
	clusterVersion         string
	fakeResourcesPath      string
}

func NewFakeKubernetes(ctx context.Context, logger log.Logger, fakeResourcesPath string) (FakeKubernetesService, error) {
	return &fakeSvc{
		ctx:                    ctx,
		logger:                 logger,
		pods:                   make(map[string]k8sMod.Pod),
		configMaps:             make(map[string]*corev1.ConfigMap),
		secrets:                make(map[string]*corev1.Secret),
		client:                 fake.NewSimpleClientset(),
		kubeSystemNamespaceUID: fakeClusterID,
		clusterVersion:         fakeClusterVersion,
		fakeResourcesPath:      fakeResourcesPath,
	}, nil
}

type FakeResources struct {
	FakeResources struct {
		Pods []k8sMod.Pod `yaml:"pods"`
	} `yaml:"fake_resources"`
}

func (s *fakeSvc) ListenReloadSIGUSR1(errs chan error) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGUSR1)

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ch:
			err := s.LoadFakeResources(s.fakeResourcesPath)
			if err != nil {
				errs <- err
			}

			// WARNING: This log cannot be changed as the MKT relies upon it to
			// determine when new K8s resources have been applied
			s.logger.Info("applied fake k8s resources")
		}
	}
}

func (s *fakeSvc) LoadFakeResources(f string) error {
	data, err := os.ReadFile(f)
	if err != nil {
		return err
	}

	var r FakeResources
	err = yaml.Unmarshal(data, &r)
	if err != nil {
		return err
	}

	s.removeAllPods()
	for _, pod := range r.FakeResources.Pods {
		s.addPod(pod)
	}

	return nil
}

func (s *fakeSvc) removeAllPods() {
	for _, p := range s.pods {
		s.broadcast(k8sMod.ServiceUpdate{
			Action: k8sMod.PodActionDelete,
			Pod:    p,
			OldPod: k8sMod.Pod{},
		})
		delete(s.pods, p.UID)
	}
}

func (s *fakeSvc) addPod(p k8sMod.Pod) {
	s.pods[p.UID] = p
	s.broadcast(k8sMod.ServiceUpdate{
		Action: k8sMod.PodActionAdd,
		Pod:    p,
		OldPod: k8sMod.Pod{},
	})
}

func (s *fakeSvc) GetKubeSystemNamespaceUID() string {
	return s.kubeSystemNamespaceUID
}

func (s *fakeSvc) GetClusterVersion() string {
	return s.clusterVersion
}

func (s *fakeSvc) GetPod(uid string) (k8sMod.Pod, error) {
	if pod, ok := s.pods[uid]; ok {
		return pod, nil
	}
	return k8sMod.Pod{}, k8sMod.ErrPodNotFound
}

func (s *fakeSvc) GetPods() []k8sMod.Pod {
	pods := make([]k8sMod.Pod, 0)
	for _, pod := range s.pods {
		pods = append(pods, pod)
	}
	return pods
}

func (s *fakeSvc) Start() error {
	s.logger.Infof("starting fake kubernetes service")
	return nil
}

func (s *fakeSvc) Stop() error {
	return nil
}

func (s *fakeSvc) RegisterUpdateHandler(h k8sMod.KubernetesUpdateHandler) {
	s.services = append(s.services, h)
}

func (s *fakeSvc) broadcast(u k8sMod.ServiceUpdate) {
	for _, sv := range s.services {
		if err := sv.HandleKubernetesUpdate(u); err != nil {
			s.logger.DPanicf("could not apply k8s update: %v", err)
		}
	}
}
