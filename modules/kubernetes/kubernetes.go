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
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sdiscovery "k8s.io/client-go/discovery"
	"k8s.io/client-go/informers"
	k8s "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8srest "k8s.io/client-go/rest"
	k8scache "k8s.io/client-go/tools/cache"
	k8scmd "k8s.io/client-go/tools/clientcmd"

	"github.com/davecgh/go-spew/spew"
	"github.com/elastic/cloud-defend/modules/service"
	"github.com/elastic/cloud-defend/pkg/diagnostic"
	"github.com/elastic/cloud-defend/pkg/log"
)

var ErrPodNotFound error = errors.New("pod not found")

type KubernetesService interface {
	service.Interface
	GetPod(uid string) (Pod, error)
	GetPods() []Pod
	RegisterUpdateHandler(KubernetesUpdateHandler)

	GetKubeSystemNamespaceUID() string
	GetClusterVersion() string
}

type KubernetesUpdateHandler interface {
	HandleKubernetesUpdate(ServiceUpdate) error
}

type svc struct {
	sync.RWMutex
	ctx             context.Context
	logger          log.Logger
	dr              diagnostic.Registry
	client          k8s.Interface
	pods            map[string]Pod
	cmu             sync.RWMutex // configMaps mutex
	configMaps      map[string]*corev1.ConfigMap
	smu             sync.RWMutex // secrets mutex
	secrets         map[string]*corev1.Secret
	services        []KubernetesUpdateHandler
	discoveryClient k8sdiscovery.DiscoveryInterface

	kubeSystemNamespaceUID string
	clusterVersion         string
}

func NewService(ctx context.Context, logger log.Logger, dr diagnostic.Registry, configPath string, fakeMode bool) (KubernetesService, error) {
	var (
		cfg *k8srest.Config
		err error
	)

	s := &svc{
		ctx:        ctx,
		logger:     logger,
		dr:         dr,
		pods:       make(map[string]Pod),
		configMaps: make(map[string]*corev1.ConfigMap),
		secrets:    make(map[string]*corev1.Secret),
	}

	if configPath != "" {
		cfg, err = k8scmd.BuildConfigFromFlags("", configPath)
	} else {
		cfg, err = k8srest.InClusterConfig()
	}

	if err != nil {
		if fakeMode {
			logger.Warn("this is a build intended for local development, kubernetes service will run in fake mode")

			s.client = fake.NewSimpleClientset()
			s.discoveryClient = s.client.Discovery()
			return s, nil
		}
		return nil, err
	}

	client, err := k8s.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	s.client = client

	discoveryClient, err := k8sdiscovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("create discovery client: %v", err)
	}
	s.discoveryClient = discoveryClient

	if err := s.fetchKubeSystemNamespaceUID(); err != nil {
		if !fakeMode {
			return nil, fmt.Errorf("fetch kube-system ns uid: %v", err)
		}
		logger.Info("could not fetch kube-system namespace, ignoring since dev mode is on")
	}

	if err := s.fetchClusterVersion(); err != nil {
		if !fakeMode {
			return nil, fmt.Errorf("fetch cluster version: %v", err)
		}
		logger.Info("could not fetch cluster version, ignoring since dev mode is on")
	}

	return s, nil
}

func (s *svc) fetchKubeSystemNamespaceUID() error {
	n, err := s.client.CoreV1().Namespaces().Get(s.ctx, "kube-system", metav1.GetOptions{})
	if err != nil {
		return err
	}

	s.kubeSystemNamespaceUID = string(n.ObjectMeta.UID)
	return nil
}

func (s *svc) fetchClusterVersion() error {
	info, err := s.discoveryClient.ServerVersion()
	if err != nil {
		return err
	}
	s.clusterVersion = fmt.Sprintf("%s.%s", info.Major, info.Minor)
	return nil
}

func (s *svc) removePod(p Pod) {
	s.Lock()
	defer s.Unlock()
	delete(s.pods, p.UID)
}

func (s *svc) updatePod(p Pod) {
	s.Lock()
	defer s.Unlock()
	s.pods[p.UID] = p
}

func (s *svc) removeConfigMap(cm *corev1.ConfigMap) {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	delete(s.configMaps, cm.Name)
}

func (s *svc) updateConfigMap(cm *corev1.ConfigMap) {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	s.configMaps[cm.Name] = cm
}

func (s *svc) removeSecret(sc *corev1.Secret) {
	s.smu.Lock()
	defer s.smu.Unlock()
	delete(s.secrets, sc.Name)
}

func (s *svc) updateSecret(sc *corev1.Secret) {
	s.smu.Lock()
	defer s.smu.Unlock()
	s.secrets[sc.Name] = sc
}

func (s *svc) GetKubeSystemNamespaceUID() string {
	return s.kubeSystemNamespaceUID
}

func (s *svc) GetClusterVersion() string {
	return s.clusterVersion
}

func (s *svc) GetPod(uid string) (Pod, error) {
	s.RLock()
	defer s.RUnlock()

	if pod, ok := s.pods[uid]; ok {
		return pod, nil
	}
	return Pod{}, ErrPodNotFound
}

func (s *svc) GetPods() []Pod {
	s.RLock()
	defer s.RUnlock()

	pods := make([]Pod, 0)
	for _, pod := range s.pods {
		pods = append(pods, pod)
	}

	return pods
}

func (s *svc) Start() error {
	s.logger.Infof("starting kubernetes service")

	factory := informers.NewSharedInformerFactory(s.client, 0)
	podsInformer := s.registerPodsInformer(factory)
	configMapsInformer := s.registerConfigMapsInformer(factory)

	_, err := s.client.CoreV1().Secrets("").List(s.ctx, metav1.ListOptions{})
	canListSecrets := err == nil

	var secretsInformer k8scache.SharedIndexInformer
	if canListSecrets {
		secretsInformer = s.registerSecretsInformer(factory)
	} else {
		s.logger.Debugf("cannot create secrets informer")
	}

	factory.Start(s.ctx.Done())

	k8scache.WaitForCacheSync(s.ctx.Done(), podsInformer.HasSynced)
	k8scache.WaitForCacheSync(s.ctx.Done(), configMapsInformer.HasSynced)

	if canListSecrets {
		k8scache.WaitForCacheSync(s.ctx.Done(), secretsInformer.HasSynced)
	}

	go s.registerKubernetesDiagnostics()

	return nil
}

func (s *svc) registerPodsInformer(f informers.SharedInformerFactory) k8scache.SharedIndexInformer {
	informer := f.Core().V1().Pods().Informer()
	_, err := informer.AddEventHandler(
		&k8scache.ResourceEventHandlerFuncs{
			AddFunc: func(obj any) {
				corev1Pod, ok := obj.(*corev1.Pod)
				if !ok {
					s.logger.Warnf("informer add: invalid pod")
					return
				}

				pod, err := s.translatePod(corev1Pod)
				if err != nil {
					s.logger.Errorf("pod could not be translated: %v", corev1Pod)
					return
				}

				s.logger.Infof("Broadcasting PodActionAdd for pod %s", pod.UID)
				s.updatePod(pod)
				s.broadcast(ServiceUpdate{PodActionAdd, pod, Pod{}})
			},
			UpdateFunc: func(oldObj, obj any) {
				corev1Pod, ok := obj.(*corev1.Pod)
				if !ok {
					s.logger.Warnf("informer update: invalid pod")
					return
				}

				oldCorev1Pod, ok := oldObj.(*corev1.Pod)
				if !ok {
					s.logger.Warnf("informer update: invalid pod")
					return
				}

				pod, err := s.translatePod(corev1Pod)
				if err != nil {
					s.logger.Errorf("pod could not be translated: %v", corev1Pod)
					return
				}

				// We could do s.translatePod(oldCorev1Pod) and it should have
				// exactly the same result, but as a defensive programming
				// measure, use the one from the cache so we know it's exactly
				// the same data as what was sent in the PodActionAdd
				oldPod, err := s.GetPod(uuidDelimiters.ReplaceAllString(string(oldCorev1Pod.ObjectMeta.UID), ""))
				if err != nil {
					s.logger.Errorf("could not find old pod: %v", corev1Pod)
					return
				}

				s.logger.Infof("Broadcasting PodActionUpdate for pod %s", pod.UID)
				s.updatePod(pod)
				s.broadcast(ServiceUpdate{PodActionUpdate, pod, oldPod})
			},
			DeleteFunc: func(obj any) {
				corev1Pod, ok := obj.(*corev1.Pod)
				if !ok {
					s.logger.Warnf("informer delete: invalid pod")
					return
				}

				pod, err := s.translatePod(corev1Pod)
				if err != nil {
					s.logger.Errorf("pod could not be translated: %v", corev1Pod)
					return
				}

				s.logger.Infof("Broadcasting PodActionDelete for pod %s", pod.UID)
				s.broadcast(ServiceUpdate{PodActionDelete, pod, Pod{}})
				s.removePod(pod)
			},
		},
	)
	if err != nil {
		s.logger.Errorf("adding event handler to pods informer %s", err)
	}
	return informer
}

func (s *svc) registerConfigMapsInformer(f informers.SharedInformerFactory) k8scache.SharedIndexInformer {
	informer := f.Core().V1().ConfigMaps().Informer()
	_, err := informer.AddEventHandler(
		&k8scache.ResourceEventHandlerFuncs{
			AddFunc: func(obj any) {
				corev1ConfigMap, ok := obj.(*corev1.ConfigMap)
				if !ok {
					s.logger.Warnf("informer add: invalid configMap")
					return
				}
				s.updateConfigMap(corev1ConfigMap)
			},
			UpdateFunc: func(oldObj, obj any) {
				corev1ConfigMap, ok := obj.(*corev1.ConfigMap)
				if !ok {
					s.logger.Warnf("informer update: invalid configMap")
					return
				}
				s.updateConfigMap(corev1ConfigMap)
			},
			DeleteFunc: func(obj any) {
				corev1ConfigMap, ok := obj.(*corev1.ConfigMap)
				if !ok {
					s.logger.Warnf("informer delete: invalid configMap")
					return
				}
				s.removeConfigMap(corev1ConfigMap)
			},
		},
	)
	if err != nil {
		s.logger.Errorf("adding event handler to configmap informer %s", err)
	}
	return informer
}

func (s *svc) registerSecretsInformer(f informers.SharedInformerFactory) k8scache.SharedIndexInformer {
	informer := f.Core().V1().Secrets().Informer()

	_, err := informer.AddEventHandler(
		&k8scache.ResourceEventHandlerFuncs{
			AddFunc: func(obj any) {
				corev1Secret, ok := obj.(*corev1.Secret)
				if !ok {
					s.logger.Warnf("informer add: invalid secret")
					return
				}
				s.updateSecret(corev1Secret)
			},
			UpdateFunc: func(oldObj, obj any) {
				corev1Secret, ok := obj.(*corev1.Secret)
				if !ok {
					s.logger.Warnf("informer update: invalid secret")
					return
				}
				s.updateSecret(corev1Secret)
			},
			DeleteFunc: func(obj any) {
				corev1Secret, ok := obj.(*corev1.Secret)
				if !ok {
					s.logger.Warnf("informer delete: invalid secret")
					return
				}
				s.removeSecret(corev1Secret)
			},
		},
	)
	if err != nil {
		s.logger.Errorf("adding event handler to secrets informer %s", err)
	}
	return informer
}

func (s *svc) registerKubernetesDiagnostics() {
	registerKubernetesDiagnostic := func(
		dr diagnostic.Registry,
		k diagnostic.Kind,
		res any,
		err error,
	) {
		if err != nil {
			dr.Register(k, fmt.Sprintf("could not list resources: %v", err))
			return
		}
		b, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			dr.Register(k, fmt.Sprintf("could not json marshal resources: %v", err))
			return
		}
		dr.Register(k, string(b))
	}

	select {
	case <-s.ctx.Done():
		return
	case <-time.After(time.Minute):
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)

		pods, err := s.client.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
		registerKubernetesDiagnostic(s.dr, diagnostic.KindKubernetesPods, pods, err)
		nodes, err := s.client.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
		registerKubernetesDiagnostic(s.dr, diagnostic.KindKubernetesNodes, nodes, err)
		events, err := s.client.CoreV1().Events("").List(ctx, metav1.ListOptions{})
		registerKubernetesDiagnostic(s.dr, diagnostic.KindKubernetesEvents, events, err)
		cms, err := s.client.CoreV1().ConfigMaps("").List(ctx, metav1.ListOptions{})
		registerKubernetesDiagnostic(s.dr, diagnostic.KindKubernetesConfigMaps, cms, err)

		s.dr.Register(diagnostic.KindKubernetesServicePods, spew.Sdump(s.pods))

		cancel()
	}
}

func (s *svc) Stop() error {
	return nil
}

func (s *svc) RegisterUpdateHandler(h KubernetesUpdateHandler) {
	s.Lock()
	defer s.Unlock()

	s.services = append(s.services, h)

	for _, p := range s.pods {
		if err := h.HandleKubernetesUpdate(ServiceUpdate{PodActionExists, p, Pod{}}); err != nil {
			s.logger.DPanicf("error applying kubernetes update: %v", err)
		}
	}
}

func (s *svc) broadcast(u ServiceUpdate) {
	s.RLock()
	defer s.RUnlock()

	for _, sv := range s.services {
		if err := sv.HandleKubernetesUpdate(u); err != nil {
			s.logger.DPanicf("error applying kubernetes update: %v", err)
		}
	}
}
