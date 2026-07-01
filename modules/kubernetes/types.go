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
	"fmt"
	"regexp"
	"strings"

	dockerref "github.com/distribution/distribution/reference"
	corev1 "k8s.io/api/core/v1"
)

type Controller struct {
	Name string `yaml:"name"`
	Kind string `yaml:"kind"`
}

type Pod struct {
	UID         string            `yaml:"uid"`
	Labels      map[string]string `yaml:"labels"`
	Annotations map[string]string `yaml:"annotations"`
	Owner       Controller        `yaml:"owner"`

	Spec   PodSpec   `yaml:"spec"`
	Status PodStatus `yaml:"status"`
}

type PodSpec struct {
	Name      string `yaml:"name"`
	Namespace string `yaml:"namespace"`
	NodeName  string `yaml:"node_name"`

	// Keyed by name
	Containers map[string]Container `yaml:"containers"`
}

type PodStatus struct {
	HostIP string   `yaml:"host_ip"`
	PodIPs []string `yaml:"pod_ips"`

	// Keyed by name
	ContainerStatuses map[string]ContainerStatus `yaml:"container_statuses"`
}

type SecurityContext struct {
	Privileged bool `yaml:"privileged"`
}

type Container struct {
	Name            string          `yaml:"name"`
	SecurityContext SecurityContext `yaml:"security_context"`

	// The "full" image name, with domain and full path e.g.
	// docker.io/library/nginx
	ImageNameLong string `yaml:"image_name_long"`

	// Only the final component in the path component of ImageNameLong e.g. if
	// ImageNameLong is "docker.io/library/nginx" this is "nginx"
	ImageNameShort string `yaml:"image_name_short"`

	ImageTag     string        `yaml:"image_tag"`
	VolumeMounts []VolumeMount `yaml:"volume_mounts"`
}

type ContainerStatus struct {
	Name      string `yaml:"name"`
	ID        string `yaml:"id"`
	ImageHash string `yaml:"image_hash"`
}

type VolumeMount struct {
	Name      string `yaml:"name"`
	ReadOnly  bool   `yaml:"read_only"`
	MountPath string `yaml:"mount_path"`
}

type PodAction string

const (
	// New pod has been added.
	PodActionAdd PodAction = "add"

	// Existing pod has been updated.
	PodActionUpdate PodAction = "update"

	// Existing pod has been deleted.
	PodActionDelete PodAction = "delete"

	// A pod already existed (e.g. upon startup).
	// This is not an informer-generated action.
	PodActionExists PodAction = "exists"
)

// ResourceType represent a Kubernetes Object type.
//
// github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/api-conventions.md#types-kinds
type ResourceType string

const (
	// Container has pod scope
	ResourceTypePod ResourceType = "Pod"

	// Container has node scope: ie a debug container
	ResourceTypeNode ResourceType = "Node"
)

type ServiceUpdate struct {
	Action PodAction

	Pod    Pod
	OldPod Pod // Populated if relevant (PodActionUpdate)
}

func (c Container) VolumeMountPaths() (mountPaths []string) {
	for _, v := range c.VolumeMounts {
		mountPaths = append(mountPaths, v.MountPath)
	}
	return
}

func (p Pod) LabelStrings() (labels []string) {
	for k, v := range p.Labels {
		labels = append(labels, k+":"+v)
	}
	return
}

func (p Pod) AnnotationStrings() (annotations []string) {
	for k, v := range p.Annotations {
		annotations = append(annotations, k+":"+v)
	}
	return
}

func (p Pod) GetContainer(ID string) (Container, error) {
	for _, cs := range p.Status.ContainerStatuses {
		if cs.ID == ID {
			return p.Spec.Containers[cs.Name], nil
		}
	}

	return Container{}, fmt.Errorf("can't find container %v", ID)
}

var reContainerStatusID = regexp.MustCompile(`(?s)(?:.*)\:\/\/(.*)`)

func parseContainerID(containerID string) (string, error) {
	// Container's ID in the format '<type>://<container_id>'.
	cs := reContainerStatusID.FindStringSubmatch(containerID)
	if len(cs) != 2 {
		return "", fmt.Errorf("parse container ID: %s", containerID)
	}

	return cs[1], nil
}

var shortNameRegex = regexp.MustCompile(`.*/([^/]+)`)

func shortImageName(named dockerref.Named) string {
	s := shortNameRegex.FindStringSubmatch(named.Name())
	if len(s) != 2 {
		return ""
	}

	return s[1]
}

func (s *svc) isImmutableConfigMap(name string, kp *corev1.Pod, kc *corev1.Container, vm corev1.VolumeMount) bool {
	s.cmu.RLock()
	defer s.cmu.RUnlock()

	cm, ok := s.configMaps[name]
	if !ok {
		s.logger.Errorf("[%s-%s] volume mounts: skipping %s: missing associated configMap %s", kp.Name, kc.Name, vm.Name, name)
		return true
	}
	if cm.Immutable != nil && *cm.Immutable {
		s.logger.Infof("[%s-%s] volume mounts: skipping %s(%s): immutable configMap", kp.Name, kc.Name, vm.Name, cm.Name)
		return true
	}

	return false
}

func (s *svc) isImmutableSecret(name string, kp *corev1.Pod, kc *corev1.Container, vm corev1.VolumeMount) bool {
	s.cmu.RLock()
	defer s.cmu.RUnlock()

	sc, ok := s.secrets[name]
	if !ok {
		s.logger.Errorf("[%s-%s] volume mounts: skipping %s: missing associated secret %s", kp.Name, kc.Name, vm.Name, name)
		return true
	}
	if sc.Immutable != nil && *sc.Immutable {
		s.logger.Infof("[%s-%s] volume mounts: skipping %s(%s): immutable secret", kp.Name, kc.Name, vm.Name, sc.Name)
		return true
	}

	return false
}

func (s *svc) translateContainer(kp *corev1.Pod, kc *corev1.Container) (Container, error) {
	c := Container{}
	c.Name = kc.Name

	if kc.SecurityContext != nil && kc.SecurityContext.Privileged != nil {
		c.SecurityContext.Privileged = *kc.SecurityContext.Privileged
	}

	ref, err := dockerref.ParseNormalizedNamed(kc.Image)
	if err != nil {
		return Container{}, fmt.Errorf("parse container dockerref: %s", kc.Image)
	}
	switch v := ref.(type) {
	case dockerref.NamedTagged:
		c.ImageNameLong = v.Name()
		c.ImageNameShort = shortImageName(v)
		c.ImageTag = v.Tag()
	case dockerref.Named:
		c.ImageNameLong = v.Name()
		c.ImageNameShort = shortImageName(v)
		c.ImageTag = "latest"
	default:
		return Container{}, fmt.Errorf("docker ref of unknown format %s", kc.Image)
	}

	specVolumes := make(map[string]corev1.Volume)
	for _, v := range kp.Spec.Volumes {
		specVolumes[v.Name] = v
	}

	for _, vm := range kc.VolumeMounts {
		specVolume, ok := specVolumes[vm.Name]
		if !ok {
			s.logger.Errorf("[%s-%s] volume mounts: skipping %s: volume missing in pod spec", kp.Name, kc.Name, vm.Name)
			continue
		}

		if specVolume.ConfigMap != nil && s.isImmutableConfigMap(specVolume.ConfigMap.Name, kp, kc, vm) {
			continue
		}

		if specVolume.Secret != nil && s.isImmutableSecret(specVolume.Secret.SecretName, kp, kc, vm) {
			continue
		}

		c.VolumeMounts = append(c.VolumeMounts, VolumeMount{
			Name:      vm.Name,
			ReadOnly:  vm.ReadOnly,
			MountPath: vm.MountPath,
		})
	}

	return c, nil
}

var uuidDelimiters = regexp.MustCompile(`[-_]`)

func (s *svc) translatePod(kp *corev1.Pod) (Pod, error) {
	p := Pod{}

	p.UID = uuidDelimiters.ReplaceAllString(string(kp.ObjectMeta.UID), "")
	for _, ownerRef := range kp.OwnerReferences {
		if ownerRef.Controller != nil && *ownerRef.Controller && ownerRef.Kind == "Node" {
			configHash, ok := kp.Annotations["kubernetes.io/config.hash"]
			if ok {
				s.logger.Debugf("%s is a StaticPod, using the kubernetes.io/config.hash annotation instead of UID", kp.Name)
				p.UID = configHash
			}
		}
	}

	p.Spec.Name = kp.ObjectMeta.Name
	p.Spec.Namespace = kp.Namespace
	p.Spec.NodeName = kp.Spec.NodeName

	p.Spec.Containers = make(map[string]Container)
	for _, c := range kp.Spec.Containers {
		ctr, err := s.translateContainer(kp, &c)
		if err != nil {
			return Pod{}, fmt.Errorf("construct container object: %v", err)
		}

		p.Spec.Containers[c.Name] = ctr
	}

	p.Labels = make(map[string]string)
	for k, v := range kp.Labels {
		p.Labels[k] = v
	}

	p.Status.HostIP = kp.Status.HostIP
	for _, pIP := range kp.Status.PodIPs {
		p.Status.PodIPs = append(p.Status.PodIPs, pIP.IP)
	}

	p.Status.ContainerStatuses = make(map[string]ContainerStatus)
	for _, cs := range kp.Status.ContainerStatuses {
		if cs.ContainerID == "" {
			continue
		}

		id, err := parseContainerID(cs.ContainerID)
		if err != nil {
			return Pod{}, fmt.Errorf("parse container ID %s: %v", id, err)
		}

		var imageHash string
		// ImageID is a string of this format:
		// registry/image@algo:hash
		imageIDparts := strings.Split(cs.ImageID, "@")
		switch len(imageIDparts) {
		case 0, 1:
		case 2:
			imageHash = imageIDparts[1]
		default:
			s.logger.Warnf("unexpected ImageID: %s", cs.ImageID)
		}

		p.Status.ContainerStatuses[cs.Name] = ContainerStatus{
			Name:      cs.Name,
			ID:        id,
			ImageHash: imageHash,
		}
	}

	for _, ownerRef := range kp.OwnerReferences {
		if ownerRef.Controller != nil && *ownerRef.Controller {
			p.Owner = Controller{
				Name: ownerRef.Name,
				Kind: ownerRef.Kind,
			}
			break
		}
	}

	return p, nil
}
