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
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/elastic/cloud-defend/modules/es"
	k8s "github.com/elastic/cloud-defend/modules/kubernetes"
	"github.com/elastic/cloud-defend/modules/sensor/proto"
	"github.com/elastic/cloud-defend/pkg/ecs"
	"github.com/google/uuid"
)

func (s *svc) newProcessDocumentWithCommonFields() *es.ProcessDocument {
	doc := &es.ProcessDocument{}
	doc.CommonFields = s.getCommonFieldsECS()
	doc.Event.ID = uuid.New().String()

	return doc
}

func (s *svc) newFileDocumentWithCommonFields() *es.FileDocument {
	doc := &es.FileDocument{}
	doc.CommonFields = s.getCommonFieldsECS()
	doc.Event.ID = uuid.New().String()

	return doc
}

func (s *svc) getCommonFieldsECS() es.CommonFields {
	ts := time.Now()
	fi := s.si.fxd()

	md := es.CommonFields{
		Base: ecs.Base{
			Timestamp: &ts,
		},
		Agent: ecs.Agent{
			ID:      s.agentInfo.ID,
			Version: s.agentInfo.Version,
		},
		Host: ecs.Host{
			ID:           fi.uniqueID,
			Hostname:     fi.fqdn,
			Name:         fi.hostname,
			IP:           s.si.netAddrs(),
			MAC:          s.si.macs(),
			Architecture: fi.arch,
			PIDNsIno:     fi.pidNsInode,
		},
	}

	md.Host.Boot.ID = fi.bootID
	md.Host.Os.Family = fi.osFamily
	md.Host.Os.Full = fi.osFull
	md.Host.Os.Kernel = fi.kernelVersion
	md.Host.Os.Type = fi.osType
	md.Host.Os.Name = fi.osName
	md.Host.Os.Platform = fi.osPlatform
	md.Host.Os.Version = fi.osVersion

	return md
}

var cgroupRegex = regexp.MustCompile(`(/kubepods(?:.slice)?)?/(?:kubepods-)?(?:burstable|besteffort|guaranteed)?(?:.slice)?(?:/)?(?:kubepods-)?(?:burstable-|besteffort-|guaranteed-)?pod([a-f0-9-_]*)(?:.slice)?/(?:cri-containerd-)?([a-f0-9]*)(?:.scope)?`)

var uuidDelimiters = regexp.MustCompile("[_-]")

func inK8sContainer(cgPath string) bool {
	return cgroupRegex.MatchString(cgPath)
}

func splitCgroupPath(cgroupPath string) (string, string, error) {
	matches := cgroupRegex.FindStringSubmatch(cgroupPath)
	if len(matches) != 4 {
		return "", "", fmt.Errorf("could not regex split path %s", cgroupPath)
	}

	// strip all uuid delimiters to keep format consistent
	// cgroups can sometimes have uuid with _ or - or no delimiters
	matches[2] = uuidDelimiters.ReplaceAllString(matches[2], "")
	return matches[2], matches[3], nil
}

func (s *svc) getPodAndContainerID(pid uint32) (string, string, error) {
	cgroupPath, err := s.db.GetCgroupPath(pid)
	if err != nil {
		s.logger.Errorf("could not get cgroup path for pid %d: %v", pid, err)
		return "", "", err
	}

	return splitCgroupPath(cgroupPath)
}

func (s *svc) podAndContainerFromPid(pid uint32) (k8s.Pod, k8s.Container, error) {
	podID, containerID, err := s.getPodAndContainerID(pid)
	if err != nil {
		s.logger.Errorf("could not get pod/container id for pid %d: %v", pid, err)
		return k8s.Pod{}, k8s.Container{}, err
	}

	pod, err := s.ks.GetPod(podID)
	if err != nil {
		s.logger.Errorf("could not find pod with id %s: %v", podID, err)
		return k8s.Pod{}, k8s.Container{}, err
	}

	container, err := pod.GetContainer(containerID)
	if err != nil {
		s.logger.Errorf("could not find container with id %s: %v", containerID, err)
		return k8s.Pod{}, k8s.Container{}, err
	}

	return pod, container, nil
}

func (s *svc) getProcessECS(pid uint32) ecs.Process {
	process, err := s.db.GetProcess(pid)
	if err != nil {
		s.logger.Errorf("failed to get process (%d) from DB: %v", pid, err)
		return ecs.Process{}
	}

	return process
}

func (s *svc) getFileECS(fileName string) ecs.File {
	if fileName == "" {
		s.logger.Errorf("failed to get ECS File object, filePath is empty")
		return ecs.File{}
	}

	return ecs.File{
		Name:      filepath.Base(fileName),
		Path:      fileName,
		Extension: strings.TrimPrefix(filepath.Ext(fileName), "."),
	}
}

func (s *svc) formulateEventMessage(category string, eventType string) string {
	state := "detected"

	if eventType == "denied" {
		state = "blocked"
	}

	switch category {
	case "file":
		return fmt.Sprintf("Container filesystem modification %s", state)
	case "process":
		return fmt.Sprintf("Container process execution %s", state)
	default:
		return "Container workload protection"
	}
}

func (s *svc) actionFromHookPoint(hp proto.HookPoint) string {
	// event.action is determined by the originating hookpoint. These values
	// should be analgous to the ones endpoint sends up
	switch hp {
	case proto.TracepointSchedProcessFork, proto.LsmTaskAlloc:
		return "fork"
	case proto.TracepointSchedProcessExec, proto.LsmBprmCheckSecurity:
		return "exec"
	case proto.TracepointSyscallsSysExitSetsid:
		return "session_id_change"
	case proto.KprobeTaskstatsExit:
		return "end"
	case proto.LsmPathChmod:
		return "modification"
	case proto.LsmPathMknod:
		return "creation"
	case proto.LsmFileOpen:
		return "open"
	case proto.LsmPathTruncate:
		return "modification"
	case proto.LsmPathRename:
		return "rename"
	case proto.LsmPathLink:
		return "link"
	case proto.LsmPathUnlink:
		return "deletion"
	}

	s.logger.DPanic("get action: unknown hook point %d", hp)
	return "unknown"
}

func (s *svc) getContainerECS(pid uint32) ecs.Container {
	pod, container, err := s.podAndContainerFromPid(pid)
	if err != nil {
		s.logger.Errorf("could not get container info for pid %d", pid)
		return ecs.Container{}
	}

	doc := ecs.Container{}
	doc.Name = container.Name
	doc.Image.Name = container.ImageNameLong
	doc.Image.Tag = container.ImageTag
	doc.SecurityContext.Privileged = container.SecurityContext.Privileged

	containerStatus, ok := pod.Status.ContainerStatuses[container.Name]
	if !ok {
		s.logger.Errorf("could not get status for container of pid %d", pid)
	}

	doc.ID = containerStatus.ID
	doc.Image.Hash.All = containerStatus.ImageHash

	return doc
}

func (s *svc) getOrchestratorECS(pid uint32) ecs.Orchestrator {
	pod, _, err := s.podAndContainerFromPid(pid)
	if err != nil {
		s.logger.Errorf("get pod/container from pid (%d): %v", pid, err)
		return ecs.Orchestrator{}
	}

	md := s.cf.GetMetadata()

	doc := ecs.Orchestrator{}
	doc.Namespace = pod.Spec.Namespace

	// FIXME: For the time being, we use the UID of the kube-system namespace
	// (which is immortal) as the cluster id for consistency with KSPM [1].
	// This should be changed to the cloud-provider-specific id that the cloud
	// package fetches (with the kube-system UID used as a fallback e.g. for
	// on-prem deployments) as per DanR. We can't do so however, until CSPM
	// does the same in their product.
	//
	// [1] https://github.com/elastic/cloudbeat/blob/6382011940ea1e29c94182905a3fbce69b3e9708/processor/add_cluster_id/cluster_helper_test.go#L56
	// NOTE: When this change is made, the analgous code in
	// modules/sensor/service.go _must_ also be removed
	doc.Cluster.ID = s.ks.GetKubeSystemNamespaceUID()

	doc.Cluster.Name = md.ClusterName
	doc.Cluster.Version = s.ks.GetClusterVersion()
	doc.Resource.Name = pod.Spec.Name
	doc.Resource.IP = pod.Status.PodIPs
	doc.Resource.Annotation = pod.AnnotationStrings()
	doc.Resource.Label = pod.LabelStrings()
	doc.Resource.Parent.Type = pod.Owner.Kind

	// TODO: We need to be able to detect debug containers and set this to node
	doc.Resource.Type = string(k8s.ResourceTypePod)

	return doc
}

func (s *svc) getCloudECS(pid uint32) ecs.Cloud {
	md := s.cf.GetMetadata()
	c := ecs.Cloud{}

	c.Account.ID = md.AccountID
	c.Account.Name = md.AccountName
	c.Project.ID = md.ProjectID
	c.Project.Name = md.ProjectName
	c.Provider = string(md.Provider)
	c.Region = md.Region
	c.AvailabilityZone = md.Zone

	pod, _, err := s.podAndContainerFromPid(pid)
	if err == nil {
		c.Instance.Name = pod.Spec.NodeName
	} else {
		s.logger.Errorf("fill cloud document: could not get pod info for pid %d", pid)
	}

	return c
}

func (s *svc) selBitsetToNames(sel uint64) []string {
	var ret []string
	for i, name := range s.selectorNames {
		if sel&(1<<i) != 0 {
			ret = append(ret, name)
		}
	}

	return ret
}

func (s *svc) getCloudDefendECS(eventMeta proto.Meta) ecs.CloudDefend {
	return ecs.CloudDefend{
		HookPoint:             []string{eventMeta.HookPoint.String()},
		PackagePolicyID:       s.packagePolicyID,
		PackagePolicyRevision: uint64(s.packagePolicyRevision),
		MatchedSelectors:      s.selBitsetToNames(eventMeta.SelMatched),
	}
}
