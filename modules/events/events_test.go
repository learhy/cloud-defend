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
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elastic/cloud-defend/modules/es"
	"github.com/elastic/cloud-defend/modules/kubernetes"
	"github.com/elastic/cloud-defend/modules/sensor/proto"
	"github.com/elastic/cloud-defend/pkg/cloud"
	"github.com/elastic/cloud-defend/pkg/ecs"
	"github.com/elastic/cloud-defend/pkg/log"
)

var (
	// The file being created/modified/deleted in all the file tests
	filename = "/etc/malicious.sh"

	// Test process data used across all tests
	pid        = uint32(1000)
	cwd        = "/"
	argv       = []string{"bash", "-c", "ls"}
	executable = "/bin/bash"

	// Test K8s data used across all tests
	containerName = "test"
	containerID   = "deadbeef4567"
	pod           = kubernetes.Pod{
		UID: "cafe1234",
		Spec: kubernetes.PodSpec{
			Name:      "my-pod",
			NodeName:  "my-node-aws",
			Namespace: "not-default",
			Containers: map[string]kubernetes.Container{
				containerName: {
					Name:           containerName,
					ImageNameLong:  "docker.io/nginx",
					ImageNameShort: "nginx",
				},
			},
		},

		Status: kubernetes.PodStatus{
			ContainerStatuses: map[string]kubernetes.ContainerStatus{
				containerName: {
					ID:   containerID,
					Name: containerName,
				},
			},
		},
	}
)

func validateCloudECS(t *testing.T, data ecs.Cloud) {
	require.Equal(t, string(cloud.ProviderGCP), data.Provider)
	require.Equal(t, "fake-region", data.Region)
	require.Equal(t, "fake-zone", data.AvailabilityZone)
	require.Equal(t, "fake-account-id", data.Account.ID)
	require.Equal(t, "fake-account-name", data.Account.Name)
	require.Equal(t, "fake-project-id", data.Project.ID)
	require.Equal(t, "fake-project-name", data.Project.Name)
	require.Equal(t, "my-node-aws", data.Instance.Name)
}

func validateContainerECS(t *testing.T, data ecs.Container) {
	require.Equal(t, containerID, data.ID)
	require.Equal(t, pod.Spec.Containers[containerName].ImageNameLong, data.Image.Name)
	require.Equal(t, pod.Spec.Containers[containerName].Name, data.Name)
}

func validateProcessECS(t *testing.T, data ecs.Process) {
	require.Equal(t, pid, data.PID)
	require.Equal(t, cwd, data.WorkingDirectory)
	require.Equal(t, argv, data.Args)
	require.Equal(t, executable, data.Executable)
	require.True(t, *data.GroupLeader.SameAsProcess)
	require.True(t, *data.SessionLeader.SameAsProcess)
	require.True(t, *data.EntryLeader.SameAsProcess)
	require.Equal(t, "init", data.EntryLeader.EntryMeta.Type)
}

func validateFileECS(t *testing.T, data ecs.File) {
	require.Equal(t, "sh", data.Extension)
	require.Equal(t, "malicious.sh", data.Name)
	require.Equal(t, "/etc/malicious.sh", data.Path)
}

func validateOrchestratorECS(t *testing.T, data ecs.Orchestrator) {
	require.Equal(t, "fake-cluster-name", data.Cluster.Name)

	// For now this is the kube-system namespace UID, when we eventually change
	// this to the cloud-provider-specific id, this should be changed to
	// md.ClusterID
	require.Equal(t, "123-456-789", data.Cluster.ID)

	require.Equal(t, "9.99", data.Cluster.Version)
}

func doSingleExecInitIsParent(t *testing.T, fx *testFixture) {
	fx.writeEvent(proto.Event{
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
	})
}

func TestSingleExecInitIsParent(t *testing.T) {
	ctx := context.Background()
	fx := newTestFixture(ctx)
	fx.addPod(t, pod.UID, pod)

	go fx.start(t)
	defer fx.stop(t)

	doSingleExecInitIsParent(t, fx)

	var doc es.ProcessDocument
	raw := fx.getProcessDoc(t)
	err := json.Unmarshal(raw, &doc)
	require.Nil(t, err)

	require.Equal(t, "process", doc.Event.Category)
	require.Equal(t, []string{"start"}, doc.Event.Type)
	require.Equal(t, "event", doc.Event.Kind)
	require.Equal(t, []string{"exec"}, doc.Event.Action)

	validateCloudECS(t, doc.Cloud)
	validateContainerECS(t, doc.Container)
	validateOrchestratorECS(t, doc.Orchestrator)
	validateProcessECS(t, doc.Process)
}

func TestCreateExecutableLog(t *testing.T) {
	ctx := context.Background()
	fx := newTestFixture(ctx)
	fx.addPod(t, pod.UID, pod)

	go fx.start(t)
	defer fx.stop(t)

	doSingleExecInitIsParent(t, fx)

	fx.writeEvent(proto.Event{
		Meta: proto.Meta{
			Type:        proto.FileCreateExecutable,
			TimestampNs: 2,
			HookPoint:   proto.LsmPathChmod,
			Log:         true,
			Alert:       false,
			Block:       false,
		},
		Body: proto.FileCreateExecutableEvent{
			Pids: proto.PidInfo{
				StartTimeNs: 1,
				Tid:         pid,
				Tgid:        pid,
				Ppid:        1,
				Pgid:        pid,
				Sid:         pid,
			},
			Filename:         filename,
			PidsSsCgroupPath: cGroupPathFromPod(pod, containerID),
		},
	})

	var doc es.FileDocument
	raw := fx.getFileDoc(t)
	err := json.Unmarshal(raw, &doc)
	require.Nil(t, err)

	require.Equal(t, "file", doc.Event.Category)
	require.Equal(t, []string{"creation"}, doc.Event.Type)
	require.Equal(t, "event", doc.Event.Kind)
	require.Equal(t, []string{"modification"}, doc.Event.Action)

	validateCloudECS(t, doc.Cloud)
	validateContainerECS(t, doc.Container)
	validateOrchestratorECS(t, doc.Orchestrator)
	validateProcessECS(t, doc.Process)
	validateFileECS(t, doc.File)
}

func TestCreateExecutableAlert(t *testing.T) {
	ctx := context.Background()
	fx := newTestFixture(ctx)
	fx.addPod(t, pod.UID, pod)

	go fx.start(t)
	defer fx.stop(t)

	doSingleExecInitIsParent(t, fx)

	fx.writeEvent(proto.Event{
		Meta: proto.Meta{
			Type:        proto.FileCreateExecutable,
			TimestampNs: 2,
			HookPoint:   proto.LsmPathChmod,
			Log:         false,
			Alert:       true,
			Block:       false,
		},
		Body: proto.FileCreateExecutableEvent{
			Pids: proto.PidInfo{
				StartTimeNs: 1,
				Tid:         pid,
				Tgid:        pid,
				Ppid:        1,
				Pgid:        pid,
				Sid:         pid,
			},
			Filename:         filename,
			PidsSsCgroupPath: cGroupPathFromPod(pod, containerID),
		},
	})

	var doc es.FileDocument
	raw := fx.getAlertDoc(t)
	err := json.Unmarshal(raw, &doc)
	require.Nil(t, err)

	require.Equal(t, "file", doc.Event.Category)
	require.Equal(t, []string{"creation"}, doc.Event.Type)
	require.Equal(t, "alert", doc.Event.Kind)
	require.Equal(t, []string{"modification"}, doc.Event.Action)

	validateCloudECS(t, doc.Cloud)
	validateContainerECS(t, doc.Container)
	validateOrchestratorECS(t, doc.Orchestrator)
	validateProcessECS(t, doc.Process)
	validateFileECS(t, doc.File)
}

func TestModifyExecutableLogAndAlert(t *testing.T) {
	ctx := context.Background()
	fx := newTestFixture(ctx)
	fx.addPod(t, pod.UID, pod)

	go fx.start(t)
	defer fx.stop(t)

	doSingleExecInitIsParent(t, fx)

	fx.writeEvent(proto.Event{
		Meta: proto.Meta{
			Type:        proto.FileModifyExecutable,
			TimestampNs: 2,
			HookPoint:   proto.LsmPathTruncate,
			Log:         true,
			Alert:       true,
			Block:       false,
		},
		Body: proto.FileModifyExecutableEvent{
			Pids: proto.PidInfo{
				StartTimeNs: 1,
				Tid:         pid,
				Tgid:        pid,
				Ppid:        1,
				Pgid:        pid,
				Sid:         pid,
			},
			Filename:         filename,
			PidsSsCgroupPath: cGroupPathFromPod(pod, containerID),
		},
	})

	var doc es.FileDocument

	// Alert document
	raw := fx.getAlertDoc(t)
	err := json.Unmarshal(raw, &doc)
	require.Nil(t, err)

	require.Equal(t, "file", doc.Event.Category)
	require.Equal(t, []string{"change"}, doc.Event.Type)
	require.Equal(t, "alert", doc.Event.Kind)
	require.Equal(t, []string{"modification"}, doc.Event.Action)

	validateCloudECS(t, doc.Cloud)
	validateContainerECS(t, doc.Container)
	validateOrchestratorECS(t, doc.Orchestrator)
	validateProcessECS(t, doc.Process)

	// Log document
	raw = fx.getFileDoc(t)
	err = json.Unmarshal(raw, &doc)
	require.Nil(t, err)

	require.Equal(t, "file", doc.Event.Category)
	require.Equal(t, []string{"change"}, doc.Event.Type)
	require.Equal(t, "event", doc.Event.Kind)
	require.Equal(t, []string{"modification"}, doc.Event.Action)

	validateCloudECS(t, doc.Cloud)
	validateContainerECS(t, doc.Container)
	validateOrchestratorECS(t, doc.Orchestrator)
	validateProcessECS(t, doc.Process)
}

func TestCreateFileLog(t *testing.T) {
	ctx := context.Background()
	fx := newTestFixture(ctx)
	fx.addPod(t, pod.UID, pod)

	go fx.start(t)
	defer fx.stop(t)

	doSingleExecInitIsParent(t, fx)

	fx.writeEvent(proto.Event{
		Meta: proto.Meta{
			Type:        proto.FileCreateFile,
			TimestampNs: 2,
			HookPoint:   proto.LsmFileOpen,
			Log:         true,
			Alert:       false,
			Block:       false,
		},
		Body: proto.FileCreateFileEvent{
			Pids: proto.PidInfo{
				StartTimeNs: 1,
				Tid:         pid,
				Tgid:        pid,
				Ppid:        1,
				Pgid:        pid,
				Sid:         pid,
			},
			Filename:         filename,
			PidsSsCgroupPath: cGroupPathFromPod(pod, containerID),
		},
	})

	var doc es.FileDocument
	raw := fx.getFileDoc(t)
	err := json.Unmarshal(raw, &doc)
	require.Nil(t, err)

	require.Equal(t, "file", doc.Event.Category)
	require.Equal(t, []string{"creation"}, doc.Event.Type)
	require.Equal(t, "event", doc.Event.Kind)
	require.Equal(t, []string{"open"}, doc.Event.Action)

	validateCloudECS(t, doc.Cloud)
	validateContainerECS(t, doc.Container)
	validateOrchestratorECS(t, doc.Orchestrator)
	validateProcessECS(t, doc.Process)
	validateFileECS(t, doc.File)
}

func TestForkBlocked(t *testing.T) {
	ctx := context.Background()
	fx := newTestFixture(ctx)
	fx.addPod(t, pod.UID, pod)

	go fx.start(t)
	defer fx.stop(t)

	doSingleExecInitIsParent(t, fx)

	fx.writeEvent(proto.Event{
		Meta: proto.Meta{
			Type:        proto.ProcessFork,
			TimestampNs: 2,
			HookPoint:   proto.LsmTaskAlloc,
			Log:         false,
			Alert:       false,
			Block:       true,
		},
		Body: proto.ProcessForkEvent{
			ParentPids: proto.PidInfo{
				StartTimeNs: 1,
				Tid:         pid,
				Tgid:        pid,
				Ppid:        1,
				Pgid:        pid,
				Sid:         pid,
			},
			ChildPids: proto.PidInfo{
				StartTimeNs: 0,
				Tid:         0,
				Tgid:        0,
				Ppid:        0,
				Pgid:        0,
				Sid:         0,
			},
			PidsSsCgroupPath: cGroupPathFromPod(pod, containerID),
		},
	})

	var doc es.ProcessDocument
	raw := fx.getAlertDoc(t)
	err := json.Unmarshal(raw, &doc)
	require.Nil(t, err)

	require.Equal(t, "process", doc.Event.Category)
	require.Equal(t, []string{"start"}, doc.Event.Type)
	require.Equal(t, "block", doc.Event.Kind)
	require.Equal(t, []string{"fork"}, doc.Event.Action)

	validateCloudECS(t, doc.Cloud)
	validateContainerECS(t, doc.Container)
	validateOrchestratorECS(t, doc.Orchestrator)
	validateProcessECS(t, doc.Process)
}

func TestExecBlocked(t *testing.T) {
	ctx := context.Background()
	fx := newTestFixture(ctx)
	fx.addPod(t, pod.UID, pod)

	go fx.start(t)
	defer fx.stop(t)

	doSingleExecInitIsParent(t, fx)

	fx.writeEvent(proto.Event{
		Meta: proto.Meta{
			Type:        proto.ProcessExec,
			TimestampNs: 2,
			HookPoint:   proto.LsmBprmCheckSecurity,
			Log:         false,
			Alert:       false,
			Block:       true,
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
	})

	var doc es.ProcessDocument
	raw := fx.getAlertDoc(t)
	err := json.Unmarshal(raw, &doc)
	require.Nil(t, err)

	require.Equal(t, "process", doc.Event.Category)
	require.Equal(t, []string{"start"}, doc.Event.Type)
	require.Equal(t, "block", doc.Event.Kind)
	require.Equal(t, []string{"exec"}, doc.Event.Action)

	validateCloudECS(t, doc.Cloud)
	validateContainerECS(t, doc.Container)
	validateOrchestratorECS(t, doc.Orchestrator)
	validateProcessECS(t, doc.Process)
}

func TestMalformedEvent(t *testing.T) {
	ctx := context.Background()

	logger := log.New(log.Options{
		Testing:          true,
		TestWithoutPanic: true,
	})

	fx := newTestFixtureWithLogger(ctx, logger)
	fx.addPod(t, pod.UID, pod)

	go fx.start(t)
	defer fx.stop(t)

	// Type enum is ProcessExec but the underlying type is FileCreateFileEvent
	fx.writeEvent(proto.Event{
		Meta: proto.Meta{
			Type: proto.ProcessExec,
		},
		Body: proto.FileCreateFileEvent{
			Pids:             proto.PidInfo{},
			Filename:         filename,
			PidsSsCgroupPath: cGroupPathFromPod(pod, containerID),
		},
	})

	// Not panicking and simply producing nothing is a success here. Wait for
	// the sensor event to be incremented, indicating an event was received
	// and processed (without a panic) and we pass.
	select {
	case <-fx.svc.mtrs.(*mockMetricsService).eventsWritten:
		break
	case <-time.After(5 * time.Second):
		require.Fail(t, "timed out waiting for event to be processed")
		break
	}
}
