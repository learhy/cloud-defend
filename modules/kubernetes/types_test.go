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
	"sort"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
)

func TestParseContainerID(t *testing.T) {
	tests := []struct {
		containerID    string
		expContainerID string
		expErr         string
	}{
		{"type://id", "id", ""},
		{"containerd://qwer-qwer-qwer-1234", "qwer-qwer-qwer-1234", ""},
		{"bad-containerid-string", "", "parse container ID: bad-containerid-string"},
		{"containerd://c8865bb088d4df1cbe94533698bc54e36b5a6e6157bc524287aebc6dda0d9aa7", "c8865bb088d4df1cbe94533698bc54e36b5a6e6157bc524287aebc6dda0d9aa7", ""},
	}

	for i, tt := range tests {
		t.Run(fmt.Sprintf("test_parse_containerid_%d", i), func(t *testing.T) {
			id, err := parseContainerID(tt.containerID)
			assert.Equal(t, tt.expContainerID, id)
			if err != nil {
				assert.Equal(t, err.Error(), tt.expErr)
			} else {
				assert.Equal(t, "", tt.expErr)
			}
		})
	}
}

func TestTranslateContainerFullImageNameProvided(t *testing.T) {
	ks := &svc{}

	expected := Container{
		Name:           "container-name",
		ImageNameShort: "container-image",
		ImageNameLong:  "registry.example.com/container-image",
		ImageTag:       "latest",
		SecurityContext: SecurityContext{
			Privileged: true,
		},
		VolumeMounts: []VolumeMount{
			{Name: "vm1", MountPath: "/etc", ReadOnly: true},
			{Name: "vm2", MountPath: "/etc2"},
		},
	}

	notFalse := true
	actual, err := ks.translateContainer(
		&corev1.Pod{
			Spec: corev1.PodSpec{
				Volumes: []corev1.Volume{{Name: "vm1"}, {Name: "vm2"}},
			},
		},
		&corev1.Container{
			Name:  "container-name",
			Image: "registry.example.com/container-image",
			SecurityContext: &corev1.SecurityContext{
				Privileged: &notFalse,
			},
			VolumeMounts: []corev1.VolumeMount{
				{Name: "vm1", MountPath: "/etc", ReadOnly: true},
				{Name: "vm2", MountPath: "/etc2", ReadOnly: false},
			},
		})
	assert.Nil(t, err)

	if !cmp.Equal(actual, expected) {
		t.Fatalf("expected != actual: %v", cmp.Diff(actual, expected))
	}
}

func TestTranslateContainerShortImageNameProvided(t *testing.T) {
	ks := &svc{}

	expected := Container{
		Name:           "container-name",
		ImageNameShort: "container-image",
		ImageNameLong:  "docker.io/library/container-image",
		ImageTag:       "latest",
		VolumeMounts: []VolumeMount{
			{Name: "vm1", MountPath: "/etc", ReadOnly: true},
			{Name: "vm2", MountPath: "/etc2"},
		},
	}

	actual, err := ks.translateContainer(
		&corev1.Pod{
			Spec: corev1.PodSpec{
				Volumes: []corev1.Volume{{Name: "vm1"}, {Name: "vm2"}},
			},
		},
		&corev1.Container{
			Name:  "container-name",
			Image: "container-image",
			VolumeMounts: []corev1.VolumeMount{
				{Name: "vm1", MountPath: "/etc", ReadOnly: true},
				{Name: "vm2", MountPath: "/etc2", ReadOnly: false},
			},
		})
	assert.Nil(t, err)

	if !cmp.Equal(actual, expected) {
		t.Fatalf("expected != actual: %v", cmp.Diff(actual, expected))
	}
}

func TestTranslatePod(t *testing.T) {
	ks := &svc{}

	expected := Pod{
		UID: "uid",
		Labels: map[string]string{
			"label1": "value1",
			"label2": "value2",
		},
		Spec: PodSpec{
			Name:      "podname",
			Namespace: "namespace",
			Containers: map[string]Container{
				"ctr1": {
					Name:           "ctr1",
					ImageNameShort: "img1",
					ImageNameLong:  "registry.example.com/img1",
					ImageTag:       "v1.0.0",
					VolumeMounts: []VolumeMount{
						{"vm1", true, "/etc/ro_mount"},
						{"vm2", false, "/etc/rw_mount"},
					},
				},
				"ctr2": {
					Name:           "ctr2",
					ImageNameShort: "img2",
					ImageNameLong:  "registry.example.com/img2",
					ImageTag:       "v1.2.3",
					VolumeMounts:   nil,
				},
			},
		},
		Status: PodStatus{
			HostIP: "1.2.3.4",
			PodIPs: []string{"5.6.7.8", "9.10.11.12"},
			ContainerStatuses: map[string]ContainerStatus{
				"ctr1": {
					Name:      "ctr1",
					ID:        "ctr1-1234abcde",
					ImageHash: "sha256:cf7146ec0cee355402e191b635bb6a1b90158f084736a507b619a6015934dd7d",
				},
				"ctr2": {Name: "ctr2", ID: "ctr2-1234abcde"},
			},
		},
	}

	actual, err := ks.translatePod(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			UID: k8stypes.UID("uid"),
			Labels: map[string]string{
				"label1": "value1",
				"label2": "value2",
			},
			Name:      "podname",
			Namespace: "namespace",
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{
					Name: "ctr1",
					VolumeMounts: []corev1.VolumeMount{
						{
							Name:             "vm1",
							ReadOnly:         true,
							MountPath:        "/etc/ro_mount",
							SubPath:          "",
							MountPropagation: nil,
							SubPathExpr:      "",
						},
						{
							Name:             "vm2",
							ReadOnly:         false,
							MountPath:        "/etc/rw_mount",
							SubPath:          "",
							MountPropagation: nil,
							SubPathExpr:      "",
						},
					},
					Image: "registry.example.com/img1:v1.0.0",
				},
				{Name: "ctr2", Image: "registry.example.com/img2:v1.2.3"},
			},
			Volumes: []corev1.Volume{
				{Name: "vm1"},
				{Name: "vm2"},
			},
		},
		Status: corev1.PodStatus{
			HostIP: "1.2.3.4",
			PodIPs: []corev1.PodIP{
				{IP: "5.6.7.8"},
				{IP: "9.10.11.12"},
			},
			ContainerStatuses: []corev1.ContainerStatus{
				{
					Name:        "ctr1",
					ContainerID: "containerd://ctr1-1234abcde",
					ImageID:     "gcr.io/matt/cloud-defend@sha256:cf7146ec0cee355402e191b635bb6a1b90158f084736a507b619a6015934dd7d",
				},
				{
					Name:        "ctr2",
					ContainerID: "docker://ctr2-1234abcde",
				},
			},
		},
	})
	assert.Nil(t, err)

	if !cmp.Equal(actual, expected) {
		t.Fatalf("expected != actual: %v", cmp.Diff(actual, expected))
	}
}

func TestFlattenedMaps(t *testing.T) {
	p := Pod{
		Labels: map[string]string{
			"label1": "value1",
			"label2": "value2",
		},
		Annotations: map[string]string{
			"ann1": "ann1",
			"ann2": "ann2",
		},
	}
	labels := sort.StringSlice(p.LabelStrings())
	labels.Sort()
	annotations := sort.StringSlice(p.AnnotationStrings())
	annotations.Sort()
	expectedLabels := []string{"label1:value1", "label2:value2"}
	expectedAnnotations := []string{"ann1:ann1", "ann2:ann2"}

	assert.EqualValues(t, expectedLabels, labels)
	assert.EqualValues(t, expectedAnnotations, annotations)
}
