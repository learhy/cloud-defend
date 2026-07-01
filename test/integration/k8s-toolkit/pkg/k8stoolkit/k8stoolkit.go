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

package k8stoolkit

import (
	"context"
	"encoding/json"
	"errors"
	"log"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

const (
	namespace       = "default"
	fieldManager    = "k8s-toolkit"
	fieldValidation = "Strict"
)

type K8sToolkit struct {
	ClientSet kubernetes.Interface
	Ctx       context.Context
}

// patchSpec and patchNode are similar to [corev1.Node](https://pkg.go.dev/k8s.io/api/core/v1#Node), but they cannot
// be used directly as they would include or exclude incorrect fields for patch operations.
type patchSpec struct {
	Taints []corev1.Taint `json:"taints"`
}

type patchNode struct {
	Spec patchSpec `json:"spec"`
}

// AddNodeTaint adds taint to node
func (t *K8sToolkit) AddNodeTaint(nodeName string, taint corev1.Taint) error {
	res, err := t.ClientSet.CoreV1().Nodes().Get(t.Ctx, nodeName, metav1.GetOptions{})
	if err != nil {
		return err
	}

	taints := res.Spec.Taints

	// do not add if the same taint already exists
	for _, t := range taints {
		if t.Key == taint.Key && t.Effect == taint.Effect && t.Value == taint.Value {
			return errors.New("taint already exists on node")
		}
	}

	taints = append(taints, taint)
	pn := patchNode{
		Spec: patchSpec{
			Taints: taints,
		},
	}

	body, err := json.Marshal(pn)
	if err != nil {
		return err
	}
	res, err = t.ClientSet.CoreV1().Nodes().Patch(t.Ctx, res.ObjectMeta.Name, types.StrategicMergePatchType, body, metav1.PatchOptions{
		FieldManager:    fieldManager,
		FieldValidation: fieldValidation,
	})
	if err != nil {
		return err
	}
	log.Printf("added node taint: \"%s\", \"%s:%s=%s\"", res.ObjectMeta.Name, taint.Key, taint.Value, taint.Effect)

	return nil
}

// RemoveNodeTaint removes taint from node
func (t *K8sToolkit) RemoveNodeTaint(nodeName string, taint corev1.Taint) error {
	res, err := t.ClientSet.CoreV1().Nodes().Get(t.Ctx, nodeName, metav1.GetOptions{})
	if err != nil {
		return err
	}

	taints := res.Spec.Taints

	// Create an array without the taint to remove, while checking if the taint actually already exists
	found := false
	updatedTaints := make([]corev1.Taint, 0)
	for _, t := range taints {
		if t.Key == taint.Key && t.Effect == taint.Effect && t.Value == taint.Value {
			found = true
		} else {
			updatedTaints = append(updatedTaints, t)
		}
	}
	if !found {
		return errors.New("taint does not exist on node")
	}
	patchNode := patchNode{
		Spec: patchSpec{
			Taints: updatedTaints,
		},
	}
	body, err := json.Marshal(patchNode)
	if err != nil {
		return err
	}
	res, err = t.ClientSet.CoreV1().Nodes().Patch(t.Ctx, res.ObjectMeta.Name, types.StrategicMergePatchType, body, metav1.PatchOptions{
		FieldManager:    fieldManager,
		FieldValidation: fieldValidation,
	})
	if err != nil {
		return err
	}
	log.Printf("removed node taint: \"%s\", \"%s:%s=%s\"", res.ObjectMeta.Name, taint.Key, taint.Value, taint.Effect)

	return nil
}

// AddTolerationToJob adds the toleration to the job spec
func (t *K8sToolkit) AddTolerationToJob(j *batchv1.Job, tl corev1.Toleration) error {
	// TODO: append if there are already tolerations
	j.Spec.Template.Spec.Tolerations = []corev1.Toleration{tl}
	return nil
}

// AddTolerationToDeployment adds the toleration to the deployment spec
func (t *K8sToolkit) AddTolerationToDeployment(d *appsv1.Deployment, tl corev1.Toleration) error {
	// TODO: append if there are already tolerations
	d.Spec.Template.Spec.Tolerations = []corev1.Toleration{tl}
	return nil
}

// ListPods returns list of pods in the default namespace
func (t *K8sToolkit) ListPods() (*corev1.PodList, error) {
	res, err := t.ClientSet.CoreV1().Pods(namespace).List(t.Ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// AnnotatePod will add the annotation to the specified pod
func (t *K8sToolkit) AnnotatePod(name string, annotations map[string]string) error {
	type patchMetadata struct {
		Annotations map[string]string `json:"annotations"`
	}

	type patchBody struct {
		Metadata patchMetadata `json:"metadata"`
	}

	b := patchBody{
		patchMetadata{
			Annotations: annotations,
		},
	}
	body, err := json.Marshal(b)
	if err != nil {
		return err
	}

	_, err = t.ClientSet.CoreV1().Pods(namespace).Patch(t.Ctx, name, types.MergePatchType, body, metav1.PatchOptions{
		FieldManager:    fieldManager,
		FieldValidation: fieldValidation,
	})
	if err != nil {
		return err
	}
	return nil
}

// AddImagePullSecretsToDeployment adds an imagePullSecrets section to the deployment spec.
// For details on how this is used, see https://kubernetes.io/docs/tasks/configure-pod-container/pull-image-private-registry/
func (t *K8sToolkit) AddImagePullSecretsToDeployment(d *appsv1.Deployment, secretName string) error {
	localRef := corev1.LocalObjectReference{
		Name: secretName,
	}
	d.Spec.Template.Spec.ImagePullSecrets = append(d.Spec.Template.Spec.ImagePullSecrets, localRef)
	return nil
}

// AddImagePullSecretsToJob adds an imagePullSecrets section to the job spec.
func (t *K8sToolkit) AddImagePullSecretsToJob(j *batchv1.Job, secretName string) error {
	localRef := corev1.LocalObjectReference{
		Name: secretName,
	}
	j.Spec.Template.Spec.ImagePullSecrets = append(j.Spec.Template.Spec.ImagePullSecrets, localRef)
	return nil
}
