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
	"fmt"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiErrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func (t *K8sToolkit) LoadObject(obj interface{}, gvk *schema.GroupVersionKind) error {
	switch obj := obj.(type) {
	case *batchv1.Job:
		return t.LoadJob(obj)
	case *appsv1.Deployment:
		return t.LoadDeployment(obj)
	case *corev1.ConfigMap:
		return t.LoadConfigMap(obj)
	case *corev1.ServiceAccount:
		return t.LoadServiceAccount(obj)
	case *rbacv1.ClusterRoleBinding:
		return t.LoadClusterRoleBinding(obj)
	case *rbacv1.RoleBinding:
		return t.LoadRoleBinding(obj)
	case *rbacv1.ClusterRole:
		return t.LoadClusterRole(obj)
	case *rbacv1.Role:
		return t.LoadRole(obj)
	default:
		return fmt.Errorf("loading %s is not a supported by k8s-toolkit", gvk.Kind)
	}
}

func (t *K8sToolkit) LoadJob(j *batchv1.Job) error {
	// Jobs cannot be updated, instead delete any existing jobs
	name := j.Name
	err := t.ClientSet.BatchV1().Jobs(namespace).Delete(t.Ctx, name, metav1.DeleteOptions{})
	if err != nil && !apiErrors.IsNotFound(err) {
		return err
	}

	_, err = t.ClientSet.BatchV1().Jobs(namespace).Create(t.Ctx, j, metav1.CreateOptions{
		FieldManager:    fieldManager,
		FieldValidation: fieldValidation,
	})
	if err != nil {
		return err
	}
	return nil
}

func (t *K8sToolkit) LoadDeployment(d *appsv1.Deployment) error {
	name := d.Name
	_, err := t.ClientSet.AppsV1().Deployments(namespace).Get(t.Ctx, name, metav1.GetOptions{})
	if err == nil {
		_, err := t.ClientSet.AppsV1().Deployments(namespace).Update(t.Ctx, d, metav1.UpdateOptions{
			FieldManager:    fieldManager,
			FieldValidation: fieldValidation,
		})
		if err != nil {
			return err
		}
	} else if apiErrors.IsNotFound(err) {
		_, err := t.ClientSet.AppsV1().Deployments(namespace).Create(t.Ctx, d, metav1.CreateOptions{
			FieldManager:    fieldManager,
			FieldValidation: fieldValidation,
		})
		if err != nil {
			return err
		}
	} else {
		return err
	}
	return nil
}

// LoadConfigMap will create or update the provided configmap
func (t *K8sToolkit) LoadConfigMap(c *corev1.ConfigMap) error {
	name := c.Name
	// Create or Update, depending on prior existence of this configmap
	_, err := t.ClientSet.CoreV1().ConfigMaps(namespace).Get(t.Ctx, name, metav1.GetOptions{})
	if err == nil {
		// Existing config mop, update it
		_, err = t.ClientSet.CoreV1().ConfigMaps(namespace).Update(t.Ctx, c, metav1.UpdateOptions{
			FieldManager:    fieldManager,
			FieldValidation: fieldValidation,
		})
		if err != nil {
			return err
		}
	} else if apiErrors.IsNotFound(err) {
		// No existing configmap, create it
		_, err = t.ClientSet.CoreV1().ConfigMaps(namespace).Create(t.Ctx, c, metav1.CreateOptions{
			FieldManager:    fieldManager,
			FieldValidation: fieldValidation,
		})
		if err != nil {
			return err
		}
	} else {
		return err
	}
	return nil
}

func (t *K8sToolkit) LoadServiceAccount(sa *corev1.ServiceAccount) error {
	name := sa.Name
	_, err := t.ClientSet.CoreV1().ServiceAccounts(namespace).Get(t.Ctx, name, metav1.GetOptions{})
	if err == nil {
		_, err = t.ClientSet.CoreV1().ServiceAccounts(namespace).Update(t.Ctx, sa, metav1.UpdateOptions{
			FieldManager:    fieldManager,
			FieldValidation: fieldValidation,
		})
		if err != nil {
			return err
		}
	} else if apiErrors.IsNotFound(err) {
		_, err = t.ClientSet.CoreV1().ServiceAccounts(namespace).Create(t.Ctx, sa, metav1.CreateOptions{
			FieldManager:    fieldManager,
			FieldValidation: fieldValidation,
		})
		if err != nil {
			return err
		}
	} else {
		return err
	}
	return nil
}

func (t *K8sToolkit) LoadClusterRoleBinding(crb *rbacv1.ClusterRoleBinding) error {
	name := crb.Name
	_, err := t.ClientSet.RbacV1().ClusterRoleBindings().Get(t.Ctx, name, metav1.GetOptions{})
	if err == nil {
		_, err = t.ClientSet.RbacV1().ClusterRoleBindings().Update(t.Ctx, crb, metav1.UpdateOptions{
			FieldManager:    fieldManager,
			FieldValidation: fieldValidation,
		})
		if err != nil {
			return err
		}
	} else if apiErrors.IsNotFound(err) {
		_, err = t.ClientSet.RbacV1().ClusterRoleBindings().Create(t.Ctx, crb, metav1.CreateOptions{
			FieldManager:    fieldManager,
			FieldValidation: fieldValidation,
		})
		if err != nil {
			return err
		}
	} else {
		return err
	}
	return nil
}

func (t *K8sToolkit) LoadRoleBinding(rb *rbacv1.RoleBinding) error {
	name := rb.Name
	_, err := t.ClientSet.RbacV1().RoleBindings(namespace).Get(t.Ctx, name, metav1.GetOptions{})
	if err == nil {
		_, err = t.ClientSet.RbacV1().RoleBindings(namespace).Update(t.Ctx, rb, metav1.UpdateOptions{
			FieldManager:    fieldManager,
			FieldValidation: fieldValidation,
		})
		if err != nil {
			return err
		}
	} else if apiErrors.IsNotFound(err) {
		_, err = t.ClientSet.RbacV1().RoleBindings(namespace).Create(t.Ctx, rb, metav1.CreateOptions{
			FieldManager:    fieldManager,
			FieldValidation: fieldValidation,
		})
		if err != nil {
			return err
		}
	} else {
		return err
	}
	return nil
}

func (t *K8sToolkit) LoadClusterRole(cr *rbacv1.ClusterRole) error {
	name := cr.Name
	_, err := t.ClientSet.RbacV1().ClusterRoles().Get(t.Ctx, name, metav1.GetOptions{})
	if err == nil {
		_, err = t.ClientSet.RbacV1().ClusterRoles().Update(t.Ctx, cr, metav1.UpdateOptions{
			FieldManager:    fieldManager,
			FieldValidation: fieldValidation,
		})
		if err != nil {
			return err
		}
	} else if apiErrors.IsNotFound(err) {
		_, err = t.ClientSet.RbacV1().ClusterRoles().Create(t.Ctx, cr, metav1.CreateOptions{
			FieldManager:    fieldManager,
			FieldValidation: fieldValidation,
		})
		if err != nil {
			return err
		}
	} else {
		return err
	}
	return nil
}

func (t *K8sToolkit) LoadRole(r *rbacv1.Role) error {
	name := r.Name
	_, err := t.ClientSet.RbacV1().Roles(namespace).Get(t.Ctx, name, metav1.GetOptions{})
	if err == nil {
		_, err = t.ClientSet.RbacV1().Roles(namespace).Update(t.Ctx, r, metav1.UpdateOptions{
			FieldManager:    fieldManager,
			FieldValidation: fieldValidation,
		})
		if err != nil {
			return err
		}
	} else if apiErrors.IsNotFound(err) {
		_, err = t.ClientSet.RbacV1().Roles(namespace).Create(t.Ctx, r, metav1.CreateOptions{
			FieldManager:    fieldManager,
			FieldValidation: fieldValidation,
		})
		if err != nil {
			return err
		}
	} else {
		return err
	}
	return nil
}
