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

package testutils

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"reflect"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"text/template"
	"time"

	dockerref "github.com/distribution/distribution/reference"
	"github.com/elastic/cloud-defend/modules/es"
	"github.com/shirou/gopsutil/process"
	"github.com/stretchr/testify/assert"

	"github.com/elastic/cloud-defend/pkg/ecs"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"

	"github.com/elastic/cloud-defend/test/integration/k8s-toolkit/pkg/k8stoolkit"
	corev1 "k8s.io/api/core/v1"

	"k8s.io/client-go/rest"
)

const (
	MessageQueueTimeout = 20 * time.Second
	SleepTime           = 3 * time.Second
)

type ConfigmapInfo struct {
	Name                    string
	ContainerImageNameLong  string
	ContainerImageNameShort string
	ContainerImageTag       string
}

// LoadInClusterConfigMap loads the configmap located at filepath into the cluster
//
// This also forces the kubelet to refresh the configmap projection and sends a signal to
// cloud-defend to trigger it to reload the file on disk
func LoadInClusterConfigMap(filepath string) error {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return fmt.Errorf("getting in-cluster config: %v", err)
	}

	clientset, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return fmt.Errorf("getting clientset: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second*15)
	defer cancel()
	toolkit := k8stoolkit.K8sToolkit{
		ClientSet: clientset,
		Ctx:       ctx,
	}

	data, err := os.ReadFile(filepath)
	if err != nil {
		return fmt.Errorf("open file: %v", err)
	}

	imageNameLong, imageNameShort, imageTag := GetContainerImageStrings()

	info := ConfigmapInfo{
		Name:                    os.Getenv("CONFIGMAP_NAME"),
		ContainerImageNameLong:  imageNameLong,
		ContainerImageNameShort: imageNameShort,
		ContainerImageTag:       imageTag,
	}

	t := template.Must(template.New("obj").Parse(string(data)))
	buf := &bytes.Buffer{}
	err = t.Execute(buf, info)
	if err != nil {
		return fmt.Errorf("execute template: %s", err)
	}
	deco := scheme.Codecs.UniversalDeserializer()

	obj, groupVersionKind, err := deco.Decode(buf.Bytes(), nil, nil)
	if err != nil {
		return fmt.Errorf("decode file: %v", err)
	}

	if groupVersionKind.Kind != "ConfigMap" {
		return errors.New("loaded file does not contain configmap")
	}
	configmap := obj.(*corev1.ConfigMap)

	if err = toolkit.LoadConfigMap(configmap); err != nil {
		return fmt.Errorf("load definition: %v", err)
	}

	// Updating pod annotation also forces refresh of the configmap
	err = AnnotateCloudDefend(&toolkit)
	if err != nil {
		return fmt.Errorf("adding annotation to pod: %v", err)
	}
	time.Sleep(time.Second * 5)
	// SIGHUP will trigger cloud-defend to reload config file
	if err = SignalCloudDefend(syscall.SIGHUP); err != nil {
		return fmt.Errorf("signalling cloud-defend: %v", err)
	}
	// It takes a bit of time to apply the new config and reload sensors
	time.Sleep(time.Second * 10)

	return nil
}

// SignalCloudDefend finds a cloud-defend process and sends the signal to it
func SignalCloudDefend(s os.Signal) error {
	processes, err := process.Processes()
	if err != nil {
		return fmt.Errorf("getting process list: %v", err)
	}

	for _, p := range processes {
		name, err := p.Name()
		if err == nil && strings.Contains(name, "cloud-defend") {
			err = syscall.Kill(int(p.Pid), syscall.SIGHUP)
			if err != nil {
				return fmt.Errorf("sending signal: %v", err)
			}
			return nil
		}
	}
	return fmt.Errorf("did not find cloud-defend process")
}

// AnnotateCloudDefend adds an annotation to all cloud-defend pods
//
// This is used as a work-around for slow configmap updates that happen with default cluster configurations.
// With default cluster configurations, the kubelet does not get a notification when configmaps are updated, so it can take
// up to 90s (with default cluster config) for the projected file to be updated in the container filesystem.
//
// It should be possible to change the kubelet `configMapAndSecretChangeDetectionStrategy` configuration to `Get`, which will
// cause the kubelet to get the configmap value from the API server every time it's needed. But this is a global cluster change,
// which might be less desirable (and more work to do in every cluster).
//
// Instead, whenever the Pod object is changed by the API, the kubelet will reload the entire object, including mounted configmaps.
// This function makes a benign change to the pod object by adding an annotation, which triggers the configmap to be refreshed in
// the pod filesystem.
//
// See: https://kubernetes.io/docs/concepts/configuration/configmap/#mounted-configmaps-are-updated-automatically
func AnnotateCloudDefend(t *k8stoolkit.K8sToolkit) error {
	pods, err := t.ListPods()
	if err != nil {
		return err
	}

	for _, p := range pods.Items {
		name := p.ObjectMeta.Name
		if strings.Contains(name, "cloud-defend") {
			annotation := map[string]string{
				"ignore-me": fmt.Sprint(rand.Intn(10000)),
			}
			err = t.AnnotatePod(name, annotation)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

var shortNameRegex = regexp.MustCompile(`.*/([^/]+)`)

func shortImageName(named dockerref.Named) string {
	s := shortNameRegex.FindStringSubmatch(named.Name())
	if len(s) != 2 {
		return ""
	}

	return s[1]
}

func GetContainerImageStrings() (string, string, string) {
	image := os.Getenv("CONTAINER_IMAGE_FULL_NAME")

	ref, err := dockerref.ParseNormalizedNamed(image)
	if err != nil {
		return "", "", ""
	}

	var imageNameLong, imageNameShort, imageTag string

	switch v := ref.(type) {
	case dockerref.NamedTagged:
		imageNameLong = v.Name()
		imageNameShort = shortImageName(v)
		imageTag = v.Tag()
	case dockerref.Named:
		imageNameLong = v.Name()
		imageNameShort = shortImageName(v)
		imageTag = "latest"
	default:
		return "", "", ""
	}

	return imageNameLong, imageNameShort, imageTag
}

func FindMatchingProcessDocumentInQueue(t *testing.T, ms *MessageService, expectedDoc es.ProcessDocument) bool {
	ctx, cancel := context.WithTimeout(context.Background(), MessageQueueTimeout)
	defer cancel()

	list := []es.ProcessDocument{}
	// Here we want to continue processing documents received from cloud-defend
	// until a ProcessDocument matching the expected is found. So if validation of
	// a document fails, `continue` instead of returning false, so additional
	// documents will be processed.
	for {
		select {
		case <-ctx.Done():
			t.Log("No matching document received before timeout. Received:")
			for i, doc := range list {
				t.Logf("Doc %d: \"%+v\"", i, doc)
			}
			return false
		default:
			elem, err := ms.Queue.DequeueOrWaitForNextElementContext(ctx)
			if err != nil {
				t.Logf("error at dequeue or wait: %v", err)
			}
			if elem == nil {
				continue
			}

			doc, err := UnmarshalProcessDocument(elem.([]byte))
			if err != nil {
				continue
			}
			list = append(list, doc)
			if ReflectMatch(t, len(list)-1, &expectedDoc, &doc) {
				AssertProcessDocumentSanity(t, doc)
				return true
			}
		}
	}
}

func FindMatchingFileDocumentInQueue(t *testing.T, ms *MessageService, expectedDoc es.FileDocument) bool {
	ctx, cancel := context.WithTimeout(context.Background(), MessageQueueTimeout)
	defer cancel()

	list := []es.FileDocument{}
	// Here we want to continue processing documents received from cloud-defend
	// until a FileDocument matching the expected is found. So if validation of
	// a document fails, `continue` instead of returning false, so additional
	// documents will be processed.
	for {
		select {
		case <-ctx.Done():
			t.Log("No matching document received before timeout. Received:")
			for i, doc := range list {
				t.Logf("Doc %d: \"%+v\"", i, doc)
			}
			return false
		default:
			elem, err := ms.Queue.DequeueOrWaitForNextElementContext(ctx)
			if err != nil {
				t.Logf("error at dequeue or wait: %v", err)
			}
			if elem == nil {
				continue
			}

			doc, err := UnmarshalFileDocument(elem.([]byte))
			if err != nil {
				continue
			}
			list = append(list, doc)
			if ReflectMatch(t, len(list)-1, &expectedDoc, &doc) {
				AssertFileDocumentSanity(t, doc)
				return true
			}
		}
	}
}

// This function will recursively walk down the nested expected struct. If it finds set values it will test
// them againt the actual struct. Note: we may want to break our more cases for specific types if we start
// writing more complex tests
func ReflectMatch(t *testing.T, id int, expected, actual interface{}) bool {
	t.Helper()
	e := reflect.ValueOf(expected).Elem()
	a := reflect.ValueOf(actual).Elem()

	for i := 0; i < e.NumField(); i++ {
		equal := true
		switch e.Field(i).Kind() {
		case reflect.Struct:
			equal = ReflectMatch(t, id, e.Field(i).Addr().Interface(), a.Field(i).Addr().Interface())
		default:
			if !e.Field(i).IsZero() {
				equal = match(t, id, e.Field(i).Interface(), a.Field(i).Interface())
			}
		}
		if !equal {
			return false
		}
	}

	return true
}

func match(t *testing.T, id int, e, a interface{}) bool {
	t.Helper()
	b := reflect.DeepEqual(e, a)
	if !b {
		t.Logf("mismatch in doc %d: \"%+v\" \"%+v\"", id, e, a)
	}
	return b
}

func AssertFileDocumentSanity(t *testing.T, fileDoc es.FileDocument) {
	AssertCommonFieldsSanity(t, fileDoc.CommonFields)
	AssertProcessFieldsSanity(t, fileDoc.Process)
	AssertContainerFieldsSanity(t, fileDoc.Container)
	AssertUserFieldsSanity(t, fileDoc.User)
	AssertGroupFieldsSanity(t, fileDoc.Group)
}

func AssertProcessDocumentSanity(t *testing.T, processDoc es.ProcessDocument) {
	AssertCommonFieldsSanity(t, processDoc.CommonFields)
	AssertProcessFieldsSanity(t, processDoc.Process)
	AssertContainerFieldsSanity(t, processDoc.Container)
	AssertUserFieldsSanity(t, processDoc.User)
	AssertGroupFieldsSanity(t, processDoc.Group)
}

// These field values may change, so this only validates that they are present with some value
func AssertCommonFieldsSanity(t *testing.T, commonFields es.CommonFields) {
	assert.NotZero(t, commonFields.Message, "CommonFields.Message should be set")
	assert.NotZero(t, commonFields.Timestamp, "CommonFields.Timestamp should be set")
	assert.NotZero(t, commonFields.Host.Name, "CommonFields.Host.Name should be set")
}

func AssertProcessFieldsSanity(t *testing.T, process ecs.Process) {
	assert.NotZero(t, process.Name, "ecs.Process.Name should be set")
	assert.NotZero(t, process.EntryLeader.PID, "ecs.Process.EntryLeader.PID should be set")
	assert.NotZero(t, process.GroupLeader.PID, "ecs.Process.GroupLeader.PID should be set")
	assert.NotZero(t, process.SessionLeader.PID, "ecs.Process.SessionLeader.PID should be set")
	assert.NotZero(t, process.Parent.PID, "ecs.Process.Parent.PID should be set")
	assert.NotZero(t, process.PID, "ecs.Process.PID should be set")
	assert.NotZero(t, process.WorkingDirectory, "ecs.Process.WorkingDirectory should be set")
	assert.NotZero(t, process.Executable, "ecs.Process.Executable should be set")
}

func AssertContainerFieldsSanity(t *testing.T, container ecs.Container) {
	assert.NotZero(t, container.ID, "ecs.Container.ID should be set")
	assert.NotZero(t, container.Name, "ecs.Container.Name should be set")
	assert.NotZero(t, container.Image.Name, "ecs.Container.Image.Name should be set")
}

func AssertUserFieldsSanity(t *testing.T, user ecs.User) {
	assert.NotZero(t, user.ID, "ecs.User.ID should be set")
}

func AssertGroupFieldsSanity(t *testing.T, group ecs.Group) {
	assert.NotZero(t, group.ID, "ecs.Group.ID should be set")
}
