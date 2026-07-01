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

package cmd

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"text/template"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/elastic/cloud-defend/test/integration/k8s-toolkit/pkg/k8stoolkit"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"

	"github.com/spf13/cobra"
)

type ContainerInfo struct {
	Name           string // Name is name of resource (deployment, job, etc.)
	ContainerName  string
	ContainerImage string
	ConfigmapName  string
}

func init() {
	rootCmd.AddCommand(modifyRunCmd)
}

var modifyRunCmd = func() *cobra.Command {
	var inputFilepath string
	var tolerationValue string
	var imagePullSecretName string
	cmd := &cobra.Command{
		Use:   "modify-run",
		Short: "Modify and load the objects defined in the template file",
		Long:  `Jobs and deployments are modified to toleration the provided taint, and all objects in the definition file are loaded.`,
		Run: func(cmd *cobra.Command, args []string) {
			// Load the yaml from the input file, modify the deployment within to add the toleration,
			// and use the k8s API to admit it to the cluster

			fmt.Printf("Loading file: %s\n", inputFilepath)
			fmt.Printf("tolerationValue is: %s\n", tolerationValue)
			if tolerationValue == "" {
				tolerationValue = defaultTaintValue // Intentional, default taint and toleration should match
			}
			kubeCfg, err := clientcmd.BuildConfigFromFlags(masterAddr, kubeConfig)
			if err != nil {
				log.Fatalf("building kubeCfg: %s", err.Error())
			}

			clientset, err := kubernetes.NewForConfig(kubeCfg)
			if err != nil {
				log.Fatalf("creating clientset: %s", err.Error())
			}

			// Load definition yaml
			data, err := os.ReadFile(inputFilepath)
			if err != nil {
				log.Fatalf("open file: %s", err.Error())
			}

			deco := scheme.Codecs.UniversalDeserializer()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second*15)
			defer cancel()

			toolkit := k8stoolkit.K8sToolkit{
				ClientSet: clientset,
				Ctx:       ctx,
			}

			for _, rawYAML := range bytes.Split(data, []byte("---")) {

				// The yaml may contain a template, process the template
				// Template values are passed in from EnvVars
				info := ContainerInfo{
					Name:           os.Getenv("CNI_NAME"),
					ContainerName:  os.Getenv("CONTAINER_NAME"),
					ContainerImage: os.Getenv("CONTAINER_IMAGE"),
					ConfigmapName:  os.Getenv("CONFIGMAP_NAME"),
				}
				t := template.Must(template.New("obj").Parse(string(rawYAML)))
				buf := &bytes.Buffer{}
				err := t.Execute(buf, info)
				if err != nil {
					log.Fatalf("execute template: %s", err.Error())
				}

				obj, gvk, err := deco.Decode(buf.Bytes(), nil, nil)
				if err != nil {
					log.Fatalf("decode file: %s", err.Error())
				}

				if gvk.Group == "batch" &&
					gvk.Version == "v1" &&
					gvk.Kind == "Job" {
					job := obj.(*batchv1.Job)

					// Take the decoded job, modify it to add the appropriate toleration, and load in the cluster
					toleration := corev1.Toleration{
						Key:      "group",
						Operator: "Equal",
						Value:    tolerationValue,
						Effect:   "NoSchedule",
					}

					if err = toolkit.AddTolerationToJob(job, toleration); err != nil {
						log.Fatalf("modifying definition: %s", err.Error())
					}
					if imagePullSecretName != "" {
						if err = toolkit.AddImagePullSecretsToJob(job, imagePullSecretName); err != nil {
							log.Fatalf("add imagePullSecrets: %s", err.Error())
						}
					}

					if err = toolkit.LoadObject(job, gvk); err != nil {
						log.Fatalf("load definition: %s", err.Error())
					}
				} else if gvk.Group == "apps" &&
					gvk.Version == "v1" &&
					gvk.Kind == "Deployment" {
					deploy := obj.(*appsv1.Deployment)

					toleration := corev1.Toleration{
						Key:      "group",
						Operator: "Equal",
						Value:    tolerationValue,
						Effect:   "NoSchedule",
					}
					if imagePullSecretName != "" {
						if err = toolkit.AddImagePullSecretsToDeployment(deploy, imagePullSecretName); err != nil {
							log.Fatalf("add imagePullSecrets: %s", err.Error())
						}
					}
					if err = toolkit.AddTolerationToDeployment(deploy, toleration); err != nil {
						log.Fatalf("modifying definition: %s", err.Error())
					}

					if err = toolkit.LoadObject(deploy, gvk); err != nil {
						log.Fatalf("load definition: %s", err.Error())
					}
				} else {
					// Load object without modification
					if err = toolkit.LoadObject(obj, gvk); err != nil {
						log.Fatalf("load definition: %s", err.Error())
					}
				}
			}
		},
	}

	cmd.Flags().StringVarP(&inputFilepath, "input", "i", "", "Workload description file path")
	cmd.Flags().StringVarP(&tolerationValue, "toleration-value", "v", "", "toleration value for group key")
	cmd.Flags().StringVarP(&imagePullSecretName, "image-secret", "s", "", "image pull secret name")
	cmd.MarkFlagRequired("input") //nolint:errcheck // the flag will exist, since it was just added

	return cmd
}()
