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
	"context"
	"fmt"
	"log"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/elastic/cloud-defend/test/integration/k8s-toolkit/pkg/k8stoolkit"
	corev1 "k8s.io/api/core/v1"

	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(isolateNodeCmd)
}

var isolateNodeCmd = func() *cobra.Command {
	var nodeID string
	var taintValue string
	cmd := &cobra.Command{
		Use:   "isolate-node",
		Short: "Isolate a node",
		Long:  "Isolate a node, by adding a NoSchedule taint to it",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("Starting isolation of \"%s\"...\n", nodeID)
			// Isolation of a node consists of adding a NoSchedule taint to the node

			fmt.Printf("taintValue: %s", taintValue)
			if taintValue == "" {
				taintValue = defaultTaintValue
			}

			kubeCfg, err := clientcmd.BuildConfigFromFlags(masterAddr, kubeConfig)
			if err != nil {
				log.Fatalf("building kubeCfg: %s", err.Error())
			}

			clientset, err := kubernetes.NewForConfig(kubeCfg)
			if err != nil {
				log.Fatalf("creating clientset: %s", err.Error())
			}

			ctx, cancel := context.WithTimeout(context.Background(), time.Second*15)
			defer cancel()

			toolkit := k8stoolkit.K8sToolkit{
				ClientSet: clientset,
				Ctx:       ctx,
			}

			taint := corev1.Taint{
				Key:    "group",
				Value:  taintValue,
				Effect: "NoSchedule",
			}
			err = toolkit.AddNodeTaint(nodeID, taint)
			if err != nil {
				fmt.Printf("Error!! %s\n", err.Error())
			}
		},
	}

	cmd.Flags().StringVarP(&nodeID, "node-id", "n", "", "node id to isolate")
	cmd.Flags().StringVarP(&taintValue, "taint-value", "v", "", "taint value for group key")
	cmd.MarkFlagRequired("node-id") //nolint:errcheck // the flag will exist, since it was just added

	return cmd
}()
