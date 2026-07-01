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
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var (
	masterAddr string
	kubeConfig string
)

const (
	defaultTaintValue = "cni-integration-tests"
)

var rootCmd = &cobra.Command{
	Use:   "k8s-toolkit",
	Short: "k8s-toolkit runs various k8s commands",
}

func Execute() {
	rootCmd.PersistentFlags().StringVarP(&masterAddr, "master-addr", "m", "", "Address of the k8s cluster master")
	rootCmd.PersistentFlags().StringVarP(&kubeConfig, "kube-config", "k", "", "Filepath to kube config")
	rootCmd.MarkFlagRequired("master-addr") //nolint:errcheck // the flag will exist, since it was just added
	rootCmd.MarkFlagRequired("kube-config") //nolint:errcheck // the flag will exist, since it was just added

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
