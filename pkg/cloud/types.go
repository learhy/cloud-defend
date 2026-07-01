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

package cloud

type Provider string

const (
	ProviderGCP     Provider = "gcp"
	ProviderAWS     Provider = "aws"
	ProviderUnknown Provider = "unknown"
)

type Metadata struct {
	Provider       Provider `json:"provider" yaml:"provider"`
	AccountID      string   `json:"account-id" yaml:"account-id"`
	AccountName    string   `json:"account-name" yaml:"account-name"`
	ProjectID      string   `json:"project-id" yaml:"project-id"`
	ProjectName    string   `json:"project-name" yaml:"project-name"`
	ClusterID      string   `json:"cluster-id" yaml:"cluster-id"`
	ClusterName    string   `json:"cluster-name" yaml:"cluster-name"`
	ClusterVersion string   `json:"cluster-version" yaml:"cluster-version"`
	Region         string   `json:"region" yaml:"region"`
	Zone           string   `json:"zone" yaml:"zone"`
}

var UnknownMetadata = Metadata{
	ProviderUnknown,
	"unknown",
	"unknown",
	"unknown",
	"unknown",
	"unknown",
	"unknown",
	"unknown",
	"unknown",
	"unknown",
}

var MockMetadata = Metadata{
	ProviderGCP,
	"fake-account-id",
	"fake-account-name",
	"fake-project-id",
	"fake-project-name",
	"fake-cluster-id",
	"fake-cluster-name",
	"fake-cluster-version",
	"fake-region",
	"fake-zone",
}
