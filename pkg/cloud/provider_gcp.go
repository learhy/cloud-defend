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

import (
	"context"
	"fmt"
	"strings"
)

const (
	defaultGCPHost = "169.254.169.254"
	metaPath       = "/computeMetadata/v1"
	metaQuery      = "recursive=true&alt=json"
)

type providerGCP struct {
	host string
}

func newProviderGCP(host string) (providerGCP, error) {
	return providerGCP{
		host: host,
	}, nil
}

func newDefaultProviderGCP() (providerGCP, error) {
	return newProviderGCP(defaultGCPHost)
}

func (p providerGCP) Name() string {
	return "GCP"
}

func gcpFetchMeta(ctx context.Context, host string) (map[string]interface{}, error) {
	return fetchHTTPJSON(ctx, host, metaPath, metaQuery, map[string]string{"Metadata-Flavor": "Google"})
}

func inGCP(ctx context.Context) bool {
	_, err := gcpFetchMeta(ctx, defaultGCPHost)
	return err == nil
}

func (p providerGCP) Fetch(ctx context.Context) (*Metadata, error) {
	mdJSON, err := gcpFetchMeta(ctx, p.host)
	if err != nil {
		return nil, fmt.Errorf("fetch GCP data: %v", err)
	}

	md := &Metadata{
		Provider: ProviderGCP,
	}

	zonePath := []string{"instance", "attributes", "cluster-location"}
	if zone := walkMap(zonePath, mdJSON); zone != nil {
		md.Zone, _ = zone.(string)
		parts := strings.Split(md.Zone, "-")
		md.Region = strings.Join(parts[:len(parts)-1], "-")
	}

	projectIDPath := []string{"project", "numericProjectId"}
	if projectID := walkMap(projectIDPath, mdJSON); projectID != nil {
		md.ProjectID = fmt.Sprintf("%.0f", projectID)
		md.AccountID = md.ProjectID
	}

	projectNamePath := []string{"project", "projectId"}
	if projectName := walkMap(projectNamePath, mdJSON); projectName != nil {
		md.ProjectName, _ = projectName.(string)
		md.AccountName = md.ProjectName
	}

	clusterIDPath := []string{"instance", "attributes", "cluster-uid"}
	if clusterID := walkMap(clusterIDPath, mdJSON); clusterID != nil {
		md.ClusterID, _ = clusterID.(string)
	}

	clusterNamePath := []string{"instance", "attributes", "cluster-name"}
	if clusterName := walkMap(clusterNamePath, mdJSON); clusterName != nil {
		md.ClusterName, _ = clusterName.(string)
	}

	return md, nil
}
