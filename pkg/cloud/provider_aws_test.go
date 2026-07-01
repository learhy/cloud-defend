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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/require"

	"github.com/elastic/cloud-defend/pkg/log"
)

const (
	awsInstanceIdentityDocument = `{
  "accountId" : "929384983839",
  "architecture" : "x86_64",
  "availabilityZone" : "us-west-2b",
  "billingProducts" : null,
  "devpayProductCodes" : null,
  "marketplaceProductCodes" : null,
  "imageId" : "ami-098e42ae54c764c35",
  "instanceId" : "i-0cfbedae5818350b0",
  "instanceType" : "t2.micro",
  "kernelId" : null,
  "pendingTime" : "2022-06-22T23:36:45Z",
  "privateIp" : "172.31.24.217",
  "ramdiskId" : null,
  "region" : "us-west-2",
  "version" : "2017-09-30"
}`
)

type mockEC2Client struct {
	clusterName string
}

func newMockEC2Client(clusterName string) mockEC2Client {
	return mockEC2Client{
		clusterName: clusterName,
	}
}

func (c mockEC2Client) DescribeInstances(ctx context.Context, params *ec2.DescribeInstancesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	otherTagKey := "aws:ec2:fleet-id"
	otherTagValue := "fleet-1234"

	clusterNameTagKey := "aws:eks:cluster-name"

	return &ec2.DescribeInstancesOutput{
		Reservations: []types.Reservation{
			{
				Instances: []types.Instance{
					{
						Tags: []types.Tag{
							{Key: &otherTagKey, Value: &otherTagValue},
							{Key: &clusterNameTagKey, Value: &c.clusterName},
						},
					},
				},
			},
		},
	}, nil
}

func initAWSTestServer(serverURIs map[string]string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for key, value := range serverURIs {
			if r.RequestURI == key {
				_, _ = w.Write([]byte(value))
				return
			}
		}

		http.Error(w, "not found", http.StatusNotFound)
	}))
}

func TestFetchMetadataProviderAWS(t *testing.T) {
	serverURIs := map[string]string{"/2014-11-05/dynamic/instance-identity/document": awsInstanceIdentityDocument}
	server := initAWSTestServer(serverURIs)
	defer server.Close()

	logger := log.New(log.Options{Testing: true})
	mockEC2API := newMockEC2Client("mycluster-testing-1")

	p := newProviderAWS(server.Listener.Addr().String(), mockEC2API, logger)

	ctx := context.TODO()

	actual, err := p.Fetch(ctx)
	require.NoError(t, err)

	expected := Metadata{
		Provider: "aws",
		Zone:     "us-west-2b",
		Region:   "us-west-2",

		// AWS doesn't have the concept of a project like GCP and doesn't
		// provide an account name. Expected behavior is to populate all these
		// fields with the account ID
		AccountID:   "929384983839",
		AccountName: "929384983839",
		ProjectID:   "929384983839",
		ProjectName: "929384983839",
		ClusterID:   "",
		ClusterName: "mycluster-testing-1",
	}

	require.Equal(t, expected, *actual)
}
