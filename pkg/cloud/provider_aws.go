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
	"errors"
	"fmt"

	awsConfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"

	"github.com/elastic/cloud-defend/pkg/log"
)

const (
	defaultAWSHost = "169.254.169.254"

	// https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-identity-documents.html
	ec2InstanceIdentityURI = "/2014-11-05/dynamic/instance-identity/document"

	// EC2 tag containing the name of the EKS cluster the EC2 instance is a
	// node for
	//
	// This is undocumented and definitely subject to change in the future, but
	// is the only consistent way we have to determine the cluster name in AWS
	ec2ClusterNameTag = "aws:eks:cluster-name"
)

type providerAWS struct {
	host      string
	logger    log.Logger
	ec2Client ec2DescribeInstancesAPI
}

type ec2DescribeInstancesAPI interface {
	DescribeInstances(ctx context.Context, params *ec2.DescribeInstancesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
}

func inAWS(ctx context.Context) bool {
	_, err := fetchHTTPRaw(ctx, defaultAWSHost, ec2InstanceIdentityURI, "", map[string]string{})
	return err == nil
}

func newProviderAWS(host string, ec2Client ec2DescribeInstancesAPI, logger log.Logger) providerAWS {
	return providerAWS{
		host:      host,
		ec2Client: ec2Client,
		logger:    logger,
	}
}

func newDefaultProviderAWS(ctx context.Context, logger log.Logger) (providerAWS, error) {
	iid, err := fetchHTTPJSON(ctx, defaultAWSHost, ec2InstanceIdentityURI, "", map[string]string{})
	if err != nil {
		return providerAWS{}, err
	}

	region, ok := iid["region"].(string)
	if !ok {
		return providerAWS{}, errors.New("could not find region name in instance identity document")
	}

	cfg, err := awsConfig.LoadDefaultConfig(ctx, awsConfig.WithRegion(region))
	if err != nil {
		return providerAWS{}, fmt.Errorf("create aws config: %v", err)
	}

	ec2Client := ec2.NewFromConfig(cfg)

	return newProviderAWS(defaultAWSHost, ec2Client, logger), nil
}

func (p providerAWS) Name() string {
	return "AWS"
}

func (p providerAWS) Fetch(ctx context.Context) (*Metadata, error) {
	iid, err := fetchHTTPJSON(ctx, p.host, ec2InstanceIdentityURI, "", map[string]string{})
	if err != nil {
		return nil, err
	}

	md := p.getMDFromInstanceIdentityDocument(iid)

	instanceID, ok := iid["instanceId"].(string)
	if !ok {
		p.logger.Error("could not find instanceId in instance identity document, leaving cluster name blank")
		return md, nil
	}

	clusterName, err := p.fetchClusterNameFromInstanceTags(ctx, instanceID, p.ec2Client)
	if err != nil {
		p.logger.Errorf("could not fetch AWS kubernetes cluster name: %v", err)
	} else {
		md.ClusterName = clusterName
	}

	return md, nil
}

func (p providerAWS) getMDFromInstanceIdentityDocument(iid map[string]interface{}) *Metadata {
	md := Metadata{
		Provider: ProviderAWS,
	}

	accountIDPath := []string{"accountId"}
	if accountID := walkMap(accountIDPath, iid); accountID != nil {
		md.AccountID, _ = accountID.(string)
		md.AccountName = md.AccountID
		md.ProjectID = md.AccountID
		md.ProjectName = md.AccountID
	} else {
		p.logger.Error("could not find accountId in EC2 instance identity document")
	}

	regionPath := []string{"region"}
	if region := walkMap(regionPath, iid); region != nil {
		md.Region, _ = region.(string)
	} else {
		p.logger.Error("could not find region in EC2 instance identity document")
	}

	zonePath := []string{"availabilityZone"}
	if zone := walkMap(zonePath, iid); zone != nil {
		md.Zone, _ = zone.(string)
	} else {
		p.logger.Error("could not find zone in EC2 instance identity document")
	}

	return &md
}

func (p providerAWS) fetchClusterNameFromInstanceTags(ctx context.Context, instanceID string, ec2API ec2DescribeInstancesAPI) (string, error) {
	inp := ec2.DescribeInstancesInput{
		InstanceIds: []string{instanceID},
	}

	out, err := ec2API.DescribeInstances(ctx, &inp)
	if err != nil {
		return "", fmt.Errorf("could not describe ec2 instance %s", instanceID)
	}

	if len(out.Reservations) == 0 {
		return "", fmt.Errorf("no reservation information found for ec2 instance %s", instanceID)
	}
	res := out.Reservations[0]

	if len(res.Instances) == 0 {
		return "", fmt.Errorf("no instance information found for ec2 instance %s", instanceID)
	}

	for _, tag := range res.Instances[0].Tags {
		if *tag.Key == ec2ClusterNameTag {
			return *tag.Value, nil
		}
	}

	return "", nil
}
