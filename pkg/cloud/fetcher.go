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
	"sync"
	"time"

	"github.com/davecgh/go-spew/spew"

	"github.com/elastic/cloud-defend/pkg/buildinfo"
	"github.com/elastic/cloud-defend/pkg/diagnostic"
	"github.com/elastic/cloud-defend/pkg/log"
)

const (
	// Interval at which we update the cloud-provider metadata
	fetchLoopRetryInterval = time.Minute

	// If we can't determine the cloud provider, wait this long before
	// trying again
	determineProviderRetryInterval = 2 * time.Second

	// Number of attempts we make to determine the cloud provider
	// before we give up
	determineProviderMaxTries = 10

	// Amount of time we give each provider to determine if it's
	// the correct one and fetch its metadata
	fetchTimeout = 10 * time.Second
)

var ErrTimeout = errors.New("timeout")

type Fetcher interface {
	Start()
	GetMetadata() Metadata
}

type MockFetcher struct{}

func NewMockFetcher() Fetcher {
	return &MockFetcher{}
}

func (m *MockFetcher) Start() {}

func (m *MockFetcher) GetMetadata() Metadata {
	return MockMetadata
}

type CloudFetcher struct {
	sync.Mutex

	ctx    context.Context
	logger log.Logger
	dr     diagnostic.Registry
	data   *Metadata
}

type provider interface {
	Name() string
	Fetch(ctx context.Context) (*Metadata, error)
}

func NewCloudFetcher(ctx context.Context, logger log.Logger, dr diagnostic.Registry) Fetcher {
	return &CloudFetcher{
		ctx:    ctx,
		logger: logger,
		dr:     dr,
	}
}

func (c *CloudFetcher) Start() {
	c.Lock()
	defer c.Unlock()

	if buildinfo.DebugLocal() {
		c.logger.Info("not fetching cloud metadata as this is a local debug build")
		return
	}

	provider, err := c.getCorrectProvider()
	if err != nil {
		c.logger.Errorf("could not determine cloud provider, cloud provider information will be listed as unknown: %v", err)
		return
	}

	for {
		meta, err := c.tryFetchMetadata(provider)
		if err == nil {
			c.data = meta
			c.dr.Register(diagnostic.KindCloudMetadata, spew.Sdump(*c.data))
			break
		}

		c.logger.Errorf("could not fetch cloud-provider metadata: %v, will retry", err)
		time.Sleep(fetchLoopRetryInterval)
	}
}

func (c *CloudFetcher) GetMetadata() Metadata {
	c.Lock()
	defer c.Unlock()

	if c.data != nil {
		return *c.data
	}

	return UnknownMetadata
}

func (c *CloudFetcher) getCorrectProvider() (provider, error) {
	ctx, cancel := context.WithTimeout(c.ctx, fetchTimeout)
	defer cancel()

	for i := 0; i <= determineProviderMaxTries; i++ {
		switch {
		case inGCP(ctx):
			c.logger.Info("detected we are running in GCP")

			if provider, err := newDefaultProviderGCP(); err != nil {
				c.logger.Errorf("could not create GCP provider: %v, will retry", err)
			} else {
				return provider, nil
			}
		case inAWS(ctx):
			c.logger.Info("detected we are running in AWS")

			if provider, err := newDefaultProviderAWS(ctx, c.logger); err != nil {
				c.logger.Errorf("could not create AWS provider: %v, will retry", err)
			} else {
				return provider, nil
			}
		default:
			c.logger.Errorf("could not detect cloud provider (attempt %d/%d): retrying in %s",
				i, determineProviderMaxTries, determineProviderRetryInterval.String())
		}

		time.Sleep(determineProviderRetryInterval)
	}

	return nil, fmt.Errorf("could not determine cloud provider")
}

func (c *CloudFetcher) tryFetchMetadata(provider provider) (*Metadata, error) {
	ctx, cancel := context.WithTimeout(c.ctx, fetchTimeout)
	defer cancel()
	return provider.Fetch(ctx)
}
