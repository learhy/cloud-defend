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

package es

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	esv8 "github.com/elastic/go-elasticsearch/v8"
	"github.com/elastic/go-elasticsearch/v8/esutil"

	"github.com/elastic/cloud-defend/modules/config"
	"github.com/elastic/cloud-defend/modules/service"
	"github.com/elastic/cloud-defend/pkg/buildinfo"
	"github.com/elastic/cloud-defend/pkg/log"
)

const (
	// Log stats on documents written, failed, etc. every logStatsInterval
	logStatsInterval = 60 * time.Second

	// Passed to esutil.NewBulkIndeser, number of workers to spin up in the
	// BulkIndexer. This defaults to runtime.NumCPU if not specified, which
	// probably isn't what we want given we might be in a super
	// resource-limited container on a really beefy k8s node (would we really
	// want 128 workers when we're limited to a tiny fraction of the CPU). Two
	// is probably a reasonable number in most cases.
	numWorkers = 2

	// Passed to esutil.NewBulkIndexer, flush the docs every flushInterval or when
	// the size of the buffered docs reaches flushThresholdBytes
	flushThresholdBytes = 1e+6
	flushInterval       = 10 * time.Second

	// We're using the esutil.BulkIndexer abstraction to write docs, but still
	// buffer them in a buffered channel before calling bi.Add to allow for
	// writes to be nonblocking on startup when we're waiting for an
	// elasticsearch config
	bufferChanSize = 1024
)

type ESService interface {
	service.Interface
	config.Configurable

	WriteAlerts(docs Document) error
	WriteMetrics(docs Document) error
	WriteProcessLogs(docs Document) error
	WriteFileLogs(docs Document) error
	WriteHeartbeat(docs Document) error
}

type docWithIndex struct {
	doc   Document
	index string
}

type svc struct {
	sync.Mutex
	ctx     context.Context
	logger  log.Logger
	bi      esutil.BulkIndexer
	indexes config.IndexesConfig

	docChan chan docWithIndex
}

func (s *svc) HandleConfigEvent(cfg config.Config) *config.Error {
	s.Lock()
	defer s.Unlock()

	if len(cfg.Elasticsearch.Hosts) == 0 {
		// The agent config manager will call this function when either an
		// input or an output is updated. If, upon startup, an input update
		// happens to be the first thing we get, cfg.Elasticsearch won't be
		// filled out, and this function will naturally fail to connect to ES,
		// so ignore config updates that don't have any Elasticsearch hosts
		return nil
	}

	if s.bi != nil {
		s.bi.Close(s.ctx)
	}

	s.logger.Infof("received new ES config: %+v", cfg.Indexes)

	esConfig := esv8.Config{
		Addresses: cfg.Elasticsearch.Hosts,
	}

	// Use the API Key if present, if not present use username/pw
	// authentication
	if cfg.Elasticsearch.APIKey != "" {
		// The API key is given to us NOT base64 encoded (this is how
		// fleet/agent do it) however the ES Go package expects it to be base64
		// encoded
		apiKeyB64 := base64.StdEncoding.EncodeToString([]byte(cfg.Elasticsearch.APIKey))
		esConfig.APIKey = apiKeyB64
	} else {
		esConfig.Username = cfg.Elasticsearch.Username
		esConfig.Password = cfg.Elasticsearch.Password
	}
	if buildinfo.MockTransportBuild() {
		s.logger.Info("using mock transport")
		transport, err := NewMockTransport(s.logger)
		if err != nil {
			return config.NewPolicyError("could not create mock transport", err)
		}
		esConfig.Transport = transport
	}

	client, err := esv8.NewClient(esConfig)
	if err != nil {
		return config.NewPolicyError("es-service", fmt.Errorf("start ES client: %v", err))
	}
	s.indexes = cfg.Indexes

	bi, err := esutil.NewBulkIndexer(esutil.BulkIndexerConfig{
		Client:        client,
		NumWorkers:    numWorkers,
		FlushBytes:    flushThresholdBytes,
		FlushInterval: flushInterval,
		OnError:       s.indexErrorCb,
	})
	if err != nil {
		return config.NewPolicyError("es-service", fmt.Errorf("create bulk indexer: %v", err))
	}
	s.bi = bi

	return nil
}

func NewService(ctx context.Context, logger log.Logger) (ESService, error) {
	return &svc{
		ctx:     ctx,
		logger:  logger,
		docChan: make(chan docWithIndex, bufferChanSize),
	}, nil
}

func (s *svc) Stop() error {
	return nil
}

// ES service needs config from agent to start up
func (s *svc) Started() bool {
	return true
}

func (s *svc) Start() error {
Retry:
	if !s.isInitialized() {
		select {
		case <-s.ctx.Done():
			// Shutting down, abort waiting for initialization
			return nil
		case <-time.After(time.Second):
			s.logger.Debugf("waiting for elasticsearch config to start ES module")
			goto Retry
		}
	}

	s.logger.Infof("elasticsearch config received, starting ES module")

	statsTicker := time.NewTicker(logStatsInterval)
	for {
		select {
		case <-s.ctx.Done():
			return nil
		case <-statsTicker.C:
			s.logStats()
		case dwi := <-s.docChan:
			s.addDocToBi(dwi.doc, dwi.index)
		}
	}
}

func (s *svc) isInitialized() bool {
	s.Lock()
	defer s.Unlock()
	return s.bi != nil
}

func (s *svc) logStats() {
	// Prints number of documents created, document failures, request, etc.
	s.Lock()
	defer s.Unlock()
	s.logger.Infof("elasticsearch module BulkIndexer stats: %+v", s.bi.Stats())
}

func (s *svc) indexErrorCb(ctx context.Context, err error) {
	s.logger.Errorf("elasticsearch index error: %v", err)
}

func (s *svc) writeFailureCb(ctx context.Context, item esutil.BulkIndexerItem, res esutil.BulkIndexerResponseItem, err error) {
	if err != nil {
		s.logger.Errorf("could not write document to Elasticsearch: %s", err)
	} else {
		s.logger.Errorf("could not write document to Elasticsearch: %s: %s", res.Error.Type, res.Error.Reason)
	}
}

func (s *svc) addDocToBi(doc Document, index string) {
	s.Lock()
	defer s.Unlock()

	docJSON, err := json.Marshal(doc)
	if err != nil {
		s.logger.Errorf("could not marshal document to json: %v", err)
		return
	}

	err = s.bi.Add(
		s.ctx,
		esutil.BulkIndexerItem{
			Index:     index,
			Action:    "create",
			Body:      bytes.NewReader(docJSON),
			OnFailure: s.writeFailureCb,
		},
	)
	if err != nil {
		s.logger.Errorf("could not add document to BulkIndexer: %v", err)
	}
}

func (s *svc) writeToDocChan(doc Document, index string) error {
	select {
	case s.docChan <- docWithIndex{doc: doc, index: index}:
		return nil
	default:
		return fmt.Errorf("could not write document, buffer full (%d documents)", bufferChanSize)
	}
}

func (s *svc) WriteAlerts(doc Document) error {
	return s.writeToDocChan(doc, s.indexes.Alerts)
}

func (s *svc) WriteMetrics(doc Document) error {
	return s.writeToDocChan(doc, s.indexes.Metrics)
}

func (s *svc) WriteProcessLogs(doc Document) error {
	return s.writeToDocChan(doc, s.indexes.Process)
}

func (s *svc) WriteFileLogs(doc Document) error {
	return s.writeToDocChan(doc, s.indexes.File)
}

func (s *svc) WriteHeartbeat(doc Document) error {
	return s.writeToDocChan(doc, s.indexes.Heartbeat)
}
