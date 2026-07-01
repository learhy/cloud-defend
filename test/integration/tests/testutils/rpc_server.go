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
	"encoding/json"
	"fmt"
	"net"
	"net/rpc"
	"os"
	"sync"
	"testing"

	"github.com/elastic/cloud-defend/modules/es"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/suite"

	"github.com/enriquebris/goconcurrentqueue"
)

const (
	socketFile = "/tmp/cloud-defend/cd.sock"
)

type Message struct {
	Document es.Document
}

type MessageService struct {
	Queue *goconcurrentqueue.FIFO

	Ctx    context.Context
	Cancel context.CancelFunc

	wg       sync.WaitGroup
	listener net.Listener
	t        *testing.T
}

func UnmarshalProcessDocument(buf []byte) (es.ProcessDocument, error) {
	var doc es.ProcessDocument
	err := json.Unmarshal(buf, &doc)
	if err != nil {
		return doc, fmt.Errorf("unmarshalling to process doc: %w", err)
	}
	return doc, nil
}

func UnmarshalFileDocument(buf []byte) (es.FileDocument, error) {
	var doc es.FileDocument
	err := json.Unmarshal(buf, &doc)
	if err != nil {
		return doc, fmt.Errorf("unmarshalling to file doc: %w", err)
	}
	return doc, nil
}

// Send is an RPC method to send a message to this service
func (ms *MessageService) Send(msg []byte, respErr *error) error {
	// A received message should consist of one or more json documents
	splitDocs := bytes.Split(msg, []byte{'\n'})
	for _, d := range splitDocs {
		// Validate json is valid. Send will receive all http request bodies from the ES client,
		// these might not all be json, reject non-json docs here
		if json.Valid(d) {
			err := ms.Queue.Enqueue(d)
			if err != nil {
				wrappedErr := fmt.Errorf("failed to enqueue doc: %w", err)
				ms.t.Logf("%s", wrappedErr)
				return wrappedErr
			}
		}
	}
	return nil
}

func NewMessageService(suite *suite.Suite) *MessageService {
	ms := &MessageService{
		t: suite.T(),
	}
	err := rpc.Register(ms)
	assert.Nil(suite.T(), err, "registering rpc service: %s")

	if err := os.Remove(socketFile); err != nil && !os.IsNotExist(err) {
		assert.Fail(suite.T(), "deleting socket file: %s", err)
	}
	listener, err := net.Listen("unix", socketFile)
	assert.Nil(suite.T(), err, "failed to create socket: %s", err)
	ms.listener = listener

	ms.Queue = goconcurrentqueue.NewFIFO()
	return ms
}

func (ms *MessageService) Start() {
	assert.NotNil(ms.t, ms.listener, "started rpc on nil listener")
	ms.wg.Add(1)
	// This goroutine will intentionally only handle a single connection.
	// If cloud-defend is reconnecting, this could indicate it's crashed and is trying to reconnect,
	// so the tests should fail.
	// If the tests get to a point where they should handle multiple connections, add a loop in the
	// goroutine to handle multiple connections
	go func(ctx context.Context) {
		conn, err := ms.listener.Accept()
		if err != nil {
			ms.t.Logf("accepting connection: %s", err)
			return
		}
		go rpc.ServeConn(conn)
		<-ctx.Done()
		ms.wg.Done()
	}(ms.Ctx)
}

func (ms *MessageService) Stop() {
	ms.Cancel()
	ms.wg.Wait()
	if ms.listener != nil {
		_ = ms.listener.Close()
	}
	_ = os.Remove(socketFile)
}
