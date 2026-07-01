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
	"io"
	"net/http"
	"net/rpc"
	"strings"

	"github.com/elastic/cloud-defend/pkg/log"
)

const (
	socketFile = "/tmp/cloud-defend/cd.sock"
)

type MockTransport struct {
	logger log.Logger
	client *rpc.Client
}

func NewMockTransport(logger log.Logger) (*MockTransport, error) {
	return &MockTransport{
		logger: logger,
	}, nil
}

// RoundTrip implements the http Transport interface, while sending all received requests to the test case server
func (m *MockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	defer req.Body.Close()
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	m.logger.Debugf("Got http request: %s, %s", req.RequestURI, body)
	resp := http.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Request:    req,
		Body:       io.NopCloser(strings.NewReader("")),
	}

	// Send message to RPC service, if it's available
	if m.client == nil {
		m.client, err = rpc.Dial("unix", socketFile)
		if err != nil {
			m.logger.Errorf("dial rpc: %s", err)
			return nil, err
		}
		m.logger.Info("rpc connection opened")
	}
	if m.client != nil {
		var rpcResp error
		err = m.client.Call("MessageService.Send", body, &rpcResp)
		if err != nil {
			m.logger.Errorf("rpc call: %s", err)
			_ = m.client.Close()
			m.client = nil
			return nil, err
		}
		if rpcResp != nil {
			m.logger.Infof("resp from rpc service: %s", rpcResp)
		}
	}
	return &resp, nil
}
