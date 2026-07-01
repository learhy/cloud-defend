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

package api

import (
	"context"
	"fmt"
	"net"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/elastic/cloud-defend/modules/service"
	"github.com/elastic/cloud-defend/pkg/diagnostic"
	"github.com/elastic/cloud-defend/pkg/log"
)

const defaultAddr = "localhost:5000"

type API interface {
	service.Interface
}

type svc struct {
	ctx    context.Context
	logger log.Logger
	server *http.Server
	addr   string
	dr     diagnostic.Registry
}

func NewService(ctx context.Context, logger log.Logger, addr string, dr diagnostic.Registry) (API, error) {
	r := chi.NewRouter()
	r.Use(newLoggingMiddleware(logger))
	r.Post("/diagnostics/dump", handleDiagnosticsDump(logger, dr))

	if addr == "" {
		addr = defaultAddr
	}

	return &svc{
		ctx:    ctx,
		logger: logger,
		server: &http.Server{
			Addr:    addr,
			Handler: r,
			BaseContext: func(l net.Listener) context.Context {
				return ctx
			},
		},
		addr: addr,
		dr:   dr,
	}, nil
}

func newLoggingMiddleware(logger log.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			logger.Infof("[%s] --> %s %s", r.RemoteAddr, r.Method, r.RequestURI)
			next.ServeHTTP(w, r)
		})
	}
}

func (s *svc) Start() error {
	s.logger.Infof("starting API server at %s", s.addr)
	return s.server.ListenAndServe()
}

func (s *svc) Stop() error {
	return s.server.Close()
}

func handleDiagnosticsDump(logger log.Logger, dr diagnostic.Registry) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		fpath, err := dr.Dump(true)
		if err != nil {
			logger.Errorf("%s %s: %v", r.Method, r.RequestURI, err)
			http.Error(w, err.Error(), 500)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "diagnostic file available at %s\n", fpath)
	}
}
