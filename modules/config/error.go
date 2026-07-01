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

package config

import (
	"fmt"

	"github.com/elastic/cloud-defend/pkg/buildinfo"
)

type Doclink string

var (
	DoclinkOverview    Doclink = "https://www.elastic.co/guide/en/security/%s/d4c-overview.html"
	DoclinkGetStarted  Doclink = "https://www.elastic.co/guide/en/security/%s/d4c-get-started.html"
	DoclinkPolicyGuide Doclink = "https://www.elastic.co/guide/en/security/%s/d4c-policy-guide.html"
)

func (d Doclink) Versioned() string {
	return fmt.Sprintf(string(d), buildinfo.StackVersion(false))
}

type Error struct {
	component string
	doclink   string
	// The payload represents a JSON value
	// https://pkg.go.dev/google.golang.org/protobuf/types/known/structpb
	payload map[string]any
}

// Implements error interface
func (e Error) Error() string {
	return fmt.Sprintf("%s errored", e.component)
}

func NewBpfLoadError(log string) *Error {
	return &Error{
		component: "bpf-sensor",
		doclink:   DoclinkGetStarted.Versioned(),
		payload: map[string]any{
			"message":      "error loading eBPF probe",
			"verifier_log": log,
		},
	}
}

func NewPolicyError(component string, err error) *Error {
	return &Error{
		component: component,
		doclink:   DoclinkPolicyGuide.Versioned(),
		payload: map[string]any{
			"message": "error during policy apply",
			"error":   err.Error(),
		},
	}
}

func mergeErrors(errors []Error) Error {
	var e Error

	e.component = "cloud-defend"
	e.doclink = DoclinkGetStarted.Versioned()
	e.payload = make(map[string]any)

	list := make([]any, 0)
	for _, err := range errors {
		list = append(list, err.payload)
	}
	e.payload["errors"] = list

	return e
}
