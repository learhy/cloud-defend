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
	"errors"
	"testing"

	eacc "github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/google/go-cmp/cmp"
)

func TestNewCloudDefendState(t *testing.T) {
	tests := []struct {
		name          string
		got, expected CloudDefendState
	}{
		{
			name: "healthy",
			got: NewCloudDefendState(
				eacc.UnitStateHealthy,
				"healthy",
				false,
				nil,
			),
			expected: CloudDefendState{
				eacc.UnitStateHealthy,
				"healthy",
				map[string]any{},
				false,
			},
		},
		{
			name: "unhealthy base error",
			got: NewCloudDefendState(
				eacc.UnitStateFailed,
				"unhealthy",
				false,
				errors.New("boom"),
			),
			expected: CloudDefendState{
				eacc.UnitStateFailed,
				"unhealthy",
				map[string]any{"error": "boom"},
				false,
			},
		},
		{
			name: "unhealthy domain error",
			got: NewCloudDefendState(
				eacc.UnitStateFailed,
				"unhealthy",
				false,
				NewBpfLoadError("verifier log"),
			),
			expected: CloudDefendState{
				eacc.UnitStateFailed,
				"unhealthy",
				map[string]any{
					"component":    "bpf-sensor",
					"doclink":      "https://www.elastic.co/guide/en/security/current/d4c-get-started.html",
					"message":      "error loading eBPF probe",
					"verifier_log": "verifier log",
				},
				false,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !cmp.Equal(tt.got, tt.expected) {
				t.Fatalf("expected different state: %v", cmp.Diff(tt.got, tt.expected))
			}
		})
	}
}
