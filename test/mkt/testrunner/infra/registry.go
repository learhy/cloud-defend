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

package infra

import (
	"context"
	_ "embed"
	"fmt"
	"regexp"
	"testing"
)

var nonRestrictivePolicy = `
file:
  selectors:
  - name: empty
    operation: [ deleteFile ]
    targetFilePath: [ /randomfilepath ]
  responses:
  - match: [ empty ]
    actions: [ log ]
`

type TestRegistry map[string]Test

type Test struct {
	Policy       string
	K8sResources string
	Setup, Run   func(t *testing.T, ed *EventDumper, cfg Config)
}

type Config struct {
	EventdumperPath, TestBinsDirPath string
	Pattern                          string
}

var (
	Cfg      Config
	Registry TestRegistry
)

func Register(name string, test Test) {
	if Registry == nil {
		Registry = make(TestRegistry)
	}

	if _, ok := Registry[name]; ok {
		panic(fmt.Sprintf("test named %s already exists", name))
	}

	Registry[name] = test
}

func (r TestRegistry) RunAll(t *testing.T, cfg Config) {
	t.Helper()
	ctx := context.Background()

	Cfg = cfg

	RemoveFile(t, policyPath)
	RemoveFile(t, k8sResourcesPath)

	var regex *regexp.Regexp
	if cfg.Pattern != "" {
		var err error
		if regex, err = regexp.Compile(cfg.Pattern); err != nil {
			t.Logf("regexp %s could not be compiled: %v", cfg.Pattern, err)
			t.FailNow()
		}
	}

	// Ensure policy is on disk at startup or cloud-defend will error-out
	WritePolicyToDisk(t, nonRestrictivePolicy)

	ed := NewEventDumper(t, ctx, "-config", policyPath)
	ed.Start(t, ctx)
	defer ed.Stop(t)

	for name, test := range r {
		if regex != nil && !regex.MatchString(name) {
			continue
		}

		t.Run(name, func(t *testing.T) {
			run(t, test, name, ed, cfg)
		})
	}

	RemoveFile(t, policyPath)
	RemoveFile(t, k8sResourcesPath)
}

func run(t *testing.T, test Test, name string, ed *EventDumper, cfg Config) {
	t.Helper()

	// setup
	t.Logf("[%s] setup", name)
	test.Setup(t, ed, cfg)
	ed.Flush(t)
	ed.UpdateK8sResources(t, test.K8sResources)
	WritePolicyToDisk(t, test.Policy)
	ed.ReloadPolicyFromDisk(t)

	// test
	t.Logf("[%s] run", name)
	test.Run(t, ed, cfg)

	// teardown
	WritePolicyToDisk(t, nonRestrictivePolicy)
	ed.ReloadPolicyFromDisk(t)
}
