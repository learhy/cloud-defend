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

package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	mkt "github.com/elastic/cloud-defend/test/mkt/testrunner/infra"
	_ "github.com/elastic/cloud-defend/test/mkt/testrunner/tests"
)

var (
	testBinsDirPath = flag.String("bins", "/", "Test bins directory. Will be \"/\" when running in a VM and \"../test_bins/bin\" when running locally.")
	eventdumperPath = flag.String("ed", "/eventdumper", "EventDumper path. If running locally, specify \"../../artifacts/amd64/eventdumper\"")
	pattern         = flag.String("pattern", "", "if specified only tests with names matching this regex will be run")
)

func TestMain(t *testing.T) {
	t.Cleanup(func() {
		if t.Failed() {
			dumpTracePipe(t)
		}
	})

	mkt.Registry.RunAll(t, mkt.Config{
		EventdumperPath: *eventdumperPath,
		TestBinsDirPath: *testBinsDirPath,
		Pattern:         *pattern,
	})
}

func dumpTracePipe(t *testing.T) {
	f, err := os.Open("/sys/kernel/debug/tracing/trace")
	require.Nil(t, err)
	defer f.Close()

	b, err := io.ReadAll(f)
	require.Nil(t, err)

	fmt.Printf("TRACEPIPE\n%s\n", string(b))
}
