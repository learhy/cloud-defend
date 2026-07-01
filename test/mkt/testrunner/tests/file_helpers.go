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

package tests

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"text/template"

	mkt "github.com/elastic/cloud-defend/test/mkt/testrunner/infra"
)

var (
	tmpTestDir        = "/etc/test"
	testFilePath      = filepath.Join(tmpTestDir, "file")
	nonExecutablePath = filepath.Join(tmpTestDir, "non-executable")
)

func RecreateTestDir(t *testing.T) {
	t.Helper()
	mkt.RemoveAll(t, tmpTestDir)
	mkt.MkdirAll(t, tmpTestDir, os.ModePerm)
}

func mustExecuteTemplate(tmplStr string, input any) string {
	var out bytes.Buffer
	tmpl, err := template.New("policy").Parse(tmplStr)
	if err != nil {
		panic(fmt.Sprintf("parse policy template: %v", err))
	}
	err = tmpl.Execute(&out, input)
	if err != nil {
		panic(fmt.Sprintf("execute policy template: %v", err))
	}

	return out.String()
}
