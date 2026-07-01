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

package diagnostic_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/elastic/cloud-defend/pkg/diagnostic"
)

func TestDiagnosticsDump(t *testing.T) {
	d := diagnostic.NewRegistry(0)
	d.Register(diagnostic.KindConfigFile, "test-config-1")
	d.Register(diagnostic.KindCloudMetadata, "test-content-1")
	d.Log("test", 1, time.Time{}, "test-log-1")

	fpath, err := d.Dump(false)
	if err != nil {
		t.Fatalf("diagnostic dump: %v", err)
	}
	defer os.Remove(fpath)

	expectedContents := map[string]string{
		"diagnostics/config_file":            "\ntest-config-1",
		"diagnostics/cloud_metadata":         "\ntest-content-1",
		"diagnostics/cloud_defend.log":       "\n0001-01-01 00:00:00 +0000 UTC test(WARNING): test-log-1\n",
		"diagnostics/cloud_defend_error.log": "\n",
	}

	assertDiagnosticsDump(t, fpath, 4, expectedContents)
}

func TestDiagnosticsConfigFile(t *testing.T) {
	d := diagnostic.NewRegistry(0)
	d.Register(diagnostic.KindConfigFile, "test-config-1")

	fpath, err := d.Dump(false)
	if err != nil {
		t.Fatalf("diagnostic dump: %v", err)
	}
	defer os.Remove(fpath)

	expectedContents := map[string]string{
		"diagnostics/config_file":            "\ntest-config-1",
		"diagnostics/cloud_defend.log":       "\n",
		"diagnostics/cloud_defend_error.log": "\n",
	}

	assertDiagnosticsDump(t, fpath, 3, expectedContents)

	d.Register(diagnostic.KindConfigFile, "test-config-2")
	newfpath, err := d.Dump(false)
	if err != nil {
		t.Fatalf("diagnostic dump: %v", err)
	}
	defer os.Remove(newfpath)

	expectedContents = map[string]string{
		"diagnostics/config_file":            "\ntest-config-2",
		"diagnostics/config_file_previous":   "\ntest-config-1",
		"diagnostics/cloud_defend.log":       "\n",
		"diagnostics/cloud_defend_error.log": "\n",
	}

	assertDiagnosticsDump(t, newfpath, 4, expectedContents)
}

func TestDiagnosticsLogs(t *testing.T) {
	d := diagnostic.NewRegistry(3)
	d.Log("test", 0, time.Time{}, "log1")
	d.Log("test", 0, time.Time{}, "log2")
	d.Log("test", 1, time.Time{}, "log3")
	d.Log("test", 2, time.Time{}, "log4")

	fpath, err := d.Dump(false)
	if err != nil {
		t.Fatalf("diagnostic dump: %v", err)
	}
	defer os.Remove(fpath)

	expectedContents := map[string]string{
		"diagnostics/cloud_defend.log":       "\n0001-01-01 00:00:00 +0000 UTC test(INFO): log2\n0001-01-01 00:00:00 +0000 UTC test(WARNING): log3\n0001-01-01 00:00:00 +0000 UTC test(ERROR): log4\n",
		"diagnostics/cloud_defend_error.log": "\n0001-01-01 00:00:00 +0000 UTC test(ERROR): log4\n",
	}

	assertDiagnosticsDump(t, fpath, 2, expectedContents)
}

func assertDiagnosticsDump(t *testing.T, fpath string, expectedFilesCount int, expectedContents map[string]string) {
	f, err := os.Open(fpath)
	if err != nil {
		t.Fatalf("open diagnostic file: %v", err)
	}
	defer f.Close()
	count := 0

	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read diagnostic file: %v", err)
		}

		var tmp bytes.Buffer
		if _, err := io.Copy(&tmp, tr); err != nil {
			log.Fatalf("tar: copy content to temp buffer: %v", err)
		}
		// skip first line to avoid comparing dates
		content := strings.Join(strings.Split(tmp.String(), "\n")[1:], "\n")
		assert.Equal(t, expectedContents[hdr.Name], content)
		count += 1
	}
	assert.Equal(t, expectedFilesCount, count)
}
