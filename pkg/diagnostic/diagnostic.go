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

package diagnostic

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	golog "log"
	"os"
	"path"
	"path/filepath"
	"sync"
	"time"
)

const defaultLogsBufferSize = 10000

// Registry is a diagnostic registry.
// Registry is supposed to be injected in services that need diagnostic collection.
type Registry interface {
	Log(logger string, level int8, dt time.Time, message string)
	Register(k Kind, data any)
	Dump(system bool) (string, error)
	AgentDiagnosticHook() []byte
}

type diags struct {
	sync.RWMutex
	diagnostics    map[Kind]diagnostic
	logs           []log
	errorLogs      []log
	logsBufferSize int
}

func NewRegistry(logsBufferSize int) Registry {
	if logsBufferSize == 0 {
		logsBufferSize = defaultLogsBufferSize
	}

	return &diags{
		diagnostics:    make(map[Kind]diagnostic, 0),
		logs:           make([]log, 0),
		errorLogs:      make([]log, 0),
		logsBufferSize: logsBufferSize,
	}
}

func (d *diags) Log(logger string, level int8, dt time.Time, message string) {
	d.Lock()
	defer d.Unlock()

	l := log{
		logger:  logger,
		level:   level,
		created: dt,
		message: message,
	}

	// Always append to generic log buffer
	d.appendLog(&d.logs, l)
	if level > 1 {
		// In case of errors, append to error log buffer
		d.appendLog(&d.errorLogs, l)
	}
}

func (d *diags) appendLog(buffer *[]log, l log) {
	if len(*buffer) >= d.logsBufferSize {
		*buffer = (*buffer)[1:]
	}
	*buffer = append(*buffer, l)
}

func (d *diags) Register(k Kind, data any) {
	d.Lock()
	defer d.Unlock()

	if k == KindConfigFile {
		if p, ok := d.diagnostics[KindConfigFile]; ok {
			d.diagnostics[KindConfigFilePrevious] = p
		}
	}

	d.diagnostics[k] = diagnostic{
		data:    fmt.Sprintf("%+v", data),
		created: time.Now(),
	}
}

func (d *diags) AgentDiagnosticHook() []byte {
	p, err := d.Dump(true)
	if err != nil {
		golog.Printf("dump diagnostics: %v\n", err)
		return []byte{}
	}

	f, err := os.Open(p)
	if err != nil {
		golog.Printf("open diagnostics file: %v\n", err)
		return []byte{}
	}
	defer f.Close()

	b, err := io.ReadAll(f)
	if err != nil {
		golog.Printf("read diagnostics file: %v\n", err)
		return []byte{}
	}

	return b
}

func (d *diags) Dump(system bool) (string, error) {
	if system {
		d.collectSystemDiagnostics()
		d.collectApplicationDiagnostics()
	}

	files := make([]string, 0)

	dir, err := os.MkdirTemp(os.TempDir(), "cloud-defend-diagnostics-")
	if err != nil {
		return "", fmt.Errorf("create tempdir: %w", err)
	}

	d.RLock()
	for k, di := range d.diagnostics {
		var b bytes.Buffer

		if !k.skipHeader() {
			b.WriteString(fmt.Sprintf("Diagnostic %s created at %v\n\n", k, di.created))
		}
		b.WriteString(di.data)

		if err := writeFile(&files, path.Join(dir, string(k)), b); err != nil {
			return "", err
		}
	}

	if err := writeLogs(KindLogs, d.logs, &files, path.Join(dir, string(KindLogs))); err != nil {
		return "", err
	}
	if err := writeLogs(KindErrorLogs, d.errorLogs, &files, path.Join(dir, string(KindErrorLogs))); err != nil {
		return "", err
	}
	d.RUnlock()

	f, err := os.Create(path.Join(dir, "diagnostics.tar.gz"))
	if err != nil {
		return "", fmt.Errorf("create .tar.gz: %w", err)
	}
	defer f.Close()

	gw := gzip.NewWriter(f)
	defer gw.Close()
	tw := tar.NewWriter(gw)
	defer tw.Close()

	for _, file := range files {
		if err := addToArchive(tw, file); err != nil {
			return "", fmt.Errorf("add %s to .tar.gz: %w", file, err)
		}
		_ = os.Remove(file)
	}

	return f.Name(), nil
}

func writeLogs(k Kind, buffer []log, files *[]string, path string) error {
	var b bytes.Buffer
	b.WriteString(fmt.Sprintf("Diagnostic %s created at %v\n\n", k, time.Now()))
	for _, l := range buffer {
		b.WriteString(l.String())
		b.WriteString("\n")
	}
	return writeFile(files, path, b)
}

func writeFile(files *[]string, filename string, data bytes.Buffer) error {
	*files = append(*files, filename)
	if err := os.WriteFile(filename, data.Bytes(), 0o666); err != nil {
		return fmt.Errorf("write diagnostic file: %v", err)
	}
	return nil
}

func addToArchive(tw *tar.Writer, filename string) error {
	f, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return err
	}

	header, err := tar.FileInfoHeader(info, info.Name())
	if err != nil {
		return err
	}
	header.Name = filepath.Join("diagnostics", info.Name())

	err = tw.WriteHeader(header)
	if err != nil {
		return err
	}

	_, err = io.Copy(tw, f)
	if err != nil {
		return err
	}

	return nil
}
