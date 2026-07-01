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
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"path"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elastic/cloud-defend/modules/sensor/proto"
)

const chSize = 10000

const (
	probesInitializedLog        = "probes initialized"
	configInitializedLog        = "waiting for SIGHUP to reload config"
	k8sResourcesAppliedLog      = "applied fake k8s resources"
	configReloadedFromSIGHUPLog = "reloaded config due to SIGHUP"
)

type EventDumper struct {
	Cfg                    Config
	Cmd                    *exec.Cmd
	Stdout, Stderr         io.ReadCloser
	StdoutChan, StderrChan chan string
	StdoutBuf, StderrBuf   []string
}

func NewEventDumper(t *testing.T, ctx context.Context, args ...string) *EventDumper {
	t.Helper()

	var ed EventDumper
	ed.Cmd = exec.CommandContext(ctx, Cfg.EventdumperPath, args...)

	stdout, err := ed.Cmd.StdoutPipe()
	require.Nil(t, err)
	ed.Stdout = stdout
	ed.StdoutChan = make(chan string, chSize)

	stderr, err := ed.Cmd.StderrPipe()
	require.Nil(t, err)
	ed.Stderr = stderr
	ed.StderrChan = make(chan string, chSize)

	return &ed
}

func (ed *EventDumper) Start(t *testing.T, ctx context.Context) {
	t.Helper()
	require.Nil(t, ed.Cmd.Start())

	sf := func(ctx context.Context, stream string, r io.ReadCloser, ch chan string, buf []string) {
		t.Cleanup(func() {
			if t.Failed() {
				fmt.Printf("%s\n", stream)
				for _, l := range buf {
					fmt.Printf("%s\n", l)
				}
			}
		})
		defer close(ch)
		for {
			select {
			case <-ctx.Done():
				return
			default:
				scanner := bufio.NewScanner(r)
				for scanner.Scan() {
					line := scanner.Text()
					buf = append(buf, line)
					select {
					case ch <- line:
					default:
						t.Log("dropped eventdumper output due to full channel")
					}
				}
				require.Nil(t, scanner.Err())
			}
		}
	}
	go sf(ctx, "STDERR", ed.Stderr, ed.StderrChan, ed.StderrBuf)
	go sf(ctx, "STDOUT", ed.Stdout, ed.StdoutChan, ed.StdoutBuf)

	t.Log("eventdumper: waiting init...")
	ed.WaitForLogMessage(t, probesInitializedLog)
	t.Log("eventdumper: probes are initialized")

	// In addition to waiting for the probes to be initialized, we _must_ also
	// wait for the config module to drop into its SIGHUP/reload loop before
	// continuing, as if not, the config module hitting that function will race
	// with us actually sending the first SIGHUP
	ed.WaitForLogMessage(t, configInitializedLog)
	t.Log("eventdumper: config module is initialized, running tests")
}

func (ed *EventDumper) UpdateK8sResources(t *testing.T, resources string) {
	t.Helper()
	WriteFile(t, k8sResourcesPath, []byte(resources), 0o775)
	require.Nil(t, syscall.Kill(ed.Cmd.Process.Pid, syscall.SIGUSR1))
	ed.WaitForLogMessage(t, k8sResourcesAppliedLog)
}

func (ed *EventDumper) ReloadPolicyFromDisk(t *testing.T) {
	require.Nil(t, syscall.Kill(ed.Cmd.Process.Pid, syscall.SIGHUP))
	ed.WaitForLogMessage(t, configReloadedFromSIGHUPLog)
}

func (ed *EventDumper) WaitForLogMessage(t *testing.T, s string) {
	for {
		select {
		case line := <-ed.StderrChan:
			var obj map[string]any
			if err := json.Unmarshal([]byte(line), &obj); err != nil {
				panic(fmt.Sprintf("could not unmarshal JSON (%s): \"%v\"", line, err))
			}

			msg, ok := obj["message"]
			if !ok {
				panic(fmt.Sprintf("no message field found in json: \"%s\"", line))
			}

			if msg == s {
				return
			}
		case <-time.After(30 * time.Second):
			t.Fatal("timeout")
		}
	}
}

func (ed *EventDumper) Stop(t *testing.T) {
	t.Helper()
	require.Nil(t, ed.Cmd.Process.Kill())
}

func (ed *EventDumper) Flush(t *testing.T) {
	t.Helper()

	// To ensure that events from prior tests don't get picked up and validated
	// in subsequent tests, we generate a dummy event by running the sentinel
	// binary, wait for it, and then continue. Since events on all cores are
	// serialized to a single ringbuf, this ensures all events from previous
	// tests are flushed

	// It's important that the binary being run here has a name that's unique
	// otherwise, we might pick up an exec from an actual test (e.g. if we used
	// the do_nothing binary). Due to this, the sentinel binary should only be
	// used here

	_, err := RunTestBin(t, "sentinel")
	require.Nil(t, err)
	ed.NextExecFromProcessName(t, "sentinel")
}

func (ed *EventDumper) NextEventFiltered(t *testing.T, fn func(ev proto.Event) bool) proto.Event {
	t.Helper()
	for {
		select {
		case line := <-ed.StdoutChan:
			var ev proto.Event
			err := json.Unmarshal([]byte(line), &ev)
			if err != nil {
				t.Logf("json error: %s", line)
			}
			require.Nil(t, err)
			if !fn(ev) {
				continue
			}

			return ev
		case <-time.After(5 * time.Second):
			t.Log("timed out waiting for event")
			t.FailNow()
		}
	}
}

func (ed *EventDumper) NextExecFromProcessName(t *testing.T, fileName string) proto.Event {
	return ed.NextEventFiltered(t, func(ev proto.Event) bool {
		if ev.Meta.Type != proto.ProcessExec {
			return false
		}

		f, ok := ev.Body.(map[string]any)["filename"].(string)
		return ok && path.Base(f) == fileName
	})
}

func (ed *EventDumper) NextEventWithFilename(t *testing.T, typ proto.Type, fileName string) proto.Event {
	t.Helper()

	return ed.NextEventFiltered(t, func(ev proto.Event) bool {
		if ev.Meta.Type != typ {
			return false
		}

		f, ok := ev.Body.(map[string]any)["filename"].(string)
		return ok && f == fileName
	})
}
