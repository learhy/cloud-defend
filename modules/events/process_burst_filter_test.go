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

package events

import (
	"testing"
	"time"

	"github.com/elastic/cloud-defend/modules/es"
	"github.com/elastic/cloud-defend/pkg/ecs"
	"github.com/elastic/cloud-defend/pkg/log"
	"github.com/stretchr/testify/assert"
)

var (
	mockBurstFilter = newProcessBurstFilter(time.Second, log.New(log.Options{Testing: true}), newMockES())
	exitCode        = int64(1)
)

// A process forks with fresh information, most fields will be inherited from
// the parent process so when the exec event comes it will override all fields
// except for event.* fields, some of which will be concatenated because a
// process has forked and execed.
func TestMergeProcessDocumentsForkExec(t *testing.T) {
	forkTime := time.Now()
	fork := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &forkTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_fork"},
				MatchedSelectors: []string{"selector1", "selector2"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"fork"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start"},
		},
		Process: ecs.Process{
			Executable: "/bin/bash",
			Args:       []string{"/bin/bash", "-something"},
		},
	}

	execTime := time.Now()
	exec := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &execTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_exec"},
				MatchedSelectors: []string{"selector3"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"exec"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start"},
		},
		Process: ecs.Process{
			Executable: "/bin/ls",
			Name:       "ls",
		},
	}

	expected := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &forkTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_fork", "tracepoint__sched_process_exec"},
				MatchedSelectors: []string{"selector1", "selector2", "selector3"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"fork", "exec"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start"},
		},
		Process: ecs.Process{
			Executable: "/bin/ls",
			Name:       "ls",
		},
	}

	expected.Process.Previous = append(expected.Process.Previous, previousProcess{
		Executable: "/bin/bash",
		Args:       []string{"/bin/bash", "-something"},
	})

	actual := mockBurstFilter.mergeProcessDocuments(
		&docWithMeta{doc: &fork},
		&docWithMeta{doc: &exec},
	)
	assert.Equal(t, &expected, actual.doc)
}

// When an event is received and the executable is /proc/self/exe, preserve the
// older executable path
func TestMergeProcessDocumentsSelfExec(t *testing.T) {
	forkTime := time.Now()
	fork := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &forkTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_fork"},
				MatchedSelectors: []string{"selector1"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"fork"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start"},
		},
		Process: ecs.Process{
			Executable: "/bin/bash",
			Args:       []string{"/bin/bash", "-something"},
		},
	}

	execTime := time.Now()
	exec := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &execTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_exec"},
				MatchedSelectors: []string{"selector2", "selector3"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"exec"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start"},
		},
		Process: ecs.Process{
			Executable: "/proc/self/exe",
		},
	}

	expected := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &forkTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_fork", "tracepoint__sched_process_exec"},
				MatchedSelectors: []string{"selector1", "selector2", "selector3"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"fork", "exec"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start"},
		},
		Process: ecs.Process{
			Executable: "/bin/bash",
			Name:       "bash",
		},
	}

	expected.Process.Previous = append(expected.Process.Previous, previousProcess{
		Executable: "/bin/bash",
		Args:       []string{"/bin/bash", "-something"},
	})

	actual := mockBurstFilter.mergeProcessDocuments(
		&docWithMeta{doc: &fork},
		&docWithMeta{doc: &exec},
	)
	assert.Equal(t, &expected, actual.doc)
}

// The exit will overtake the fork, prepending the type with fork,
func TestMergeProcessDocumentsForkExit(t *testing.T) {
	forkTime := time.Now()
	fork := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &forkTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_fork"},
				MatchedSelectors: []string{"selector1"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"fork"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start"},
		},
		Process: ecs.Process{
			Executable: "/bin/bash",
		},
	}

	execTime := time.Now()
	exit := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &execTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_exec"},
				MatchedSelectors: []string{"selector2"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"end"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"end"},
		},
		Process: ecs.Process{
			Executable: "/bin/bash",
			ExitCode:   &exitCode,
		},
	}

	expected := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &forkTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_fork", "tracepoint__sched_process_exec"},
				MatchedSelectors: []string{"selector1", "selector2"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"fork", "end"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start", "end"},
		},
		Process: ecs.Process{
			Executable: "/bin/bash",
			ExitCode:   &exitCode,
		},
	}

	actual := mockBurstFilter.mergeProcessDocuments(
		&docWithMeta{doc: &fork},
		&docWithMeta{doc: &exit},
	)
	assert.Equal(t, &expected, actual.doc)
}

// Should work similarly to a fork and exit
func TestMergeProcessDocumentsExecExit(t *testing.T) {
	forkTime := time.Now()
	exec := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &forkTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_exec"},
				MatchedSelectors: []string{"selector1"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"exec"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start"},
		},
		Process: ecs.Process{
			Executable: "/bin/ls",
		},
	}

	exitTime := time.Now()
	exit := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &exitTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"kprobe__taskstats_exit"},
				MatchedSelectors: []string{"selector2"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"end"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"end"},
		},
		Process: ecs.Process{
			Executable: "/bin/ls",
			ExitCode:   &exitCode,
		},
	}

	expected := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &forkTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_exec", "kprobe__taskstats_exit"},
				MatchedSelectors: []string{"selector1", "selector2"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"exec", "end"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start", "end"},
		},
		Process: ecs.Process{
			Executable: "/bin/ls",
			ExitCode:   &exitCode,
		},
	}

	actual := mockBurstFilter.mergeProcessDocuments(
		&docWithMeta{doc: &exec},
		&docWithMeta{doc: &exit},
	)
	assert.Equal(t, &expected, actual.doc)
}

func TestMergeProcessDocumentsForkExecExit(t *testing.T) {
	forkTime := time.Now()
	fork := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &forkTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_fork"},
				MatchedSelectors: []string{"selector1"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"fork"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start"},
		},
		Process: ecs.Process{
			Executable: "/bin/bash",
			Args:       []string{"/bin/bash", "-something"},
		},
	}

	execTime := time.Now()
	exec := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &execTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_exec"},
				MatchedSelectors: []string{"selector2"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"exec"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start"},
		},
		Process: ecs.Process{
			Executable: "/bin/ls",
		},
	}

	exitTime := time.Now()
	exit := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &exitTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"kprobe__taskstats_exit"},
				MatchedSelectors: []string{"selector3"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"end"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"end"},
		},
		Process: ecs.Process{
			Executable: "/bin/ls",
			ExitCode:   &exitCode,
		},
	}

	expected := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &forkTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_fork", "tracepoint__sched_process_exec", "kprobe__taskstats_exit"},
				MatchedSelectors: []string{"selector1", "selector2", "selector3"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"fork", "exec", "end"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start", "end"},
		},
		Process: ecs.Process{
			Executable: "/bin/ls",
			ExitCode:   &exitCode,
		},
	}

	expected.Process.Previous = append(expected.Process.Previous, previousProcess{
		Executable: "/bin/bash",
		Args:       []string{"/bin/bash", "-something"},
	})

	intermediate := mockBurstFilter.mergeProcessDocuments(
		&docWithMeta{doc: &fork},
		&docWithMeta{doc: &exec},
	)
	actual := mockBurstFilter.mergeProcessDocuments(
		intermediate,
		&docWithMeta{doc: &exit},
	)
	assert.Equal(t, &expected, actual.doc)
}

// When a process execs multiple times we'll always use the newest info. A
// couple notes:
//
//   - `exec` should only shown once under `event.type`
//   - `previous` will already be set on the new document, it will contain some
//     information on the old exec(s)
func TestMergeProcessDocumentsExecExec(t *testing.T) {
	exec1Time := time.Now()
	exec1 := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &exec1Time,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_exec"},
				MatchedSelectors: []string{"selector1"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"exec"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start"},
		},
		Process: ecs.Process{
			Executable: "/bin/ls",
			Args:       []string{"/bin/ls"},
		},
	}

	exec2Time := time.Now()
	exec2 := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &exec2Time,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_exec"},
				MatchedSelectors: []string{"selector2"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"exec"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start"},
		},
		Process: ecs.Process{
			Executable: "/bin/ls",
		},
	}

	expected := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &exec1Time,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_exec"},
				MatchedSelectors: []string{"selector1", "selector2"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"exec", "exec"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start"},
		},
		Process: ecs.Process{
			Executable: "/bin/ls",
		},
	}

	expected.Process.Previous = append(expected.Process.Previous, previousProcess{
		Executable: "/bin/ls",
		Args:       []string{"/bin/ls"},
	})

	actual := mockBurstFilter.mergeProcessDocuments(
		&docWithMeta{doc: &exec1},
		&docWithMeta{doc: &exec2},
	)
	assert.Equal(t, &expected, actual.doc)
}

func TestLongLivingProcessesAreMerged(t *testing.T) {
	pid := uint32(123)

	forkTime := time.Now()
	fork := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &forkTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_fork"},
				MatchedSelectors: []string{"selector1", "selector2"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"fork"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start"},
		},
		Process: ecs.Process{
			PID:        pid,
			Executable: "/bin/bash",
			Args:       []string{"/bin/bash", "-something"},
		},
	}

	execTime := time.Now()
	exec := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &execTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_exec"},
				MatchedSelectors: []string{"selector3"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"exec"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"start"},
		},
		Process: ecs.Process{
			PID:        pid,
			Executable: "/bin/ls",
			Name:       "ls",
		},
	}

	exitTime := time.Now()
	exit := es.ProcessDocument{
		CommonFields: es.CommonFields{
			Base: ecs.Base{
				Timestamp: &exitTime,
			},
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"kprobe__taskstats_exit"},
				MatchedSelectors: []string{"selector3"},
			},
		},
		Event: ecs.Event{
			Action:   []string{"end"},
			Category: "process",
			Kind:     "event",
			Type:     []string{"end"},
		},
		Process: ecs.Process{
			PID:        pid,
			Executable: "/bin/ls",
			ExitCode:   &exitCode,
		},
	}

	period := 50 * time.Millisecond
	mockBF := newProcessBurstFilter(period, log.New(log.Options{Testing: true}), newMockES())

	// There's no way to write this test such that it relies on the run loop in
	// the burst filter and is not subject to a race between us checking the
	// presence of a document in mockBF.documents and the document being sent.
	// This test _will_ flake if that is done.
	//
	// We instead call the same function called by the run loop
	// (scanAndSendDocuments) after waiting > mockBF.period (which should cause
	// buffered documents to be sent). This is less clean as it relies more on
	// the implementation, but isn't flaky.

	// Add a fork document: expect it to be unsent
	mockBF.addDocument(&fork)
	assert.False(t, mockBF.documents[pid].sent)

	time.Sleep(2 * period)
	mockBF.scanAndSendDocuments()

	// Expect the previously added document to be sent after the period duration
	assert.True(t, mockBF.documents[pid].sent)

	// Add an exec document: expect it to be merged with the previously added fork and
	// be marked as unsent
	mockBF.addDocument(&exec)
	assert.False(t, mockBF.documents[pid].sent)

	time.Sleep(2 * period)
	mockBF.scanAndSendDocuments()

	// Expect the previously merged document to be sent after the period duration
	assert.True(t, mockBF.documents[pid].sent)

	// Add an exit document: expect it to be merged with the previously merged document and
	// be sent ASAP. Expect the document cache to be empty for this PID.
	mockBF.addDocument(&exit)
	_, ok := mockBF.documents[pid]
	assert.False(t, ok)
}
