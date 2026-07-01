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

package processtests

import (
	"context"
	"os"
	"os/exec"
	"path"
	"testing"
	"time"

	"github.com/elastic/cloud-defend/modules/es"
	"github.com/elastic/cloud-defend/pkg/ecs"
	"github.com/elastic/cloud-defend/test/integration/tests/testutils"

	"github.com/stretchr/testify/suite"
)

type ProcessAlertTestSuite struct {
	suite.Suite
	ms                  *testutils.MessageService
	K8sMaster           string
	KubeConfig          string
	existingFilePath    string
	messageQueueTimeout time.Duration
	sleepTime           time.Duration
}

func TestProcessAlertTests(t *testing.T) {
	testSuite := new(ProcessAlertTestSuite)
	testSuite.existingFilePath = "/usr/bin/w"
	testSuite.messageQueueTimeout = 20 * time.Second
	testSuite.sleepTime = 3 * time.Second
	suite.Run(t, testSuite)
}

func (suite *ProcessAlertTestSuite) SetupSuite() {
	suite.T().Log("starting processtests")
	ms := testutils.NewMessageService(&suite.Suite)
	ms.Ctx, ms.Cancel = context.WithCancel(context.TODO())
	go ms.Start()
	suite.ms = ms

	// As this test runs in a container, the filepath is the in-container filepath
	err := testutils.LoadInClusterConfigMap("/configmaps/alert-fork-and-exec.yml")
	suite.Nil(err)

	time.Sleep(suite.sleepTime)
}

func (suite *ProcessAlertTestSuite) TearDownSuite() {
	suite.ms.Stop()
	time.Sleep(suite.sleepTime)
}

func (suite *ProcessAlertTestSuite) TestForkAlert() {
	cmd := exec.Command(suite.existingFilePath) // /usr/bin/w
	err := cmd.Start()
	suite.Nil(err)

	pid := cmd.Process.Pid

	err = cmd.Wait()
	suite.Nil(err)

	testBinPath, err := os.Executable()
	suite.Nil(err)

	expectedDoc := es.ProcessDocument{
		CommonFields: es.CommonFields{
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_fork"},
				MatchedSelectors: []string{"match_test_bin"},
			},
		},
		Event: ecs.Event{
			Category: "process",
			Kind:     "alert",
			Type:     []string{"start"},
			Action:   []string{"fork"},
		},
		Process: ecs.Process{
			Name:       path.Base(testBinPath),
			Executable: testBinPath,
			PID:        uint32(pid),
		},
	}

	suite.True(testutils.FindMatchingProcessDocumentInQueue(suite.T(), suite.ms, expectedDoc), "Didn't receive an ECS doc that matches expected!")
}

func (suite *ProcessAlertTestSuite) TestExecAlert() {
	cmd := exec.Command(suite.existingFilePath) // /usr/bin/w
	err := cmd.Run()
	suite.Nil(err)

	expectedDoc := es.ProcessDocument{
		Event: ecs.Event{
			Category: "process",
			Kind:     "alert",
			Type:     []string{"start"},
			Action:   []string{"exec"},
		},
		Process: ecs.Process{
			Name:       path.Base(suite.existingFilePath),
			Executable: suite.existingFilePath,
		},
	}
	suite.True(testutils.FindMatchingProcessDocumentInQueue(suite.T(), suite.ms, expectedDoc), "Didn't receive an ECS doc that matches expected!")
}
