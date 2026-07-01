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

package containerimagetests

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
	"github.com/stretchr/testify/assert"

	"github.com/stretchr/testify/suite"
)

const (
	filePath            = "/usr/bin/foo"
	existingExecPath    = "/usr/bin/w"
	lsPath              = "/usr/bin/ls"
	pwdPath             = "/usr/bin/pwd"
	existingLibFilePath = "/usr/lib/os-release"
	messageQueueTimeout = 20 * time.Second
	sleepTime           = 3 * time.Second
)

type TestSuite struct {
	suite.Suite

	ms *testutils.MessageService
}

func TestRunSuite(t *testing.T) {
	suite.Run(t, new(TestSuite))
}

func (suite *TestSuite) SetupSuite() {
	// As this test runs in a container, the filepath is the in-container filepath
	err := testutils.LoadInClusterConfigMap("/configmaps/container-image.yml")
	assert.Nil(suite.T(), err)
	ms := testutils.NewMessageService(&suite.Suite)
	ms.Ctx, ms.Cancel = context.WithCancel(context.TODO())
	go ms.Start()

	suite.ms = ms
	time.Sleep(sleepTime)
}

func (suite *TestSuite) TearDownSuite() {
	time.Sleep(sleepTime)
	suite.ms.Stop()
}

func (suite *TestSuite) TestMatchFileContainerImageName() {
	file, err := os.OpenFile(existingExecPath, os.O_APPEND|os.O_WRONLY, 0o644)
	assert.NotNil(suite.T(), err, "executable file was unexpectedly opened for write")
	file.Close()

	imageNameLong, _, imageTag := testutils.GetContainerImageStrings()

	expectedDoc := es.FileDocument{
		CommonFields: es.CommonFields{
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"lsm__file_open"},
				MatchedSelectors: []string{"match_container_image_name", "match_container_image_name_long", "match_container_image_tag"},
			},
		},
		Event: ecs.Event{
			Category: "file",
			Kind:     "alert",
			Type:     []string{"denied"},
			Action:   []string{"open"},
		},
		File: ecs.File{
			Name: "w",
			Path: existingExecPath,
		},
	}

	expectedDoc.Container.Image.Tag = imageTag
	expectedDoc.Container.Image.Name = imageNameLong

	assert.True(suite.T(), testutils.FindMatchingFileDocumentInQueue(suite.T(), suite.ms, expectedDoc), "Didn't receive an ECS doc that matches unexpected!")
}

func (suite *TestSuite) TestDontMatchFileContainerImage() {
	file, err := os.OpenFile(existingLibFilePath, os.O_APPEND|os.O_WRONLY, 0o644)
	assert.Nil(suite.T(), err, "file was not opened for write")
	file.Close()

	expectedDoc := es.FileDocument{
		Event: ecs.Event{
			Category: "file",
			Kind:     "alert",
			Type:     []string{"denied"},
			Action:   []string{"open"},
		},
		File: ecs.File{
			Name: "os-release",
			Path: existingLibFilePath,
		},
	}

	assert.False(suite.T(), testutils.FindMatchingFileDocumentInQueue(suite.T(), suite.ms, expectedDoc), "Received an unexpected ECS doc that matches!")
}

func (suite *TestSuite) TestMatchProcessContainerImage() {
	cmd := exec.Command(lsPath) // /usr/bin/ls
	err := cmd.Run()
	suite.Nil(err)

	imageNameLong, _, imageTag := testutils.GetContainerImageStrings()

	expectedDoc := es.ProcessDocument{
		CommonFields: es.CommonFields{
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"tracepoint__sched_process_exec"},
				MatchedSelectors: []string{"match_container_image_name", "match_container_image_name_long", "match_container_image_tag"},
			},
		},
		Event: ecs.Event{
			Category: "process",
			Kind:     "alert",
			Type:     []string{"start"},
			Action:   []string{"exec"},
		},
		Process: ecs.Process{
			Name:       path.Base(lsPath),
			Executable: lsPath,
		},
	}
	expectedDoc.Container.Image.Tag = imageTag
	expectedDoc.Container.Image.Name = imageNameLong

	assert.True(suite.T(), testutils.FindMatchingProcessDocumentInQueue(suite.T(), suite.ms, expectedDoc), "Didn't receive an ECS doc that matches unexpected!")
}

func (suite *TestSuite) TestDontMatchProcessContainerImage() {
	cmd := exec.Command(pwdPath) // /usr/bin/pwd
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
			Name:       path.Base(pwdPath),
			Executable: pwdPath,
		},
	}

	assert.False(suite.T(), testutils.FindMatchingProcessDocumentInQueue(suite.T(), suite.ms, expectedDoc), "Received an unexpected ECS doc that matches!")
}
