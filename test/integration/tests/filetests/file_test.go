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

package filetests

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/elastic/cloud-defend/modules/es"
	"github.com/elastic/cloud-defend/pkg/ecs"
	"github.com/elastic/cloud-defend/test/integration/tests/testutils"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/suite"
)

type TestSuite struct {
	suite.Suite

	ms *testutils.MessageService

	K8sMaster  string
	KubeConfig string
}

const (
	filePath         = "/usr/bin/foo"
	existingFilePath = "/usr/bin/w"
)

func TestRunSuite(t *testing.T) {
	suite.Run(t, new(TestSuite))
}

func (suite *TestSuite) SetupSuite() {
	suite.T().Log("starting filetest")
	ms := testutils.NewMessageService(&suite.Suite)
	ms.Ctx, ms.Cancel = context.WithCancel(context.TODO())
	go ms.Start()
	suite.ms = ms

	// As this test runs in a container, the filepath is the in-container filepath
	err := testutils.LoadInClusterConfigMap("/configmaps/block-file-modify.yml")
	assert.Nil(suite.T(), err)

	time.Sleep(testutils.SleepTime)
}

func (suite *TestSuite) TearDownSuite() {
	suite.ms.Stop()
	time.Sleep(testutils.SleepTime)
}

func (suite *TestSuite) TestExecFileCreate() {
	file, err := os.OpenFile(filePath, os.O_CREATE|os.O_EXCL, 0o700)
	assert.NotNil(suite.T(), err, "executable file was unexpectedly created successfully")
	assert.True(suite.T(), errors.Is(err, os.ErrPermission))
	file.Close()

	defer func() {
		_ = os.Remove(filePath)
	}()

	expectedDoc := es.FileDocument{
		CommonFields: es.CommonFields{
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"lsm__path_mknod"},
				MatchedSelectors: []string{"match_usr_bin"},
			},
		},
		Event: ecs.Event{
			Category: "file",
			Kind:     "alert",
			Type:     []string{"denied"},
			Action:   []string{"creation"},
		},
		File: ecs.File{
			Name: "foo",
			Path: filePath,
		},
	}

	assert.True(suite.T(), testutils.FindMatchingFileDocumentInQueue(suite.T(), suite.ms, expectedDoc), "Didn't receive an ECS doc that matches expected!")
}

func (suite *TestSuite) TestExecFileRename() {
	req := suite.Require()

	tempDir := os.TempDir()
	tempFile, err := os.CreateTemp(tempDir, "tempBinary")
	req.Nil(err, "couldn't create temporary executable file")

	tempFilePath := tempFile.Name()
	defer func() {
		_ = os.Remove(tempFilePath)
	}()

	err = tempFile.Chmod(0o755)
	req.Nil(err, "couldn't change permissions of temporary executable file")

	err = tempFile.Close()
	req.Nil(err, "couldn't close temporary executable file")

	err = os.Rename(tempFilePath, filePath)
	req.NotNil(err, "executable was unexpectedly created")

	defer func() {
		_ = os.Remove(filePath)
	}()

	expectedDoc := es.FileDocument{
		CommonFields: es.CommonFields{
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"lsm__path_rename"},
				MatchedSelectors: []string{"match_usr_bin"},
			},
		},
		Event: ecs.Event{
			Category: "file",
			Kind:     "alert",
			Type:     []string{"denied"},
			Action:   []string{"rename"},
		},
		File: ecs.File{
			Name: "foo",
			Path: filePath,
		},
	}

	req.True(testutils.FindMatchingFileDocumentInQueue(suite.T(), suite.ms, expectedDoc), "Didn't receive an ECS doc that matches unexpected!")
}

func (suite *TestSuite) TestExecFileChmod() {
	req := suite.Require()

	file, err := os.OpenFile(filePath, os.O_CREATE|os.O_EXCL, 0o600)
	req.Nil(err, "couldn't create plain file")
	defer func() {
		_ = os.Remove(filePath)
	}()

	err = file.Chmod(0o755)
	req.NotNil(err, "executable was unexpectedly created")

	err = file.Close()
	req.Nil(err, "couldn't close file")

	expectedDoc := es.FileDocument{
		CommonFields: es.CommonFields{
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"lsm__path_chmod"},
				MatchedSelectors: []string{"match_usr_bin"},
			},
		},
		Event: ecs.Event{
			Category: "file",
			Kind:     "alert",
			Type:     []string{"denied"},
			Action:   []string{"modification"},
		},
		File: ecs.File{
			Name: "foo",
			Path: filePath,
		},
	}

	req.True(testutils.FindMatchingFileDocumentInQueue(suite.T(), suite.ms, expectedDoc), "Didn't receive an ECS doc that matches unexpected!")
}

func (suite *TestSuite) TestExecFileModify() {
	file, err := os.OpenFile(existingFilePath, os.O_APPEND|os.O_WRONLY, 0o644)
	assert.NotNil(suite.T(), err, "executable file was unexpectedly opened for write")
	file.Close()

	expectedDoc := es.FileDocument{
		CommonFields: es.CommonFields{
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"lsm__file_open"},
				MatchedSelectors: []string{"match_usr_bin"},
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
			Path: existingFilePath,
		},
	}
	assert.True(suite.T(), testutils.FindMatchingFileDocumentInQueue(suite.T(), suite.ms, expectedDoc), "Didn't receive an ECS doc that matches expected!")
}
