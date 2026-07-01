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

package fimtests

import (
	"context"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/suite"

	"github.com/elastic/cloud-defend/modules/es"
	"github.com/elastic/cloud-defend/pkg/ecs"
	"github.com/elastic/cloud-defend/test/integration/tests/testutils"
)

const (
	aPath               = "/usr/bin/a"
	bPath               = "/usr/bin/b"
	messageQueueTimeout = 20 * time.Second
	sleepTime           = 3 * time.Second
)

type TestSuite struct {
	suite.Suite

	aFile *os.File
	ms    *testutils.MessageService
}

func TestRunSuite(t *testing.T) {
	suite.Run(t, new(TestSuite))
}

func (suite *TestSuite) SetupSuite() {
	f, err := os.Create(aPath)
	assert.Nil(suite.T(), err)
	suite.aFile = f

	err = testutils.LoadInClusterConfigMap("/configmaps/fim.yml")
	assert.Nil(suite.T(), err)

	ms := testutils.NewMessageService(&suite.Suite)
	ms.Ctx, ms.Cancel = context.WithCancel(context.TODO())
	go ms.Start()

	suite.ms = ms
	time.Sleep(sleepTime)
}

func (suite *TestSuite) TearDownSuite() {
	time.Sleep(sleepTime)
	suite.aFile.Close()
	suite.ms.Stop()
}

func (suite *TestSuite) TestCreateFile() {
	f, err := os.Create(bPath)
	assert.NotNil(suite.T(), err, "file was unexpectedly created")
	f.Close()

	expectedDoc := es.FileDocument{
		CommonFields: es.CommonFields{
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"lsm__path_mknod"},
				MatchedSelectors: []string{"match_usr_bin_b"},
			},
		},
		Event: ecs.Event{
			Category: "file",
			Kind:     "alert",
			Type:     []string{"denied"},
			Action:   []string{"creation"},
		},
		File: ecs.File{
			Name: "b",
			Path: bPath,
		},
	}

	assert.True(suite.T(), testutils.FindMatchingFileDocumentInQueue(suite.T(), suite.ms, expectedDoc), "Didn't receive an ECS doc that matches unexpected!")
}

func (suite *TestSuite) TestModifyFileChmod() {
	err := syscall.Chmod(aPath, 0o755)
	assert.NotNil(suite.T(), err, "file was unexpectedly modified")

	expectedDoc := es.FileDocument{
		CommonFields: es.CommonFields{
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"lsm__path_chmod"},
				MatchedSelectors: []string{"match_usr_bin_a"},
			},
		},
		Event: ecs.Event{
			Category: "file",
			Kind:     "alert",
			Type:     []string{"denied"},
			Action:   []string{"modification"},
		},
		File: ecs.File{
			Name: "a",
			Path: aPath,
		},
	}

	assert.True(suite.T(), testutils.FindMatchingFileDocumentInQueue(suite.T(), suite.ms, expectedDoc), "Didn't receive an ECS doc that matches unexpected!")
}

func (suite *TestSuite) TestModifyFileTruncate() {
	err := suite.aFile.Truncate(1)
	assert.NotNil(suite.T(), err, "file was unexpectedly modified")

	expectedDoc := es.FileDocument{
		CommonFields: es.CommonFields{
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"lsm__path_truncate"},
				MatchedSelectors: []string{"match_usr_bin_a"},
			},
		},
		Event: ecs.Event{
			Category: "file",
			Kind:     "alert",
			Type:     []string{"denied"},
			Action:   []string{"modification"},
		},
		File: ecs.File{
			Name: "a",
			Path: aPath,
		},
	}

	assert.True(suite.T(), testutils.FindMatchingFileDocumentInQueue(suite.T(), suite.ms, expectedDoc), "Didn't receive an ECS doc that matches unexpected!")
}

func (suite *TestSuite) TestDeleteFile() {
	err := os.Remove(aPath)
	assert.NotNil(suite.T(), err, "file was unexpectedly deleted")

	expectedDoc := es.FileDocument{
		CommonFields: es.CommonFields{
			CloudDefend: ecs.CloudDefend{
				HookPoint:        []string{"lsm__path_unlink"},
				MatchedSelectors: []string{"match_usr_bin_a"},
			},
		},
		Event: ecs.Event{
			Category: "file",
			Kind:     "alert",
			Type:     []string{"denied"},
			Action:   []string{"deletion"},
		},
		File: ecs.File{
			Name: "a",
			Path: aPath,
		},
	}

	assert.True(suite.T(), testutils.FindMatchingFileDocumentInQueue(suite.T(), suite.ms, expectedDoc), "Didn't receive an ECS doc that matches unexpected!")
}
