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

	"github.com/stretchr/testify/assert"
)

func TestContainerInfoFromCGroupPath(t *testing.T) {
	var (
		systemdPodID        = "fa296f72_8720_4598_af65_2be73e3e3224"
		systemdPodIDShort   = "fa296f7287204598af652be73e3e3224"
		expectedPodID       = "fa296f7287204598af652be73e3e3224"
		expectedContainerID = "d12fe576354a1805165303a4e34a69e5fe8db791ceb7e545f17811d1fbfba68f"
	)

	tests := []struct {
		name string
		path string
	}{
		{
			"burstable",
			"/kubepods/burstable/pod" + expectedPodID + "/" + expectedContainerID,
		},
		{
			"besteffort",
			"/kubepods/besteffort/pod" + expectedPodID + "/" + expectedContainerID,
		},
		{
			"guaranteed",
			"/kubepods/pod" + expectedPodID + "/" + expectedContainerID,
		},
		{
			"systemd burstable",
			"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + systemdPodID + ".slice/cri-containerd-" + expectedContainerID + ".scope",
		},
		{
			"systemd besteffort",
			"/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod" + systemdPodID + ".slice/cri-containerd-" + expectedContainerID + ".scope",
		},
		{
			"systemd guaranteed",
			"/kubepods.slice/kubepods-pod" + systemdPodID + ".slice/cri-containerd-" + expectedContainerID + ".scope",
		},
		{
			"systemd 1.26",
			"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + systemdPodIDShort + ".slice/cri-containerd-" + expectedContainerID + ".scope",
		},
		{
			"systemd 1.26 other",
			"/../../kubepods-burstable-pod" + systemdPodID + ".slice/cri-containerd-" + expectedContainerID + ".scope",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			podID, containerID, err := splitCgroupPath(tt.path)
			assert.Nil(t, err)
			assert.Equal(t, expectedPodID, podID)
			assert.Equal(t, expectedContainerID, containerID)
		})
	}
}
