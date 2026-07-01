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

package buildinfo

import (
	"strings"
	"sync"

	"github.com/elastic/cloud-defend/pkg/semver"
)

var (
	// These can't be bools unfortunately as --ldflags="-X ..." only supports
	// string variables
	devBuild           string
	debugLocal         string
	mockTransportBuild string

	versionString                 string // "8.9.0-a62247fs72"
	stackVersion                  string // "8.9.0"
	policySchemaVersion           string // "1.0.0"
	parsedStackVersionOnce        sync.Once
	parsedStackVersion            semver.Version // Version{8, 9, 0}
	parsedPolicySchemaVersionOnce sync.Once
	parsedPolicySchemaVersion     semver.Version
)

func VersionString() string {
	return versionString
}

func StackVersion(includePatch bool) string {
	parsedStackVersionOnce.Do(func() {
		v, err := semver.New(stackVersion)
		if err != nil {
			panic(err)
		}
		parsedStackVersion = v
	})
	return parsedStackVersion.StackVersionString(includePatch)
}

func SetPolicySchemaVersion(v semver.Version) {
	parsedPolicySchemaVersionOnce.Do(func() {
		parsedPolicySchemaVersion = v
	})
}

func PolicySchemaVersion() semver.Version {
	parsedPolicySchemaVersionOnce.Do(func() {
		v, err := semver.New(policySchemaVersion)
		if err != nil {
			panic(err)
		}
		parsedPolicySchemaVersion = v
	})
	return parsedPolicySchemaVersion
}

func DevBuild() bool {
	return strings.EqualFold(devBuild, "true")
}

func DebugLocal() bool {
	return strings.EqualFold(debugLocal, "true")
}

func MockTransportBuild() bool {
	return strings.EqualFold(mockTransportBuild, "true")
}
