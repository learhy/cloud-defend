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

package semver

import (
	"fmt"
	"strconv"
	"strings"
)

type Version struct {
	Major, Minor, Patch int
}

func (v Version) String() string {
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

func (v Version) StackVersionString(includePatch bool) string {
	if v.Major == 0 {
		return "current"
	}
	if includePatch {
		return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	}
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}

func New(version string) (Version, error) {
	var (
		v     Version
		parts = strings.Split(version, ".")
	)
	if len(parts) == 1 && parts[0] == "" {
		return v, nil
	}

	major, err := strconv.ParseUint(parts[0], 10, 0)
	if err != nil {
		return v, fmt.Errorf("parse version: bad major: %s", version)
	}
	v.Major = int(major)
	if len(parts) == 1 {
		return v, nil
	}

	minor, err := strconv.ParseUint(parts[1], 10, 0)
	if err != nil {
		return v, fmt.Errorf("parse version: bad minor: %s", version)
	}
	v.Minor = int(minor)
	if len(parts) == 2 {
		return v, nil
	}

	patch, err := strconv.ParseUint(parts[2], 10, 0)
	if err != nil {
		return v, fmt.Errorf("parse version: bad patch: %s", version)
	}
	v.Patch = int(patch)

	return v, nil
}
