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

package sensor

import (
	"sort"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"
)

func TestCtrStateString(t *testing.T) {
	m := newTestUUIDToStringMaps(t)
	sm := newCtrStateString(m)

	assertCtrStateStringContents(t, sm, map[string]string{})

	assert.Nil(t, sm.addMapping("00000001", "test1234"))
	assert.Nil(t, sm.addMapping("00000002", "test5678"))

	assertCtrStateStringContents(t, sm, map[string]string{"00000001": "test1234", "00000002": "test5678"})

	assert.Nil(t, sm.deleteMapping("00000001"))

	assertCtrStateStringContents(t, sm, map[string]string{"00000002": "test5678"})
}

func TestCtrStateStringSet(t *testing.T) {
	innerSpec := &ebpf.MapSpec{
		Type:       ebpf.Hash,
		KeySize:    8,
		ValueSize:  1,
		MaxEntries: reasonablyHighValue,
	}
	m := newTestMapOfMaps(t, innerSpec)
	sm := newCtrStateStringSet(m, innerSpec)

	assertCtrStateStringSetContents(t, sm, map[string]sort.StringSlice{})

	assert.Nil(t, sm.addMapping("00000001", []string{"1-test-0", "1-test-1"}))
	assert.Nil(t, sm.addMapping("00000002", []string{"2-test-0", "2-test-1"}))

	assertCtrStateStringSetContents(t, sm, map[string]sort.StringSlice{
		"00000001": {"1-test-0", "1-test-1"},
		"00000002": {"2-test-0", "2-test-1"},
	})

	assert.Nil(t, sm.deleteMapping("00000001"))

	assertCtrStateStringSetContents(t, sm, map[string]sort.StringSlice{
		"00000002": {"2-test-0", "2-test-1"},
	})
}

func TestCtrStateStringArray(t *testing.T) {
	innerSpec := &ebpf.MapSpec{
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  8,
		MaxEntries: reasonablyHighValue,
	}

	m := newTestMapOfMaps(t, innerSpec)
	sm := newCtrStateStringArray(m, innerSpec)

	assertCtrStateStringArrayContents(t, sm, map[string]sort.StringSlice{})

	assert.Nil(t, sm.addMapping("00000001", []string{"1-test-1", "2-test-2"}))
	assert.Nil(t, sm.addMapping("00000002", []string{"3-test-3", "4-test-4"}))

	assertCtrStateStringArrayContents(t, sm, map[string]sort.StringSlice{
		"00000001": {"1-test-1", "2-test-2"},
		"00000002": {"3-test-3", "4-test-4"},
	})
}

func TestNodeStateString(t *testing.T) {
	m := newTestArrayMap(t, 4, 8, 1)
	sm := newNodeStateString(m)

	assertNodeStateStringContents(t, sm, "\x00\x00\x00\x00\x00\x00\x00\x00")

	assert.Nil(t, sm.updateMapping("00000000"))
	assertNodeStateStringContents(t, sm, "00000000")

	assert.Nil(t, sm.updateMapping("00000001"))
	assertNodeStateStringContents(t, sm, "00000001")

	assert.Nil(t, sm.updateMapping("abcdefgh"))
	assertNodeStateStringContents(t, sm, "abcdefgh")
}
