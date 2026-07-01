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
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBoolWithoutDontCareMaps(t *testing.T) {
	sm := NewSelMapsBoolWithoutDontCare(newTestBoolMap(t))

	assertBoolMapWithoutDontCareContents(t, sm, emptyBitset)

	assert.Nil(t, sm.Fill(0, true))
	assert.Nil(t, sm.Fill(1, true))
	assert.Nil(t, sm.Fill(3, true))
	assertBoolMapWithoutDontCareContents(t, sm, newBitset(0, 1, 3))

	assert.Nil(t, sm.Cleanup())
	assertBoolMapWithoutDontCareContents(t, sm, emptyBitset)
}

func TestBoolMaps(t *testing.T) {
	sm := NewSelMapsBool(newTestBoolMap(t), newTestBoolMap(t))

	assertBoolMapContents(t, sm, emptyBitset, emptyBitset)

	valTrue := true
	valFalse := false
	assert.Nil(t, sm.Fill(0, &valTrue))
	assert.Nil(t, sm.Fill(1, &valTrue))
	assert.Nil(t, sm.Fill(2, nil))
	assert.Nil(t, sm.Fill(3, &valTrue))
	assert.Nil(t, sm.Fill(4, nil))
	assert.Nil(t, sm.Fill(5, &valFalse))
	assert.Nil(t, sm.Fill(6, nil))

	assertBoolMapContents(t, sm, newBitset(0, 1, 3), newBitset(2, 4, 6))

	assert.Nil(t, sm.Cleanup())
	assertBoolMapContents(t, sm, emptyBitset, emptyBitset)
}

func TestEnumMaps(t *testing.T) {
	dcm, m := newTestEnumMaps(t)
	sm := NewSelMapsEnum(m, dcm)

	empty := make(map[uint32]bitset, 0)
	assertEnumMapContents(t, sm, empty, emptyBitset)

	assert.Nil(t, sm.Fill(0, []uint32{1}))
	assert.Nil(t, sm.Fill(1, []uint32{1, 2, 3}))
	assert.Nil(t, sm.Fill(3, []uint32{4, 5, 6}))
	assert.Nil(t, sm.Fill(4, []uint32{}))
	assert.Nil(t, sm.Fill(5, []uint32{}))
	assertEnumMapContents(
		t,
		sm,
		map[uint32]bitset{
			1: newBitset(0, 1),
			2: newBitset(1),
			3: newBitset(1),
			4: newBitset(3),
			5: newBitset(3),
			6: newBitset(3),
		},
		newBitset(4, 5),
	)

	assert.Nil(t, sm.Cleanup())
	assertEnumMapContents(t, sm, empty, emptyBitset)
}

func TestStringMaps(t *testing.T) {
	dcm, m := newTestStringMaps(t)
	sm := NewSelMapsString(m, dcm)

	empty := make(map[string]bitset, 0)
	assertStringMapContents(t, sm, empty, emptyBitset)

	assert.Nil(t, sm.Fill(0, []string{"a"}))
	assert.Nil(t, sm.Fill(1, []string{"a", "b", "c"}))
	assert.Nil(t, sm.Fill(3, []string{"d", "e", "f"}))
	assert.Nil(t, sm.Fill(4, []string{}))
	assert.Nil(t, sm.Fill(5, []string{}))
	assertStringMapContents(
		t,
		sm,
		map[string]bitset{
			"a": newBitset(0, 1),
			"b": newBitset(1),
			"c": newBitset(1),
			"d": newBitset(3),
			"e": newBitset(3),
			"f": newBitset(3),
		},
		newBitset(4, 5),
	)

	assert.Nil(t, sm.Cleanup())
	assertStringMapContents(t, sm, empty, emptyBitset)
}

func TestStringWcMaps(t *testing.T) {
	dcm, m, wcm := newTestStringWcMaps(t)
	sm := NewSelMapsStringWc(m, wcm, dcm)

	empty := make(map[string]bitset, 0)
	assertStringWcMapContents(t, sm, empty, empty, emptyBitset)

	assert.Nil(t, sm.Fill(0, []string{"a"}))
	assert.Nil(t, sm.Fill(1, []string{"a", "b", "c", "c*"}))
	assert.Nil(t, sm.Fill(3, []string{"d", "e*", "f*"}))
	assert.Nil(t, sm.Fill(4, []string{}))
	assert.Nil(t, sm.Fill(5, []string{}))
	assertStringWcMapContents(
		t,
		sm,
		map[string]bitset{
			"a": newBitset(0, 1),
			"b": newBitset(1),
			"c": newBitset(1),
			"d": newBitset(3),
		},
		map[string]bitset{
			"c": newBitset(1),
			"e": newBitset(3),
			"f": newBitset(3),
		},
		newBitset(4, 5),
	)

	assert.Nil(t, sm.Cleanup())
	assertStringWcMapContents(t, sm, empty, empty, emptyBitset)
}

func TestPathMaps(t *testing.T) {
	dcm, fixed, single, recur := newTestPathMaps(t)
	sm := NewSelMapsPath(recur, single, fixed, dcm)

	empty := make(map[string]bitset, 0)
	assertPathMapContents(t, sm, empty, empty, empty, emptyBitset)

	assert.Nil(t, sm.Fill(0, []string{"a"}))
	assert.Nil(t, sm.Fill(1, []string{"a", "b", "c", "c/*", "c/**"}))
	assert.Nil(t, sm.Fill(3, []string{"d", "e/*", "f/**"}))
	assert.Nil(t, sm.Fill(4, []string{}))
	assert.Nil(t, sm.Fill(5, []string{}))
	assertPathMapContents(
		t,
		sm,
		map[string]bitset{
			"a": newBitset(0, 1),
			"b": newBitset(1),
			"c": newBitset(1),
			"d": newBitset(3),
		},
		map[string]bitset{
			"c": newBitset(1),
			"e": newBitset(3),
		},
		map[string]bitset{
			"c": newBitset(1),
			"f": newBitset(3),
		},
		newBitset(4, 5),
	)

	assert.Nil(t, sm.Cleanup())
	assertPathMapContents(t, sm, empty, empty, empty, emptyBitset)
}

func TestSerialize(t *testing.T) {
	tests := []struct {
		name        string
		obj         any
		size        int
		expected    []byte
		expectedErr string
	}{
		{
			"uint32 basic",
			uint32(1),
			5,
			[]byte{1, 0, 0, 0, 0},
			"",
		},
		{
			"empty string",
			"",
			5,
			[]byte{0, 0, 0, 0, 0},
			"",
		},
		{
			"string",
			"a",
			5,
			[]byte{0x61, 0, 0, 0, 0},
			"",
		},
		{
			"big string",
			"aaaaaaa",
			5,
			[]byte{},
			"error serializing, object is larger than 5",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := serialize(tt.obj, tt.size)
			if err != nil {
				assert.EqualError(t, err, tt.expectedErr)
				return
			}
			assert.Nil(t, err)
			assert.Equal(t, tt.expected, out)
		})
	}
}
