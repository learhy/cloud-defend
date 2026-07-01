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
	"github.com/cilium/ebpf/rlimit"
	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
)

type bitset map[int]struct{}

var (
	zero                uint32 = 0
	reasonablyHighValue uint32 = 20
	emptyBitset         bitset = newBitset()
)

func newBitset(indexes ...int) bitset {
	b := make(bitset, len(indexes))
	for _, i := range indexes {
		b[i] = struct{}{}
	}
	return b
}

func assertBitset(t *testing.T, n int64, b bitset) {
	for i := 0; i < 64; i++ {
		_, expected := b[i]
		assert.Equal(t, expected, (n>>i)&1 == 1)
	}
}

func mustSerialize(t *testing.T, obj any, size int) []byte {
	b, err := serialize(obj, size)
	assert.Nil(t, err)
	return b
}

func newTestArrayMap(t *testing.T, keySize, valueSize, maxEntries uint32) *ebpf.Map {
	assert.Nil(t, rlimit.RemoveMemlock())
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.Array,
		KeySize:    keySize,
		ValueSize:  valueSize,
		MaxEntries: maxEntries,
	})
	assert.Nil(t, err)
	t.Cleanup(func() { m.Close() })
	return m
}

func newTestHashMap(t *testing.T, keySize, valueSize, maxEntries uint32) *ebpf.Map {
	assert.Nil(t, rlimit.RemoveMemlock())
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.Hash,
		KeySize:    keySize,
		ValueSize:  valueSize,
		MaxEntries: maxEntries,
	})
	assert.Nil(t, err)
	t.Cleanup(func() { m.Close() })
	return m
}

func newTestHashOfMapsMap(t *testing.T, keySize uint32, innerMap *ebpf.MapSpec, maxEntries uint32) *ebpf.Map {
	assert.Nil(t, rlimit.RemoveMemlock())
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.HashOfMaps,
		KeySize:    keySize,
		InnerMap:   innerMap,
		MaxEntries: maxEntries,
	})
	assert.Nil(t, err)
	t.Cleanup(func() { m.Close() })
	return m
}

func newTestBoolMap(t *testing.T) *ebpf.Map {
	return newTestArrayMap(t, 4, 8, 1)
}

func newTestEnumMaps(t *testing.T) (*ebpf.Map, *ebpf.Map) {
	return newTestArrayMap(t, 4, 8, 1), // dcm
		newTestHashMap(t, 4, 8, reasonablyHighValue) // m
}

func newTestStringMaps(t *testing.T) (*ebpf.Map, *ebpf.Map) {
	return newTestArrayMap(t, 4, 8, 1), // dcm
		newTestHashMap(t, 64, 8, reasonablyHighValue) // m
}

func newTestStringWcMaps(t *testing.T) (*ebpf.Map, *ebpf.Map, *ebpf.Map) {
	return newTestArrayMap(t, 4, 8, 1), // dcm
		newTestHashMap(t, 64, 8, reasonablyHighValue), // m
		newTestHashMap(t, 64, 8, reasonablyHighValue) // wcm
}

func newTestPathMaps(t *testing.T) (*ebpf.Map, *ebpf.Map, *ebpf.Map, *ebpf.Map) {
	return newTestArrayMap(t, 4, 8, 1), // dcm
		newTestHashMap(t, 64, 8, reasonablyHighValue), // fixed
		newTestHashMap(t, 64, 8, reasonablyHighValue), // single
		newTestHashMap(t, 64, 8, reasonablyHighValue) // recur
}

func newTestUUIDToStringMaps(t *testing.T) *ebpf.Map {
	return newTestHashMap(t, 8, 8, reasonablyHighValue)
}

func newTestMapOfMaps(t *testing.T, innerSpec *ebpf.MapSpec) *ebpf.Map {
	return newTestHashOfMapsMap(t, 8, innerSpec, reasonablyHighValue)
}

func assertBoolMapWithoutDontCareContents(t *testing.T, m selMapsBoolWithoutDontCare, expectedBitset bitset) {
	var n int64
	assert.Nil(t, m.m.Lookup(&zero, &n))
	assertBitset(t, n, expectedBitset)
}

func assertBoolMapContents(t *testing.T, m selMapsBool, expectedBitset bitset, expectedDontCare bitset) {
	var n int64
	assert.Nil(t, m.m.Lookup(&zero, &n))
	assertBitset(t, n, expectedBitset)

	assert.Nil(t, m.dcm.Lookup(&zero, &n))
	assertBitset(t, n, expectedDontCare)
}

func assertEnumMapContents(t *testing.T, m selMapsEnum, expectedBitsetsByIndex map[uint32]bitset, expectedDontcare bitset) {
	var n int64

	for key, expectedBitset := range expectedBitsetsByIndex {
		assert.Nil(t, m.m.Lookup(&key, &n))
		assertBitset(t, n, expectedBitset)
	}

	assert.Nil(t, m.dcm.Lookup(&zero, &n))
	assertBitset(t, n, expectedDontcare)
}

func assertStringMapContents(t *testing.T, m selMapsString, expectedBitsetsByIndex map[string]bitset, expectedDontcare bitset) {
	var n int64

	for key, expectedBitset := range expectedBitsetsByIndex {
		assert.Nil(t, m.m.Lookup(mustSerialize(t, key, 64), &n))
		assertBitset(t, n, expectedBitset)
	}

	assert.Nil(t, m.dcm.Lookup(&zero, &n))
	assertBitset(t, n, expectedDontcare)
}

func assertStringWcMapContents(
	t *testing.T,
	m selMapsStringWc,
	expectedBitsetsByIndex map[string]bitset,
	expectedWcBitsetsByIndex map[string]bitset,
	expectedDontcare bitset,
) {
	var n int64

	for key, expectedBitset := range expectedBitsetsByIndex {
		assert.Nil(t, m.m.Lookup(mustSerialize(t, key, 64), &n))
		assertBitset(t, n, expectedBitset)
	}
	for key, expectedBitset := range expectedWcBitsetsByIndex {
		assert.Nil(t, m.wcm.Lookup(mustSerialize(t, key, 64), &n))
		assertBitset(t, n, expectedBitset)
	}

	assert.Nil(t, m.dcm.Lookup(&zero, &n))
	assertBitset(t, n, expectedDontcare)
}

func assertPathMapContents(
	t *testing.T,
	m selMapsPath,
	expectedFixedBitsetsByIndex map[string]bitset,
	expectedSingleBitsetsByIndex map[string]bitset,
	expectedRecurBitsetsByIndex map[string]bitset,
	expectedDontcare bitset,
) {
	var n int64

	for key, expectedBitset := range expectedFixedBitsetsByIndex {
		assert.Nil(t, m.fixed.Lookup(mustSerialize(t, key, 64), &n))
		assertBitset(t, n, expectedBitset)
	}
	for key, expectedBitset := range expectedSingleBitsetsByIndex {
		assert.Nil(t, m.single.Lookup(mustSerialize(t, key, 64), &n))
		assertBitset(t, n, expectedBitset)
	}
	for key, expectedBitset := range expectedRecurBitsetsByIndex {
		assert.Nil(t, m.recur.Lookup(mustSerialize(t, key, 64), &n))
		assertBitset(t, n, expectedBitset)
	}

	assert.Nil(t, m.dcm.Lookup(&zero, &n))
	assertBitset(t, n, expectedDontcare)
}

func assertCtrStateStringContents(t *testing.T, m ctrStateString, expectedContent map[string]string) {
	var k, v string
	content := make(map[string]string)

	it := m.Iterate()
	for it.Next(&k, &v) {
		content[k] = v
	}

	if !cmp.Equal(content, expectedContent) {
		t.Fatalf("unexpected map content: %v", cmp.Diff(content, expectedContent))
	}
}

func assertCtrStateStringSetContents(t *testing.T, m ctrStateStringSet, expectedContent map[string]sort.StringSlice) {
	var (
		k, k2, v2 string
		inner     *ebpf.Map
	)
	content := make(map[string]sort.StringSlice)

	it := m.Iterate()
	for it.Next(&k, &inner) {
		it2 := inner.Iterate()
		for it2.Next(&k2, &v2) {
			content[k] = append(content[k], k2)
		}
		content[k].Sort()
	}

	if !cmp.Equal(content, expectedContent) {
		t.Fatalf("unexpected map content: %v", cmp.Diff(content, expectedContent))
	}
}

func assertCtrStateStringArrayContents(t *testing.T, m ctrStateStringArray, expectedContent map[string]sort.StringSlice) {
	var (
		k, k2, v2 string
		inner     *ebpf.Map
	)
	content := make(map[string]sort.StringSlice)

	it := m.Iterate()
	for it.Next(&k, &inner) {
		it2 := inner.Iterate()
		for it2.Next(&k2, &v2) {
			// If this element is an empty string, there are no more items
			if v2[0] != '\x00' {
				content[k] = append(content[k], v2)
			}
		}
	}

	if !cmp.Equal(content, expectedContent) {
		t.Fatalf("unexpected map content: %v", cmp.Diff(content, expectedContent))
	}
}

func assertNodeStateStringContents(t *testing.T, m nodeStateString, expected string) {
	var actual string
	err := m.Lookup(uint32(0), &actual)
	assert.Nil(t, err)

	if !cmp.Equal(expected, actual) {
		t.Fatalf("unexpected map content: %v", cmp.Diff(actual, expected))
	}
}
