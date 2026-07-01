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
	"fmt"

	"github.com/cilium/ebpf"
)

type ctrStateString struct {
	*ebpf.Map
}

type ctrStateStringSet struct {
	*ebpf.Map
	innerSpec *ebpf.MapSpec
}

type ctrStateStringArray struct {
	*ebpf.Map
	innerSpec *ebpf.MapSpec
}

type nodeStateString struct {
	*ebpf.Map
}

type trackedUUIDs struct {
	*ebpf.Map
}

func newCtrStateString(m *ebpf.Map) ctrStateString {
	return ctrStateString{m}
}

func newCtrStateStringSet(m *ebpf.Map, iSpec *ebpf.MapSpec) ctrStateStringSet {
	return ctrStateStringSet{m, iSpec}
}

func newCtrStateStringArray(m *ebpf.Map, iSpec *ebpf.MapSpec) ctrStateStringArray {
	return ctrStateStringArray{m, iSpec}
}

func newNodeStateString(m *ebpf.Map) nodeStateString {
	return nodeStateString{m}
}

func (m ctrStateString) addMapping(uuid string, val any) error {
	key, err := serialize(uuid, int(m.KeySize()))
	if err != nil {
		return fmt.Errorf("serialize ctrStateString map key: %v", err)
	}

	value, err := serialize(val, int(m.ValueSize()))
	if err != nil {
		return fmt.Errorf("serialize ctrStateString value: %v", err)
	}

	if err := m.Put(key, value); err != nil {
		return fmt.Errorf("update ctrStateString map: %v", err)
	}

	return nil
}

func (m ctrStateString) deleteMapping(uuid string) error {
	key, err := serialize(uuid, int(m.KeySize()))
	if err != nil {
		return fmt.Errorf("serialize ctrStateString key: %v", err)
	}

	if err := m.Delete(key); err != nil {
		return fmt.Errorf("map delete: %v", err)
	}

	return nil
}

func (m ctrStateStringSet) addMapping(uuid string, vals []string) error {
	uuidKey, err := serialize(uuid, int(m.KeySize()))
	if err != nil {
		return fmt.Errorf("serialize ctrStateStringSet key: %v", err)
	}

	innerSpec := m.innerSpec.Copy()
	for _, val := range vals {
		innerKey, err := serialize(val, int(innerSpec.KeySize))
		if err != nil {
			return fmt.Errorf("serialize inner map key: %v", err)
		}

		innerSpec.Contents = append(
			innerSpec.Contents,
			ebpf.MapKV{Key: innerKey, Value: uint8(1)},
		)
	}

	innerMap, err := ebpf.NewMap(innerSpec)
	if err != nil {
		return fmt.Errorf("create map: %v", err)
	}

	if err := m.Put(uuidKey, innerMap); err != nil {
		return fmt.Errorf("map put: %v", err)
	}

	return nil
}

func (m ctrStateStringSet) deleteMapping(uuid string) error {
	uuidKey, err := serialize(uuid, int(m.KeySize()))
	if err != nil {
		return fmt.Errorf("serialize ctrStateStringSet key: %v", err)
	}

	if err := m.Delete(uuidKey); err != nil {
		return fmt.Errorf("map delete: %v", err)
	}

	return nil
}

func (m ctrStateStringArray) addMapping(uuid string, vals []string) error {
	uuidKey, err := serialize(uuid, int(m.KeySize()))
	if err != nil {
		return fmt.Errorf("serialize ctrStateStringArray key: %v", err)
	}

	innerSpec := m.innerSpec.Copy()
	for i, val := range vals {
		innerKey, err := serialize(uint32(i), int(innerSpec.KeySize))
		if err != nil {
			return fmt.Errorf("serialize inner map key: %v", err)
		}

		innerVal, err := serialize(val, int(innerSpec.ValueSize))
		if err != nil {
			return fmt.Errorf("serialize inner map value: %v", err)
		}

		innerSpec.Contents = append(
			innerSpec.Contents,
			ebpf.MapKV{Key: innerKey, Value: innerVal},
		)
	}

	innerMap, err := ebpf.NewMap(innerSpec)
	if err != nil {
		return fmt.Errorf("create map: %v", err)
	}

	if err := m.Put(uuidKey, innerMap); err != nil {
		return fmt.Errorf("map put: %v", err)
	}

	return nil
}

func (m ctrStateStringArray) deleteMapping(uuid string) error {
	uuidKey, err := serialize(uuid, int(m.KeySize()))
	if err != nil {
		return fmt.Errorf("serialize ctrStateStringArray key: %v", err)
	}

	if err := m.Delete(uuidKey); err != nil {
		return fmt.Errorf("map delete: %v", err)
	}

	return nil
}

func (m nodeStateString) updateMapping(val string) error {
	key := uint32(0)
	value, err := serialize(val, int(m.ValueSize()))
	if err != nil {
		return fmt.Errorf("serialize nodeStateString value: %v", err)
	}

	if err := m.Put(key, value); err != nil {
		return fmt.Errorf("map put: %v", err)
	}

	return nil
}
