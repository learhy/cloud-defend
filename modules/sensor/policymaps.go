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
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/cilium/ebpf"
	"golang.org/x/exp/slices"

	"github.com/elastic/cloud-defend/modules/config"
	"github.com/elastic/cloud-defend/pkg/endian"
)

type bitmapMap struct {
	*ebpf.Map
}

type dcBitmapMap struct {
	*ebpf.Map
}

type responseMap struct {
	*ebpf.Map
}

type selMapsBoolWithoutDontCare struct {
	m dcBitmapMap
}

type selMapsBool struct {
	m   dcBitmapMap
	dcm dcBitmapMap
}

type selMapsEnum struct {
	m   bitmapMap
	dcm dcBitmapMap
}

type selMapsString struct {
	m   bitmapMap
	dcm dcBitmapMap
}

type selMapsStringWc struct {
	m   bitmapMap
	wcm bitmapMap
	dcm dcBitmapMap
}

type selMapsPath struct {
	recur  bitmapMap
	single bitmapMap
	fixed  bitmapMap
	dcm    dcBitmapMap
}

func (m bitmapMap) cleanup() error {
	var k, v []byte

	it := m.Iterate()
	for it.Next(&k, &v) {
		if err := m.Delete(k); err != nil {
			return fmt.Errorf("delete map element: %v", err)
		}
	}

	return nil
}

func (m dcBitmapMap) cleanup() error {
	if err := m.Put(uint32(0), uint64(0)); err != nil {
		return fmt.Errorf("reset map element: %v", err)
	}
	return nil
}

func (m responseMap) cleanup() error {
	var k, v []byte

	empty, err := serialize("", int(m.ValueSize()))
	if err != nil {
		return fmt.Errorf("serialize empty response: %v", err)
	}

	it := m.Iterate()
	for it.Next(&k, &v) {
		if err := m.Put(&k, empty); err != nil {
			return fmt.Errorf("reset response map element: %v", err)
		}
	}

	return nil
}

func NewSelMapsBoolWithoutDontCare(m *ebpf.Map) selMapsBoolWithoutDontCare {
	return selMapsBoolWithoutDontCare{
		m: dcBitmapMap{m},
	}
}

func NewSelMapsBool(m *ebpf.Map, dcm *ebpf.Map) selMapsBool {
	return selMapsBool{
		m:   dcBitmapMap{m},
		dcm: dcBitmapMap{dcm},
	}
}

func NewSelMapsEnum(m *ebpf.Map, dcm *ebpf.Map) selMapsEnum {
	return selMapsEnum{
		m:   bitmapMap{m},
		dcm: dcBitmapMap{dcm},
	}
}

func NewSelMapsString(m *ebpf.Map, dcm *ebpf.Map) selMapsString {
	return selMapsString{
		m:   bitmapMap{m},
		dcm: dcBitmapMap{dcm},
	}
}

func NewSelMapsStringWc(m *ebpf.Map, wcm *ebpf.Map, dcm *ebpf.Map) selMapsStringWc {
	return selMapsStringWc{
		m:   bitmapMap{m},
		wcm: bitmapMap{wcm},
		dcm: dcBitmapMap{dcm},
	}
}

func NewSelMapsPath(recur *ebpf.Map, single *ebpf.Map, fixed *ebpf.Map, dcm *ebpf.Map) selMapsPath {
	return selMapsPath{
		recur:  bitmapMap{recur},
		single: bitmapMap{single},
		fixed:  bitmapMap{fixed},
		dcm:    dcBitmapMap{dcm},
	}
}

func NewResponseMap(m *ebpf.Map) responseMap {
	return responseMap{m}
}

func serialize(obj any, bufferSize int) ([]byte, error) {
	bin := &bytes.Buffer{}
	switch v := obj.(type) {
	case string:
		bin.WriteString(v)
	default:
		if err := binary.Write(bin, endian.Native, v); err != nil {
			return nil, err
		}
	}

	// Pad out the rest with nulls
	l := bin.Len()
	if l > bufferSize {
		return nil, fmt.Errorf("error serializing, object is larger than %v", bufferSize)
	}
	bin.Write(bytes.Repeat([]byte{0}, bufferSize-l))

	return bin.Bytes(), nil
}

func (m dcBitmapMap) setBit(selectorI int) error {
	var selectorBitset int64
	err := m.Lookup(uint32(0), &selectorBitset)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("map lookup: %v", err)
	}

	selectorBitset |= 1 << selectorI
	if err := m.Put(uint32(0), selectorBitset); err != nil {
		return fmt.Errorf("map put: %v", err)
	}

	return nil
}

func (m bitmapMap) setBit(selectorI int, key any) error {
	keyBytes, err := serialize(key, int(m.KeySize()))
	if err != nil {
		return fmt.Errorf("serialize selector: %v", err)
	}

	var selectorBitset int64
	err = m.Lookup(keyBytes, &selectorBitset)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("map lookup: %v", err)
	}

	selectorBitset |= 1 << selectorI
	if err := m.Put(keyBytes, selectorBitset); err != nil {
		return fmt.Errorf("map put: %v", err)
	}

	return nil
}

func (m selMapsPath) Fill(i int, items []string) error {
	if len(items) == 0 {
		// No items, update dontcare bitmap
		if err := m.dcm.setBit(i); err != nil {
			return fmt.Errorf("fill dontcare item path map: %v", err)
		}
		return nil
	}

	for _, path := range items {
		var mp bitmapMap
		if strings.HasSuffix(path, "**") {
			mp = m.recur
			path = strings.TrimSuffix(path, "/**")
		} else if strings.HasSuffix(path, "*") {
			mp = m.single
			path = strings.TrimSuffix(path, "/*")
		} else {
			mp = m.fixed
		}

		if err := mp.setBit(i, path); err != nil {
			return fmt.Errorf("update path map: %v", err)
		}
	}

	return nil
}

func (m selMapsPath) Cleanup() error {
	if err := m.fixed.cleanup(); err != nil {
		return fmt.Errorf("cleanup fixed path map: %v", err)
	}
	if err := m.single.cleanup(); err != nil {
		return fmt.Errorf("cleanup single path map: %v", err)
	}
	if err := m.recur.cleanup(); err != nil {
		return fmt.Errorf("cleanup recur path map: %v", err)
	}
	if err := m.dcm.cleanup(); err != nil {
		return fmt.Errorf("cleanup dc path map: %v", err)
	}
	return nil
}

func (m selMapsStringWc) Fill(selectorI int, items []string) error {
	if len(items) == 0 {
		// No items, update dontcare bitmap
		if err := m.dcm.setBit(selectorI); err != nil {
			return fmt.Errorf("fill dontcare item string wc map: %v", err)
		}
		return nil
	}

	// Item was included for this selector, update fixed or wildcard bitmap
	// depending on whether or not the item ends with *
	for _, item := range items {
		var mp bitmapMap
		if strings.HasSuffix(item, "*") {
			item = strings.TrimSuffix(item, "*")
			mp = m.wcm
		} else {
			mp = m.m
		}

		if err := mp.setBit(selectorI, item); err != nil {
			return fmt.Errorf("fill item string wc map: %v", err)
		}
	}

	return nil
}

func (m selMapsStringWc) Cleanup() error {
	if err := m.m.cleanup(); err != nil {
		return fmt.Errorf("cleanup m string wc map: %v", err)
	}
	if err := m.wcm.cleanup(); err != nil {
		return fmt.Errorf("cleanup wcm string wc map: %v", err)
	}
	if err := m.dcm.cleanup(); err != nil {
		return fmt.Errorf("cleanup dc string wc map: %v", err)
	}
	return nil
}

func (m selMapsEnum) Fill(selectorI int, items []uint32) error {
	if len(items) == 0 {
		// No items, update dontcare bitmap
		if err := m.dcm.setBit(selectorI); err != nil {
			return fmt.Errorf("fill dontcare enum item map: %v", err)
		}
		return nil
	}

	for _, item := range items {
		if err := m.m.setBit(selectorI, item); err != nil {
			return fmt.Errorf("fill item enum map: %v", err)
		}
	}

	return nil
}

func (m selMapsEnum) Cleanup() error {
	if err := m.m.cleanup(); err != nil {
		return fmt.Errorf("cleanup m enum map: %v", err)
	}
	if err := m.dcm.cleanup(); err != nil {
		return fmt.Errorf("cleanup dc enum map: %v", err)
	}
	return nil
}

func (m selMapsString) Fill(selectorI int, items []string) error {
	if len(items) == 0 {
		// No items, update dontcare bitmap
		if err := m.dcm.setBit(selectorI); err != nil {
			return fmt.Errorf("fill dontcare item string map: %v", err)
		}
		return nil
	}

	for _, item := range items {
		if err := m.m.setBit(selectorI, item); err != nil {
			return fmt.Errorf("fill item string map: %v", err)
		}
	}

	return nil
}

func (m selMapsString) Cleanup() error {
	if err := m.m.cleanup(); err != nil {
		return fmt.Errorf("cleanup m string map: %v", err)
	}
	if err := m.dcm.cleanup(); err != nil {
		return fmt.Errorf("cleanup dc string map: %v", err)
	}
	return nil
}

func (m selMapsBoolWithoutDontCare) Fill(selectorI int, set bool) error {
	if set {
		if err := m.m.setBit(selectorI); err != nil {
			return fmt.Errorf("fill item bool without dontcare map: %v", err)
		}
	}
	return nil
}

func (m selMapsBoolWithoutDontCare) Cleanup() error {
	if err := m.m.cleanup(); err != nil {
		return fmt.Errorf("cleanup m without dontcare bool map: %v", err)
	}
	return nil
}

func (m selMapsBool) Fill(selectorI int, set *bool) error {
	// set is nil when the flag is not specified, and true/false when specified
	// in the policy.
	if set == nil {
		if err := m.dcm.setBit(selectorI); err != nil {
			return fmt.Errorf("fill dontcare bool item map: %v", err)
		}
		return nil
	} else if *set {
		if err := m.m.setBit(selectorI); err != nil {
			return fmt.Errorf("fill bool map: %v", err)
		}
		return nil
	}

	return nil
}

func (m selMapsBool) Cleanup() error {
	if err := m.m.cleanup(); err != nil {
		return fmt.Errorf("cleanup m bool map: %v", err)
	}
	if err := m.dcm.cleanup(); err != nil {
		return fmt.Errorf("cleanup dc bool map: %v", err)
	}
	return nil
}

func (m responseMap) AddFile(response config.ResponseConfig, selectorsBeginIndex int, selectors []config.FileSelectorConfig, responseIndex int) error {
	resp := m.prepResponse(response)

	for i, sel := range selectors {
		if slices.Contains(response.Match, sel.Name) {
			resp.Match |= 1 << (i + selectorsBeginIndex)
		}
	}

	for i, sel := range selectors {
		if slices.Contains(response.Exclude, sel.Name) {
			resp.Exclude |= 1 << (i + selectorsBeginIndex)
		}
	}

	return m.Put(uint32(responseIndex), resp)
}

func (m responseMap) AddProcess(response config.ResponseConfig, selectorsBeginIndex int, selectors []config.ProcessSelectorConfig, responseIndex int) error {
	resp := m.prepResponse(response)

	for i, sel := range selectors {
		if slices.Contains(response.Match, sel.Name) {
			resp.Match |= 1 << (i + selectorsBeginIndex)
		}
	}

	for i, sel := range selectors {
		if slices.Contains(response.Exclude, sel.Name) {
			resp.Exclude |= 1 << (i + selectorsBeginIndex)
		}
	}

	return m.Put(uint32(responseIndex), resp)
}

func (m responseMap) prepResponse(response config.ResponseConfig) bpfResponse {
	var resp bpfResponse
	for _, action := range response.Actions {
		switch action {
		case config.Block:
			resp.Actions |= uint32(bpfPolicyActionBlock)
		case config.Alert:
			resp.Actions |= uint32(bpfPolicyActionAlert)
		case config.Log:
			resp.Actions |= uint32(bpfPolicyActionLog)
		}
	}
	return resp
}
