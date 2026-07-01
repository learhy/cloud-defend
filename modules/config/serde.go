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

package config

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"unsafe"

	"github.com/elastic/elastic-agent-libs/logp"
	"github.com/santhosh-tekuri/jsonschema/v5"
	yaml "gopkg.in/yaml.v3"

	"github.com/elastic/cloud-defend/pkg/buildinfo"
	"github.com/elastic/cloud-defend/pkg/semver"
)

const schemaURL = "schema.json"

var (
	ErrIncompatibleVersion = errors.New("policy schema version is incompatible")
	ErrIgnoreNewPolicy     = errors.New("already running with a working policy")
)

//go:embed policy-schema.json
var schemaB []byte

var schemaCompiler struct {
	once   sync.Once
	schema *jsonschema.Schema
	err    error
}

func (p *PolicyConfig) UnmarshalYAML(value *yaml.Node) error {
	schemaCompiler.once.Do(func() {
		compiler := jsonschema.NewCompiler()

		err := compiler.AddResource(schemaURL, bytes.NewReader(schemaB))
		if err != nil {
			schemaCompiler.err = fmt.Errorf("add schema resource: %v", err)
			return
		}
		schema, err := compiler.Compile("schema.json")
		if err != nil {
			schemaCompiler.err = fmt.Errorf("compile jsonschema: %v", err)
			return
		}
		schemaCompiler.schema = schema
	})
	if schemaCompiler.err != nil {
		return schemaCompiler.err
	}

	var (
		version semver.Version
		v       struct {
			Version string `yaml:"version"`
		}
		err error
	)
	if err = value.Decode(&v); err != nil {
		return fmt.Errorf("decode version: %v", err)
	}
	if v.Version == "" {
		// Keep the current schema backward compatible for non-versioned schemas
		version, _ = semver.New("1.0.0")
	} else {
		version, err = semver.New(v.Version)
		if err != nil {
			return fmt.Errorf("parse version: %v", err)
		}
	}

	// Validate policy schema version.
	//
	// A major change will put cloud-defend in an errored state.
	// A minor or patch change will output a warning log signaling certain features
	// may not work correctly.
	currentVersion := buildinfo.PolicySchemaVersion()
	if version.Major != currentVersion.Major {
		// There is no way to inject log.Logger here, use the logp global instance.
		logp.L().Errorf("policy version incompatible: current = %d.%d.%d, parsed = %d.%d.%d", currentVersion.Major, currentVersion.Minor, currentVersion.Patch, version.Major, version.Minor, version.Patch)

		// Only go in failed state if schema version is higher, there's a possibility newer cloud-defend supports older schemas
		if version.Major > currentVersion.Major {
			if firstConfigApplied {
				logp.L().Errorf("cloud-defend is already running with a working policy")
				return ErrIgnoreNewPolicy
			}
			return ErrIncompatibleVersion
		}
	}
	if version.Minor != currentVersion.Minor {
		// Minor version differs. Policy parsing should not break but some features might not work.
		logp.L().Warnf("policy schema minor version is different, some features may not work: current = %d.%d.%d, parsed = %d.%d.%d", currentVersion.Major, currentVersion.Minor, currentVersion.Patch, version.Major, version.Minor, version.Patch)
	}
	if version.Patch != currentVersion.Patch {
		// Patch version differs. Everything should still work properly, debug log just in case.
		logp.L().Debugf("policy schema patch version is different: current = %d.%d.%d, parsed = %d.%d.%d", currentVersion.Major, currentVersion.Minor, currentVersion.Patch, version.Major, version.Minor, version.Patch)
	}

	var raw any
	if err := value.Decode(&raw); err != nil {
		return fmt.Errorf("yaml decode: %v", err)
	}
	if err := schemaCompiler.schema.Validate(raw); err != nil {
		return fmt.Errorf("validate schema: %v", err)
	}

	// This creates a type that is identical in structure to the Policy type, but with no name
	// so it won't create an infinite loop if we unmarshal into it from within `UnmarshalYAML()`
	anonymousPolicyStructType := reflect.StructOf(reflect.VisibleFields(reflect.TypeOf(PolicyConfig{})))
	// Create an aliasing pointer to the actual Policy but with the anonymous equivalent type created on the line above
	erasure := reflect.NewAt(anonymousPolicyStructType, unsafe.Pointer(p))
	// Unmarshal into the Policy with the default unmarshalling behaviour as if we didn't implement `UnmarshalYAML()`
	if err := value.Decode(erasure.Elem().Addr().Interface()); err != nil {
		return fmt.Errorf("yaml decode: %v", err)
	}

	if err := p.File.Validate(); err != nil {
		return fmt.Errorf("validate file policy namespace: %v", err)
	}

	if err := p.Process.Validate(); err != nil {
		return fmt.Errorf("validate process policy namespace: %v", err)
	}

	return nil
}

func validateSliceLengths(s []string, maxLen int) error {
	for _, el := range s {
		if len(el) > maxLen {
			return fmt.Errorf("element %s is longer than %d chars (%d)", el, maxLen, len(el))
		}
	}
	return nil
}

func (pa *PolicyAction) UnmarshalYAML(value *yaml.Node) error {
	switch value.Value {
	case "alert":
		*pa = Alert
	case "block":
		*pa = Block
	case "log":
		*pa = Log
	default:
		return fmt.Errorf("invalid PolicyAction: \"%s\"", value.Value)
	}
	return nil
}

func (pa *FilePolicyOperation) UnmarshalYAML(value *yaml.Node) error {
	switch value.Value {
	case "createExecutable":
		*pa = CreateExecutable
	case "modifyExecutable":
		*pa = ModifyExecutable
	case "createFile":
		*pa = CreateFile
	case "modifyFile":
		*pa = ModifyFile
	case "deleteFile":
		*pa = DeleteFile
	default:
		return fmt.Errorf("invalid FilePolicyOperation: \"%s\"", value.Value)
	}
	return nil
}

func (pa *ProcessPolicyOperation) UnmarshalYAML(value *yaml.Node) error {
	switch value.Value {
	case "fork":
		*pa = Fork
	case "exec":
		*pa = Exec
	default:
		return fmt.Errorf("invalid ProcessPolicyOperation: \"%s\"", value.Value)
	}
	return nil
}
