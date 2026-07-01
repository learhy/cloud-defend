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

package main

import (
	_ "embed"
	"fmt"
	"os"
	"strings"
	"text/template"
	"unicode"

	"gopkg.in/yaml.v3"
)

//go:embed policy.tmpl
var goPolicyTmpl string

//go:embed state.tmpl
var goStateTmpl string

//go:embed policymaps.tmpl
var cTmpl string

type LowerCamelIdentifier string

type LowerCamelIdentifierWithFieldGetter struct {
	Name   LowerCamelIdentifier `yaml:"name"`
	Getter string               `yaml:"getter"`
}

func (f LowerCamelIdentifier) ToSnake() string {
	ret := ""
	for _, c := range f {
		if unicode.IsUpper(c) {
			ret += "_" + strings.ToLower(string(c))
		} else {
			ret += string(c)
		}
	}

	return ret
}

func (f LowerCamelIdentifier) ToUpperCamel() string {
	return strings.ToUpper(string(string(f)[0])) + string(f)[1:]
}

type selectorFields struct {
	BoolWithoutDontCare []LowerCamelIdentifier `yaml:"boolWithoutDontCare"`
	Bool                []LowerCamelIdentifier `yaml:"bool"`
	Enum                []struct {
		Name   LowerCamelIdentifier   `yaml:"name"`
		Values []LowerCamelIdentifier `yaml:"values"`
	}
	String   []LowerCamelIdentifier `yaml:"string"`
	StringWc []LowerCamelIdentifier `yaml:"stringWildCard"`
	Path     []LowerCamelIdentifier `yaml:"path"`
}

type stateMaps struct {
	String      []LowerCamelIdentifierWithFieldGetter `yaml:"string"`
	StringSet   []LowerCamelIdentifierWithFieldGetter `yaml:"stringSet"`
	StringArray []LowerCamelIdentifierWithFieldGetter `yaml:"stringArray"`
}

type state struct {
	PerContainer stateMaps `yaml:"perContainer"`
	PerNode      stateMaps `yaml:"perNode"`
}

type generatorInput struct {
	FileSelectorFields                  selectorFields         `yaml:"fileSelectorFields"`
	ProcessSelectorFields               selectorFields         `yaml:"processSelectorFields"`
	State                               state                  `yaml:"state"`
	FileSelectorExclusiveIdentifiers    []LowerCamelIdentifier `yaml:"fileSelectorExclusiveIdentifiers"`
	ProcessSelectorExclusiveIdentifiers []LowerCamelIdentifier `yaml:"processSelectorExclusiveIdentifiers"`
}

func runTemplate(path string, name string, tmpl string, in *generatorInput) error {
	out, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer out.Close()

	cTmpl, err := template.New(name).Parse(tmpl)
	if err != nil {
		return err
	}

	return cTmpl.Execute(out, in)
}

func readGeneratorInput(filePath string) (*generatorInput, error) {
	yamlBytes, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}

	var gi generatorInput
	err = yaml.Unmarshal(yamlBytes, &gi)
	if err != nil {
		return nil, err
	}

	return &gi, nil
}

func main() {
	if len(os.Args) != 5 {
		fmt.Fprintf(os.Stderr, "Usage: %s <input yaml> <output go policy code> <output go state code> <output c>\n", os.Args[0])
		os.Exit(1)
	}

	in, err := readGeneratorInput(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Could not read input yaml: %v", err)
		os.Exit(1)
	}

	if err := runTemplate(os.Args[2], "outputGoPolicy", goPolicyTmpl, in); err != nil {
		fmt.Fprintf(os.Stderr, "Could not run go policy code generator: %v", err)
		os.Exit(1)
	}
	fmt.Printf("Wrote userspace Go policy code to %s\n", os.Args[2])

	if err := runTemplate(os.Args[3], "outputGoState", goStateTmpl, in); err != nil {
		fmt.Fprintf(os.Stderr, "Could not run go state code generator: %v", err)
		os.Exit(1)
	}
	fmt.Printf("Wrote userspace Go state code to %s\n", os.Args[3])

	if err := runTemplate(os.Args[4], "outputC", cTmpl, in); err != nil {
		fmt.Fprintf(os.Stderr, "Could not run C code generator: %v", err)
		os.Exit(1)
	}
	fmt.Printf("Wrote C policy code to %s\n", os.Args[4])
}
