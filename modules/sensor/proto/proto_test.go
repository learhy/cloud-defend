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

package proto

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elastic/cloud-defend/pkg/endian"
	"github.com/elastic/cloud-defend/pkg/log"
)

var logger = log.New(log.Options{Testing: true})

func writeEventHdr(w *bufio.Writer, meta Meta) {
	_ = binary.Write(w, endian.Native, meta.Type)
	_ = binary.Write(w, endian.Native, meta.TimestampNs)
	_ = binary.Write(w, endian.Native, meta.HookPoint)
	_ = binary.Write(w, endian.Native, meta.SelMatched)
	_ = binary.Write(w, endian.Native, meta.Log)
	_ = binary.Write(w, endian.Native, meta.Alert)
	_ = binary.Write(w, endian.Native, meta.Block)
}

func writePidInfo(w *bufio.Writer, pids PidInfo) {
	_ = binary.Write(w, endian.Native, pids.StartTimeNs)
	_ = binary.Write(w, endian.Native, pids.Tid)
	_ = binary.Write(w, endian.Native, pids.Tgid)
	_ = binary.Write(w, endian.Native, pids.Vpid)
	_ = binary.Write(w, endian.Native, pids.Ppid)
	_ = binary.Write(w, endian.Native, pids.Pgid)
	_ = binary.Write(w, endian.Native, pids.Sid)
}

func writeCredInfo(w *bufio.Writer, creds CredInfo) {
	_ = binary.Write(w, endian.Native, creds.Ruid)
	_ = binary.Write(w, endian.Native, creds.Rgid)
	_ = binary.Write(w, endian.Native, creds.Euid)
	_ = binary.Write(w, endian.Native, creds.Egid)
	_ = binary.Write(w, endian.Native, creds.Suid)
	_ = binary.Write(w, endian.Native, creds.Sgid)
	_ = binary.Write(w, endian.Native, creds.CapPermitted)
	_ = binary.Write(w, endian.Native, creds.CapEffective)
}

func writeTtyDev(w *bufio.Writer, tty TtyDev) {
	_ = binary.Write(w, endian.Native, tty.Minor)
	_ = binary.Write(w, endian.Native, tty.Major)
	_ = binary.Write(w, endian.Native, tty.Winsize.Rows)
	_ = binary.Write(w, endian.Native, tty.Winsize.Cols)
	_ = binary.Write(w, endian.Native, tty.Termios.CIflag)
	_ = binary.Write(w, endian.Native, tty.Termios.COflag)
	_ = binary.Write(w, endian.Native, tty.Termios.CLflag)
	_ = binary.Write(w, endian.Native, tty.Termios.CCflag)
}

func writeVarlenFields(w *bufio.Writer, varlen VarlenMap) {
	var size uint64 = 0
	fieldSizes := make(map[Field]uint32)
	for k, v := range varlen {
		size += 4 // `type`
		size += 4 // varlen_field `size`

		fieldSizes[k] = 0
		switch k {
		case Cwd, Filename, PidsSsCgroupPath:
			fieldSizes[k] += uint32(len(v.(string)))
			fieldSizes[k] += 1 // null terminator
		case Argv:
			for _, str := range v.([]string) {
				fieldSizes[k] += uint32(len(str))
				fieldSizes[k] += 1 // null terminator
			}
		case Env:
			for key, value := range v.(map[string]string) {
				fieldSizes[k] += uint32(len(key))
				fieldSizes[k] += 1 // equal sign
				fieldSizes[k] += uint32(len(value))
				fieldSizes[k] += 1 // null terminator
			}
		default:
			panic("unsupported varlen type")
		}

		size += uint64(fieldSizes[k])
	}

	start := varlenStart{
		nfields: uint32(len(varlen)),
		size:    size,
	}

	_ = binary.Write(w, endian.Native, start.nfields)
	_ = binary.Write(w, endian.Native, start.size)
	for k, v := range varlen {
		field := varlenField{
			typ:  k,
			size: fieldSizes[k],
		}

		_ = binary.Write(w, endian.Native, field.typ)
		_ = binary.Write(w, endian.Native, field.size)
		switch k {
		case Cwd, Filename, PidsSsCgroupPath:
			_, _ = w.WriteString(v.(string))
			_ = w.WriteByte(0)
		case Argv:
			for _, str := range v.([]string) {
				_, _ = w.WriteString(str)
				_ = w.WriteByte(0)
			}
		case Env:
			for key, value := range v.(map[string]string) {
				_, _ = w.WriteString(key)
				_ = w.WriteByte('=')
				_, _ = w.WriteString(value)
				_ = w.WriteByte(0)
			}
		default:
			panic("unsupported varlen type")
		}
	}
}

func writeProcessForkEvent(w *bufio.Writer, meta Meta, fork ProcessForkEvent) {
	varlen := make(VarlenMap)
	varlen[PidsSsCgroupPath] = fork.PidsSsCgroupPath

	writeEventHdr(w, meta)
	writePidInfo(w, fork.ParentPids)
	writePidInfo(w, fork.ChildPids)
	writeCredInfo(w, fork.Creds)
	writeVarlenFields(w, varlen)
}

func writeProcessExecEvent(w *bufio.Writer, meta Meta, exec ProcessExecEvent) {
	varlen := make(VarlenMap)
	varlen[Cwd] = exec.Cwd
	varlen[Argv] = exec.Argv
	varlen[Env] = exec.Env
	varlen[Filename] = exec.Filename
	varlen[PidsSsCgroupPath] = exec.PidsSsCgroupPath

	writeEventHdr(w, meta)
	writePidInfo(w, exec.Pids)
	writeCredInfo(w, exec.Creds)
	writeTtyDev(w, exec.CTty)
	writeVarlenFields(w, varlen)
}

func writeProcessSetsidEvent(w *bufio.Writer, meta Meta, setsid ProcessSetsidEvent) {
	varlen := make(VarlenMap)
	varlen[PidsSsCgroupPath] = setsid.PidsSsCgroupPath

	writeEventHdr(w, meta)
	writePidInfo(w, setsid.Pids)
	writeVarlenFields(w, varlen)
}

func writeProcessExitEvent(w *bufio.Writer, meta Meta, exit ProcessExitEvent) {
	varlen := make(VarlenMap)
	varlen[PidsSsCgroupPath] = exit.PidsSsCgroupPath

	writeEventHdr(w, meta)
	writePidInfo(w, exit.Pids)

	_ = binary.Write(w, endian.Native, exit.ExitCode)
	writeVarlenFields(w, varlen)
}

func writeFileCreateExecutableEvent(w *bufio.Writer, meta Meta, createExe FileCreateExecutableEvent) {
	varlen := make(VarlenMap)
	varlen[PidsSsCgroupPath] = createExe.PidsSsCgroupPath
	varlen[Filename] = createExe.Filename

	writeEventHdr(w, meta)
	writePidInfo(w, createExe.Pids)

	writeVarlenFields(w, varlen)
}

func writeFileModifyExecutableEvent(w *bufio.Writer, meta Meta, createExe FileModifyExecutableEvent) {
	varlen := make(VarlenMap)
	varlen[PidsSsCgroupPath] = createExe.PidsSsCgroupPath
	varlen[Filename] = createExe.Filename

	writeEventHdr(w, meta)
	writePidInfo(w, createExe.Pids)

	writeVarlenFields(w, varlen)
}

func writeFileCreateFileEvent(w *bufio.Writer, meta Meta, createExe FileCreateFileEvent) {
	varlen := make(VarlenMap)
	varlen[PidsSsCgroupPath] = createExe.PidsSsCgroupPath
	varlen[Filename] = createExe.Filename

	writeEventHdr(w, meta)
	writePidInfo(w, createExe.Pids)

	writeVarlenFields(w, varlen)
}

func writeFileModifyFileEvent(w *bufio.Writer, meta Meta, createExe FileModifyFileEvent) {
	varlen := make(VarlenMap)
	varlen[PidsSsCgroupPath] = createExe.PidsSsCgroupPath
	varlen[Filename] = createExe.Filename

	writeEventHdr(w, meta)
	writePidInfo(w, createExe.Pids)

	writeVarlenFields(w, varlen)
}

func writeFileDeleteFileEvent(w *bufio.Writer, meta Meta, createExe FileDeleteFileEvent) {
	varlen := make(VarlenMap)
	varlen[PidsSsCgroupPath] = createExe.PidsSsCgroupPath
	varlen[Filename] = createExe.Filename

	writeEventHdr(w, meta)
	writePidInfo(w, createExe.Pids)

	writeVarlenFields(w, varlen)
}

func TestDeserializePidInfo(t *testing.T) {
	expected := PidInfo{
		StartTimeNs: 1,
		Tid:         2,
		Tgid:        3,
		Ppid:        4,
		Pgid:        5,
		Sid:         6,
	}

	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	writePidInfo(w, expected)
	w.Flush()

	r := bytes.NewReader(buf.Bytes())
	var actual PidInfo
	assert.Nil(t, deserializePidInfo(r, &actual))
	assert.Equal(t, expected, actual)
	assert.Zero(t, r.Len())
}

func TestDeserializeCredInfo(t *testing.T) {
	expected := CredInfo{
		Ruid:         1,
		Rgid:         2,
		Euid:         3,
		Egid:         4,
		Suid:         5,
		Sgid:         6,
		CapPermitted: 0x000001ffffffffff,
		CapEffective: 0x000001ffffff0000,
	}

	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	writeCredInfo(w, expected)
	w.Flush()

	r := bytes.NewReader(buf.Bytes())
	var actual CredInfo
	assert.Nil(t, deserializeCredInfo(r, &actual))
	assert.Equal(t, expected, actual)
	assert.Zero(t, r.Len())
}

func TestDeserializeTtyDev(t *testing.T) {
	expected := TtyDev{
		Minor: 1,
		Major: 2,
		Winsize: TtyWinsize{
			Rows: 3,
			Cols: 4,
		},
		Termios: TtyTermios{
			CIflag: 5,
			COflag: 6,
			CLflag: 7,
			CCflag: 8,
		},
	}

	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	writeTtyDev(w, expected)
	w.Flush()

	r := bytes.NewReader(buf.Bytes())
	var actual TtyDev
	assert.Nil(t, deserializeTtyDev(r, &actual))
	assert.Equal(t, expected, actual)
	assert.Zero(t, r.Len())
}

func TestDeserializeVarlenStart(t *testing.T) {
	expected := varlenStart{
		nfields: 1,
		size:    2,
	}

	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	_ = binary.Write(w, endian.Native, expected.nfields)
	_ = binary.Write(w, endian.Native, expected.size)
	w.Flush()

	r := bytes.NewReader(buf.Bytes())
	actual, err := deserializeVarlenStart(r)
	assert.Nil(t, err)
	assert.Equal(t, expected, actual)
	assert.Zero(t, r.Len())
}

func TestDeserializeVarlenFieldHeader(t *testing.T) {
	expected := varlenField{
		typ:  Cwd,
		size: 1,
	}

	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	_ = binary.Write(w, endian.Native, expected.typ)
	_ = binary.Write(w, endian.Native, expected.size)
	w.Flush()

	r := bytes.NewReader(buf.Bytes())
	actual, err := deserializeVarlenFieldHeader(r)
	assert.Nil(t, err)
	assert.Equal(t, expected, actual)
	assert.Zero(t, r.Len())
}

func TestDeserializeVarlenString(t *testing.T) {
	expected := "test string"

	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	_, _ = w.WriteString(expected)
	_ = w.WriteByte(0)
	w.Flush()

	r := bytes.NewReader(buf.Bytes())
	actual, err := deserializeVarlenString(r, uint32(len(expected))+1)
	assert.Nil(t, err)
	assert.Equal(t, expected, actual)
	assert.Zero(t, r.Len())
}

func TestDeserializePidsSsCgroupPath(t *testing.T) {
	expected := "this is a pids_ss_cgroup_path"

	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	expectedVarlen := make(VarlenMap)
	expectedVarlen[PidsSsCgroupPath] = expected

	writeVarlenFields(w, expectedVarlen)
	w.Flush()

	r := bytes.NewReader(buf.Bytes())
	varlen, err := deserializeVarlenFields(r)
	assert.Nil(t, err)
	assert.Equal(t, expected, varlen[PidsSsCgroupPath].(string))
	assert.Zero(t, r.Len())
}

func TestDeserializeCwd(t *testing.T) {
	expected := "this is a cwd"

	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	expectedVarlen := make(VarlenMap)
	expectedVarlen[Cwd] = expected

	writeVarlenFields(w, expectedVarlen)
	w.Flush()

	r := bytes.NewReader(buf.Bytes())
	varlen, err := deserializeVarlenFields(r)
	assert.Nil(t, err)
	assert.Equal(t, expected, varlen[Cwd].(string))
	assert.Zero(t, r.Len())
}

func TestDeserializeArgv(t *testing.T) {
	expected := []string{"bash", "echo"}

	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	expectedVarlen := make(VarlenMap)
	expectedVarlen[Argv] = expected

	writeVarlenFields(w, expectedVarlen)
	w.Flush()

	r := bytes.NewReader(buf.Bytes())
	varlen, err := deserializeVarlenFields(r)
	assert.Nil(t, err)
	assert.Equal(t, expected, varlen[Argv].([]string))
	assert.Zero(t, r.Len())
}

func TestDeserializeEnv(t *testing.T) {
	expected := make(map[string]string)

	expected["TEST"] = "value"
	expected["SOME_OTHER"] = ""

	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	expectedVarlen := make(VarlenMap)
	expectedVarlen[Env] = expected

	writeVarlenFields(w, expectedVarlen)
	w.Flush()

	r := bytes.NewReader(buf.Bytes())
	varlen, err := deserializeVarlenFields(r)
	assert.Nil(t, err)
	assert.Equal(t, expected, varlen[Env].(map[string]string))
	assert.Zero(t, r.Len())
}

func TestDeserializeFilename(t *testing.T) {
	expected := "this is a filename"

	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	start := varlenStart{
		nfields: 1,
		size:    12 + uint64(len(expected)) + 1,
	}

	field := varlenField{
		typ:  Filename,
		size: uint32(len(expected)) + 1,
	}

	_ = binary.Write(w, endian.Native, start.nfields)
	_ = binary.Write(w, endian.Native, start.size)
	_ = binary.Write(w, endian.Native, field.typ)
	_ = binary.Write(w, endian.Native, field.size)
	_, _ = w.WriteString(expected)
	_ = w.WriteByte(0)
	w.Flush()

	r := bytes.NewReader(buf.Bytes())
	varlen, err := deserializeVarlenFields(r)
	assert.Nil(t, err)
	assert.Equal(t, expected, varlen[Filename].(string))
	assert.Zero(t, r.Len())
}

func TestDeserializeProcessForkEvent(t *testing.T) {
	meta := Meta{
		TimestampNs: 1,
		HookPoint:   TracepointSchedProcessFork,
		Log:         true,
		Alert:       false,
		Block:       false,
	}
	expected := ProcessForkEvent{
		ParentPids: PidInfo{
			StartTimeNs: 2,
			Tid:         3,
			Tgid:        4,
			Vpid:        5,
			Ppid:        6,
			Pgid:        7,
			Sid:         8,
		},
		ChildPids: PidInfo{
			StartTimeNs: 9,
			Tid:         10,
			Tgid:        11,
			Vpid:        12,
			Ppid:        13,
			Pgid:        14,
			Sid:         15,
		},
		Creds: CredInfo{
			Ruid:         8,
			Rgid:         9,
			Euid:         10,
			Egid:         11,
			Suid:         12,
			Sgid:         13,
			CapPermitted: 0x000001ffffffffff,
			CapEffective: 0x000001ffffff0000,
		},

		PidsSsCgroupPath: "cgroup path",
	}

	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	writeProcessForkEvent(w, meta, expected)
	w.Flush()

	actual, err := Deserialize(logger, buf.Bytes())
	assert.Nil(t, err)
	assert.Equal(t, Event{Meta: meta, Body: expected}, actual)
}

func TestDeserializeProcessSetsidEvent(t *testing.T) {
	meta := Meta{
		Type:        ProcessSetsid,
		TimestampNs: 1,
		HookPoint:   TracepointSyscallsSysExitSetsid,
		Log:         true,
		Alert:       false,
		Block:       false,
	}
	expected := ProcessSetsidEvent{
		Pids: PidInfo{
			StartTimeNs: 2,
			Tid:         3,
			Tgid:        4,
			Vpid:        5,
			Ppid:        6,
			Pgid:        7,
			Sid:         8,
		},
		PidsSsCgroupPath: "cgroup path",
	}

	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	writeProcessSetsidEvent(w, meta, expected)
	w.Flush()

	actual, err := Deserialize(logger, buf.Bytes())
	assert.Nil(t, err)
	assert.Equal(t, Event{Meta: meta, Body: expected}, actual)
}

func TestDeserializeProcessExitEvent(t *testing.T) {
	meta := Meta{
		Type:        ProcessExit,
		TimestampNs: 1,
		HookPoint:   KprobeTaskstatsExit,
		Log:         true,
		Alert:       false,
		Block:       false,
	}
	expected := ProcessExitEvent{
		Pids: PidInfo{
			StartTimeNs: 2,
			Tid:         3,
			Tgid:        4,
			Vpid:        5,
			Ppid:        6,
			Pgid:        7,
			Sid:         8,
		},
		ExitCode:         1,
		PidsSsCgroupPath: "cgroup path",
	}

	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	writeProcessExitEvent(w, meta, expected)
	w.Flush()

	actual, err := Deserialize(logger, buf.Bytes())
	assert.Nil(t, err)
	assert.Equal(t, Event{Meta: meta, Body: expected}, actual)
}

func TestDeserializeProcessExecEvent(t *testing.T) {
	meta := Meta{
		Type:        ProcessExec,
		TimestampNs: 1,
		HookPoint:   TracepointSchedProcessExec,
		Log:         true,
		Alert:       false,
		Block:       false,
	}
	expected := ProcessExecEvent{
		Pids: PidInfo{
			StartTimeNs: 2,
			Tid:         3,
			Tgid:        4,
			Vpid:        5,
			Ppid:        6,
			Pgid:        7,
			Sid:         8,
		},
		Creds: CredInfo{
			Ruid:         8,
			Rgid:         9,
			Euid:         10,
			Egid:         11,
			Suid:         12,
			Sgid:         13,
			CapPermitted: 0x000001ffffffffff,
			CapEffective: 0x000001ffffff0000,
		},
		CTty: TtyDev{
			Minor: 14,
			Major: 15,
			Winsize: TtyWinsize{
				Rows: 16,
				Cols: 17,
			},
			Termios: TtyTermios{
				CIflag: 18,
				COflag: 19,
				CLflag: 20,
				CCflag: 21,
			},
		},
		Cwd:  "cwd",
		Argv: []string{"some", "program"},
		Env: map[string]string{
			"MACHINE": "WHAT",
			"IS":      "FOO",
		},
		Filename:         "filename",
		PidsSsCgroupPath: "cgroup path",
	}

	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	writeProcessExecEvent(w, meta, expected)
	w.Flush()

	actual, err := Deserialize(logger, buf.Bytes())
	assert.Nil(t, err)
	assert.Equal(t, Event{Meta: meta, Body: expected}, actual)
}

func TestDeserializeFileCreateExecutableEvent(t *testing.T) {
	meta := Meta{
		Type:        FileCreateExecutable,
		TimestampNs: 1,
		HookPoint:   LsmPathChmod,
		Log:         true,
		Alert:       false,
		Block:       false,
	}
	expected := FileCreateExecutableEvent{
		Pids: PidInfo{
			StartTimeNs: 1,
			Tid:         2,
			Tgid:        3,
			Vpid:        4,
			Ppid:        5,
			Pgid:        6,
			Sid:         7,
		},
		PidsSsCgroupPath: "cgroup path",
		Filename:         "/some/file/path",
	}
	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	writeFileCreateExecutableEvent(w, meta, expected)
	w.Flush()

	actual, err := Deserialize(logger, buf.Bytes())
	assert.Nil(t, err)
	assert.Equal(t, Event{Meta: meta, Body: expected}, actual)
}

func TestDeserializeFileModifyExecutableEvent(t *testing.T) {
	meta := Meta{
		Type:        FileModifyExecutable,
		TimestampNs: 1,
		HookPoint:   LsmPathChmod,
		Log:         true,
		Alert:       false,
		Block:       false,
	}
	expected := FileModifyExecutableEvent{
		Pids: PidInfo{
			StartTimeNs: 1,
			Tid:         2,
			Tgid:        3,
			Vpid:        4,
			Ppid:        5,
			Pgid:        6,
			Sid:         7,
		},
		PidsSsCgroupPath: "cgroup path",
		Filename:         "/some/file/path",
	}
	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	writeFileModifyExecutableEvent(w, meta, expected)
	w.Flush()

	actual, err := Deserialize(logger, buf.Bytes())
	assert.Nil(t, err)
	assert.Equal(t, Event{Meta: meta, Body: expected}, actual)
}

func TestDeserializeFileCreateFileEvent(t *testing.T) {
	meta := Meta{
		Type:        FileCreateFile,
		TimestampNs: 1,
		HookPoint:   LsmPathChmod,
		Log:         true,
		Alert:       false,
		Block:       false,
	}
	expected := FileCreateFileEvent{
		Pids: PidInfo{
			StartTimeNs: 1,
			Tid:         2,
			Tgid:        3,
			Vpid:        4,
			Ppid:        5,
			Pgid:        6,
			Sid:         7,
		},
		PidsSsCgroupPath: "cgroup path",
		Filename:         "/some/file/path",
	}
	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	writeFileCreateFileEvent(w, meta, expected)
	w.Flush()

	actual, err := Deserialize(logger, buf.Bytes())
	assert.Nil(t, err)
	assert.Equal(t, Event{Meta: meta, Body: expected}, actual)
}

func TestDeserializeFileModifyFileEvent(t *testing.T) {
	meta := Meta{
		Type:        FileModifyFile,
		TimestampNs: 1,
		HookPoint:   LsmPathChmod,
		Log:         true,
		Alert:       false,
		Block:       false,
	}
	expected := FileModifyFileEvent{
		Pids: PidInfo{
			StartTimeNs: 1,
			Tid:         2,
			Tgid:        3,
			Vpid:        4,
			Ppid:        5,
			Pgid:        6,
			Sid:         7,
		},
		PidsSsCgroupPath: "cgroup path",
		Filename:         "/some/file/path",
	}
	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	writeFileModifyFileEvent(w, meta, expected)
	w.Flush()

	actual, err := Deserialize(logger, buf.Bytes())
	assert.Nil(t, err)
	assert.Equal(t, Event{Meta: meta, Body: expected}, actual)
}

func TestDeserializeFileDeleteFileEvent(t *testing.T) {
	meta := Meta{
		Type:        FileDeleteFile,
		TimestampNs: 1,
		HookPoint:   LsmPathChmod,
		Log:         true,
		Alert:       false,
		Block:       false,
	}
	expected := FileDeleteFileEvent{
		Pids: PidInfo{
			StartTimeNs: 1,
			Tid:         2,
			Tgid:        3,
			Vpid:        4,
			Ppid:        5,
			Pgid:        6,
			Sid:         7,
		},
		PidsSsCgroupPath: "cgroup path",
		Filename:         "/some/file/path",
	}
	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	writeFileDeleteFileEvent(w, meta, expected)
	w.Flush()

	actual, err := Deserialize(logger, buf.Bytes())
	assert.Nil(t, err)
	assert.Equal(t, Event{Meta: meta, Body: expected}, actual)
}

func FuzzDeserialize(f *testing.F) {
	buf := bytes.NewBuffer(nil)
	w := bufio.NewWriter(buf)

	meta := Meta{
		TimestampNs: 1,
		HookPoint:   TracepointSchedProcessFork,
		Log:         true,
		Alert:       false,
		Block:       false,
	}
	fork := ProcessForkEvent{
		ParentPids: PidInfo{
			StartTimeNs: 2,
			Tid:         3,
			Tgid:        4,
			Ppid:        5,
			Pgid:        6,
			Sid:         7,
		},
		ChildPids: PidInfo{
			StartTimeNs: 8,
			Tid:         9,
			Tgid:        10,
			Ppid:        11,
			Pgid:        12,
			Sid:         13,
		},

		PidsSsCgroupPath: "cgroup path",
	}

	meta2 := Meta{
		TimestampNs: 1,
		HookPoint:   TracepointSchedProcessExec,
		Log:         true,
		Alert:       false,
		Block:       false,
	}
	exec := ProcessExecEvent{
		Pids: PidInfo{
			StartTimeNs: 2,
			Tid:         3,
			Tgid:        4,
			Ppid:        5,
			Pgid:        6,
			Sid:         7,
		},
		Creds: CredInfo{
			Ruid:         8,
			Rgid:         9,
			Euid:         10,
			Egid:         11,
			Suid:         12,
			Sgid:         13,
			CapPermitted: 0x000001ffffffffff,
			CapEffective: 0x000001ffffff0000,
		},
		CTty: TtyDev{
			Minor: 14,
			Major: 15,
			Winsize: TtyWinsize{
				Rows: 16,
				Cols: 17,
			},
			Termios: TtyTermios{
				CIflag: 18,
				COflag: 19,
				CLflag: 20,
				CCflag: 21,
			},
		},
		Cwd:  "cwd",
		Argv: []string{"some", "program"},
		Env: map[string]string{
			"MACHINE": "WHAT",
			"IS":      "FOO",
		},
		Filename:         "filename",
		PidsSsCgroupPath: "cgroup path",
	}

	meta3 := Meta{
		TimestampNs: 1,
		HookPoint:   TracepointSyscallsSysExitSetsid,
		Log:         true,
		Alert:       false,
		Block:       false,
	}
	setsid := ProcessSetsidEvent{
		Pids: PidInfo{
			StartTimeNs: 2,
			Tid:         3,
			Tgid:        4,
			Ppid:        5,
			Pgid:        6,
			Sid:         7,
		},
	}

	meta4 := Meta{
		TimestampNs: 1,
		HookPoint:   KprobeTaskstatsExit,
		Log:         true,
		Alert:       false,
		Block:       false,
	}
	exit := ProcessExitEvent{
		Pids: PidInfo{
			StartTimeNs: 2,
			Tid:         3,
			Tgid:        4,
			Ppid:        5,
			Pgid:        6,
			Sid:         7,
		},
		ExitCode:         1,
		PidsSsCgroupPath: "cgroup path",
	}

	meta5 := Meta{
		TimestampNs: 1,
		HookPoint:   LsmPathChmod,
		Log:         true,
		Alert:       false,
		Block:       false,
	}
	createExe := FileCreateExecutableEvent{
		Pids: PidInfo{
			StartTimeNs: 1,
			Tid:         2,
			Tgid:        3,
			Ppid:        4,
			Pgid:        5,
			Sid:         6,
		},
		PidsSsCgroupPath: "cgroup path",
		Filename:         "/some/file/path",
	}

	writeProcessForkEvent(w, meta, fork)
	w.Flush()
	forkBytes := make([]byte, buf.Len())
	copy(forkBytes, buf.Bytes())

	writeProcessExecEvent(w, meta2, exec)
	w.Flush()
	execBytes := make([]byte, buf.Len())
	copy(execBytes, buf.Bytes())

	writeProcessSetsidEvent(w, meta3, setsid)
	w.Flush()
	setsidBytes := make([]byte, buf.Len())
	copy(forkBytes, buf.Bytes())

	writeProcessExitEvent(w, meta4, exit)
	w.Flush()
	exitBytes := make([]byte, buf.Len())
	copy(forkBytes, buf.Bytes())

	writeFileCreateExecutableEvent(w, meta5, createExe)
	w.Flush()
	createExeBytes := make([]byte, buf.Len())
	copy(createExeBytes, buf.Bytes())

	f.Add(forkBytes)
	f.Add(execBytes)
	f.Add(setsidBytes)
	f.Add(exitBytes)
	f.Add(createExeBytes)

	// create some example events as a corpus
	f.Fuzz(func(t *testing.T, payload []byte) {
		event, err := Deserialize(logger, payload)
		if err == nil {
			switch event.Meta.Type {
			case ProcessFork, ProcessExec, ProcessSetsid, ProcessExit:
			default:
				t.Error("Invalid event result")
				return
			}
		}
	})
}
