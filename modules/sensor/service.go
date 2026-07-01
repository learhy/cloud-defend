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
	"context"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/elastic/cloud-defend/pkg/log"

	"github.com/elastic/cloud-defend/modules/config"
	k8s "github.com/elastic/cloud-defend/modules/kubernetes"
	"github.com/elastic/cloud-defend/modules/sensor/proto"
	"github.com/elastic/cloud-defend/modules/service"
	"github.com/elastic/cloud-defend/pkg/cloud"
	"github.com/elastic/cloud-defend/pkg/diagnostic"
)

//go:generate go run ../../cmd/generators/policy/policy.go ../../cmd/generators/policy/policy.yaml generated_policy.go generated_state.go probes/headers/generated_policy_maps.h
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -type policy_action -cc $BPF_CLANG -cflags $BPF_CFLAGS -target $BPF_TARGET bpf ./probes/amalgam.c -- -I./probes/headers -I./probes/$BPF_TARGET

type SensorService interface {
	service.Interface
	config.Configurable
	k8s.KubernetesUpdateHandler
	CreateEventChannel(bufferSize uint32) <-chan proto.Event
}

type svc struct {
	sync.Mutex
	ctx                context.Context
	dr                 diagnostic.Registry
	policyMaps         *policyMaps
	stateMaps          *stateMaps
	logger             log.Logger
	bpfObjects         bpfObjects
	rbReader           *ringbuf.Reader
	links              []link.Link
	eventChannels      sync.Map
	ks                 k8s.KubernetesService
	cf                 cloud.Fetcher
	ready, failedState bool
}

func NewService(ctx context.Context, logger log.Logger, ks k8s.KubernetesService, cf cloud.Fetcher, dr diagnostic.Registry) (SensorService, error) {
	return &svc{
		ctx:    ctx,
		logger: logger,
		links:  make([]link.Link, 0),
		ks:     ks,
		cf:     cf,
		dr:     dr,
	}, nil
}

func (s *svc) Started() bool {
	return s.ready || s.failedState
}

func (s *svc) CreateEventChannel(bufferSize uint32) <-chan proto.Event {
	ch := make(chan proto.Event, bufferSize)
	s.eventChannels.Store((chan<- proto.Event)(ch), nil)
	return ch
}

func (s *svc) assignTailCallsImpl(tailCallType string, ebpfMap *ebpf.Map) error {
	st := reflect.TypeOf(s.bpfObjects.bpfPrograms)
	sv := reflect.ValueOf(s.bpfObjects.bpfPrograms)

	for i := 0; i < int(ebpfMap.MaxEntries()); i++ {
		n := fmt.Sprintf("%sTailCall%d", tailCallType, i)
		_, ok := st.FieldByName(n)
		if !ok {
			s.logger.Debugf("found %d %s tail calls", i, tailCallType)
			break
		}

		value := sv.FieldByName(n)
		prog, ok := value.Interface().(*ebpf.Program)
		if !ok {
			s.logger.DPanic("reflection bug in assignTailCalls")
			return fmt.Errorf("reflection bug in assignTailCalls")
		}

		if err := ebpfMap.Put(uint32(i), uint32(prog.FD())); err != nil {
			return fmt.Errorf("assign bpf tail call: %v", err)
		}
	}

	return nil
}

func (s *svc) assignTailCalls() error {
	if err := s.assignTailCallsImpl("PathChmod", s.bpfObjects.bpfMaps.TcMapPathChmod); err != nil {
		return err
	}
	if err := s.assignTailCallsImpl("PathMknod", s.bpfObjects.bpfMaps.TcMapPathMknod); err != nil {
		return err
	}
	if err := s.assignTailCallsImpl("FileOpen", s.bpfObjects.bpfMaps.TcMapFileOpen); err != nil {
		return err
	}
	if err := s.assignTailCallsImpl("PathTruncate", s.bpfObjects.bpfMaps.TcMapPathTruncate); err != nil {
		return err
	}
	if err := s.assignTailCallsImpl("PathRename", s.bpfObjects.bpfMaps.TcMapPathRename); err != nil {
		return err
	}
	if err := s.assignTailCallsImpl("PathLink", s.bpfObjects.bpfMaps.TcMapPathLink); err != nil {
		return err
	}
	if err := s.assignTailCallsImpl("PathUnlink", s.bpfObjects.bpfMaps.TcMapPathUnlink); err != nil {
		return err
	}
	if err := s.assignTailCallsImpl("TaskAlloc", s.bpfObjects.bpfMaps.TcMapTaskAlloc); err != nil {
		return err
	}
	if err := s.assignTailCallsImpl("BprmCheckSecurity", s.bpfObjects.bpfMaps.TcMapBprmCheckSecurity); err != nil {
		return err
	}
	if err := s.assignTailCallsImpl("SchedProcessFork", s.bpfObjects.bpfMaps.TcMapSchedProcessFork); err != nil {
		return err
	}
	return s.assignTailCallsImpl("SchedProcessExec", s.bpfObjects.bpfMaps.TcMapSchedProcessExec)
}

func (s *svc) loadBpfProgs() error {
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("rlimit remove memlock: %v", err)
	}

	// Resize the event_buffer_map. See modules/sensor/probes/varlen.h for the
	// full context, but TLDR this lets us get around percpu array size limits.
	spec, err := loadBpf()
	if err != nil {
		return fmt.Errorf("load BPF collection spec: %v", err)
	}
	spec.Maps["event_buffer_map"].MaxEntries = uint32(runtime.NumCPU())

	opts := ebpf.CollectionOptions{}

	// 64 MiB. Yes, logs can be this big with our probes in the event of a
	// verifier failure (they're complex). We need to ensure the buffer is big
	// enough to hold the whole log so we can get the the last ~100 or so lines
	// (which are the most useful).
	//
	// Since we keep opts.ProgramLogLevel at the default zero value, the ebpf
	// library won't alloc the full 64 MiB unless the probes indeed do fail to
	// verify (https://pkg.go.dev/github.com/cilium/ebpf#ProgramOptions), in
	// which case, the probes will be re-loaded with the verifier log enabled
	// and the buffer allocated.
	opts.Programs.LogSize = 1 << 26
	if err := spec.LoadAndAssign(&s.bpfObjects, &opts); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			s.logger.Errorf("VERIFIER ERROR - Cause: %v - Truncated: %v - Error: %+v", ve.Cause, ve.Truncated, err)
			var vl strings.Builder
			for _, line := range ve.Log {
				_, _ = vl.WriteString(line)
				_, _ = vl.WriteString("\n")
			}
			s.dr.Register(diagnostic.KindBPFVerifierLog, vl.String())
			return config.NewBpfLoadError(vl.String())
		}
		return fmt.Errorf("error loading eBPF probes: %v", err)
	}

	// cilium/ebpf caches all the BTF information it reads from
	// /sys/kernel/btf/vmlinux it needs to load the programs. We however don't
	// need it after this function exits and it's large (~40MB). Remove all
	// references to it and force a GC (which might come far in the future if
	// we're under light memory pressure) for large memory savings.
	defer func() {
		btf.FlushKernelSpec()
		runtime.GC()
	}()

	programs := map[*ebpf.Program][]string{
		// LSM programs
		s.bpfObjects.LsmTaskAlloc:         {},
		s.bpfObjects.LsmBprmCheckSecurity: {},
		s.bpfObjects.LsmPathChmod:         {},
		s.bpfObjects.LsmPathMknod:         {},
		s.bpfObjects.LsmFileOpen:          {},
		s.bpfObjects.LsmPathTruncate:      {},
		s.bpfObjects.LsmPathRename:        {},
		s.bpfObjects.LsmPathLink:          {},
		s.bpfObjects.LsmPathUnlink:        {},

		// Raw tracepoints
		s.bpfObjects.RawTpSchedProcessExec: {},
		s.bpfObjects.RawTpSchedProcessFork: {},

		// Tracepoints
		s.bpfObjects.TracepointSyscallsSysExitSetsid: {"syscalls", "sys_exit_setsid"},

		// Kprobes
		s.bpfObjects.KprobeTaskstatsExit: {spec.Programs["kprobe__taskstats_exit"].AttachTo},
	}

	for program, strs := range programs {
		var l link.Link
		switch program.Type() {
		case ebpf.LSM:
			if l, err = link.AttachLSM(link.LSMOptions{
				Program: program,
			}); err != nil {
				return fmt.Errorf("load lsm program: %v", err)
			}
		case ebpf.TracePoint:
			if l, err = link.Tracepoint(strs[0], strs[1], program, nil); err != nil {
				return fmt.Errorf("load tracepoint program: %v", err)
			}
		case ebpf.Tracing:
			if l, err = link.AttachTracing(link.TracingOptions{
				Program: program,
			}); err != nil {
				return fmt.Errorf("load tracing program: %v", err)
			}
		case ebpf.Kprobe:
			if l, err = link.Kprobe(strs[0], program, nil); err != nil {
				return fmt.Errorf("load kprobe program: %v", err)
			}
		default:
			return fmt.Errorf("unhandled bpf program type for loading: %d", program.Type())
		}

		s.links = append(s.links, l)
	}

	if err := s.assignTailCalls(); err != nil {
		return fmt.Errorf("assign tail calls: %v", err)
	}

	var sp bpfSpecs
	if err := spec.Assign(&sp); err != nil {
		return fmt.Errorf("assign BPF specs: %v", err)
	}

	s.policyMaps = NewPolicyMaps(s.bpfObjects.bpfMaps)
	s.stateMaps = NewStateMaps(s.bpfObjects.bpfMaps, sp.bpfMapSpecs)

	return nil
}

func (s *svc) initRingbuf() error {
	rd, err := ringbuf.NewReader(s.bpfObjects.bpfMaps.Ringbuf)
	if err != nil {
		return fmt.Errorf("open ringbuf reader: %v", err)
	}
	s.rbReader = rd
	return nil
}

func (s *svc) Start() error {
	s.logger.Infof("starting sensor service")

	if err := s.loadBpfProgs(); err != nil {
		s.failedState = true
		msg := "load bpf progs (please ensure required Linux capabilities are set in k8s security context. BPF, PERFMON, and SYS_RESOURCE are mandatory)"
		s.logger.Errorf("%s: %v", msg, err)
		return fmt.Errorf("%s: %v", msg, err)
	}

	if err := s.initRingbuf(); err != nil {
		s.failedState = true
		s.logger.Errorf("init ringbuf: %v", err)
		return err
	}

	// WARNING: This log cannot be changed as the MKT relies upon it to detect
	// when the probes have been loaded
	s.logger.Info("probes initialized")

	s.ready = true
	s.ks.RegisterUpdateHandler(s)

	return s.eventLoop()
}

func (s *svc) Stop() error {
	for _, l := range s.links {
		l.Close()
	}

	s.bpfObjects.Close()

	s.eventChannels.Range(func(k, v any) bool {
		ch, ok := k.(chan<- proto.Event)
		if !ok {
			s.logger.Errorf("non-channel item found in sensor event channel cache")
			return true
		}
		close(ch)
		return true
	})

	if s.rbReader != nil {
		s.rbReader.Close()
	}

	return nil
}

func (s *svc) HandleKubernetesUpdate(su k8s.ServiceUpdate) error {
	if err := s.stateMaps.ApplyServiceUpdate(su, s.logger); err != nil {
		return fmt.Errorf("update k8s data: %v", err)
	}

	return nil
}

func (s *svc) HandleConfigEvent(cfg config.Config) *config.Error {
retry:
	if s.failedState {
		// The unit is already set to UNHEALTHY due to a startup error.
		// Returning a config error here would override the previous unit state.
		s.logger.Error("apply policy: sensor is in failed state")
		return nil
	}
	if !s.ready {
		select {
		case <-s.ctx.Done():
			// Context has been cancelled, abort trying to apply policy
			return nil
		case <-time.After(time.Second):
			s.logger.Info("apply policy: sensor not ready, waiting")
			goto retry
		}
	}

	s.logger.Infof("applying new sensor policy")
	if err := s.policyMaps.ApplyPolicy(cfg.Policy); err != nil {
		s.logger.DPanicf("update policy: %v", err)
		return config.NewPolicyError("bpf-sensor", err)
	}

	return nil
}

func (s *svc) updateCloudMeta() error {
	// FIXME: For the time being, we use the UID of the kube-system namespace
	// (which is immortal) as the cluster id for consistency with KSPM [1].
	// This should be changed to the cloud-provider-specific id that the cloud
	// package fetches (with the kube-system UID used as a fallback e.g. for
	// on-prem deployments) as per DanR. We can't do so however, until CSPM
	// does the same in their product.
	//
	// [1] https://github.com/elastic/cloudbeat/blob/6382011940ea1e29c94182905a3fbce69b3e9708/processor/add_cluster_id/cluster_helper_test.go#L56
	//
	// NOTE: When this change is made, the analogous code in
	// modules/watcher/enrichment.go _must_ also be removed
	meta := s.cf.GetMetadata()
	meta.ClusterID = s.ks.GetKubeSystemNamespaceUID()

	if err := s.stateMaps.UpdateCloudData(meta, s.logger); err != nil {
		return fmt.Errorf("update cloud data: %v", err)
	}

	return nil
}

func (s *svc) eventLoop() error {
	recordChan := make(chan ringbuf.Record)
	done := false

	go func() {
		for {
			record, err := s.rbReader.Read()
			if done || errors.Is(err, ringbuf.ErrClosed) {
				break
			}
			if err != nil {
				s.logger.Warnf("ringbuf read: %v", err)
				continue
			}
			recordChan <- record
		}
	}()

	// Do this immediately so we are enforcing policy based on cloud-data ASAP
	// (and not after the ticker interval)
	if err := s.updateCloudMeta(); err != nil {
		return fmt.Errorf("update cloud-provider data: %v", err)
	}

	cloudUpdateTicker := time.NewTicker(20 * time.Second)
	for {
		select {
		case <-s.ctx.Done():
			done = true
			return nil
		case <-cloudUpdateTicker.C:
			if err := s.updateCloudMeta(); err != nil {
				return fmt.Errorf("update cloud-provider data: %v", err)
			}
		case record := <-recordChan:
			// TODO: boottime timestamps
			event, err := proto.Deserialize(s.logger, record.RawSample)
			if err != nil {
				s.logger.DPanicf("deserialize event: %v", err)
				continue
			}
			s.logger.Debugf("new event: %s(%s)", event.Meta.Type.String(), event.Meta.HookPoint.String())

			s.eventChannels.Range(func(k, v any) bool {
				select {
				case k.(chan<- proto.Event) <- event:
				default:
					s.logger.Warnf("event channel is blocked, dropping event")
				}
				return true
			})
		}
	}
}
