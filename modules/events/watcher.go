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

package events

import (
	"context"
	"sync"
	"time"

	"github.com/elastic/cloud-defend/pkg/log"

	"github.com/elastic/cloud-defend/modules/config"
	"github.com/elastic/cloud-defend/modules/es"
	"github.com/elastic/cloud-defend/modules/kubernetes"
	"github.com/elastic/cloud-defend/modules/metrics"
	"github.com/elastic/cloud-defend/modules/sensor"
	"github.com/elastic/cloud-defend/modules/sensor/proto"
	"github.com/elastic/cloud-defend/modules/service"
	"github.com/elastic/cloud-defend/pkg/cloud"
	"github.com/elastic/cloud-defend/pkg/processdb"
	"github.com/elastic/cloud-defend/pkg/procfs"
	"github.com/elastic/cloud-defend/pkg/timeutils"
)

type AlertsWatcher interface {
	service.Interface
	config.Configurable
}

const (
	wqMaxRetries = 10
	wqInterval   = time.Second
)

type svc struct {
	sync.RWMutex
	ctx                   context.Context
	logger                log.Logger
	ks                    kubernetes.KubernetesService
	es                    es.ESService
	mtrs                  metrics.MetricsService
	cf                    cloud.Fetcher
	db                    processdb.DB
	si                    *sysInfo
	agentInfo             config.AgentInfo
	selectedProcesses     map[uint32]bool
	selectorNames         []string
	bf                    *processBurstFilter
	wq                    WaitQueue
	packagePolicyID       string
	packagePolicyRevision int
	ready                 bool
}

func NewService(
	ctx context.Context,
	logger log.Logger,
	sensor sensor.SensorService,
	ks kubernetes.KubernetesService,
	cf cloud.Fetcher,
	esc es.ESService,
	mtrs metrics.MetricsService,
	reader procfs.Reader,
) (AlertsWatcher, error) {
	ret := &svc{
		ctx:               ctx,
		logger:            logger,
		ks:                ks,
		es:                esc,
		mtrs:              mtrs,
		cf:                cf,
		si:                newSysInfo(logger),
		db:                processdb.NewSimpleDB(reader, logger),
		selectedProcesses: make(map[uint32]bool),
		selectorNames:     []string{},
		bf:                newProcessBurstFilter(time.Second, logger, esc),
		wq:                newWaitQueue(wqInterval, wqMaxRetries, sensor.CreateEventChannel(1024), ks, logger),
	}

	_ = ret.db.ScrapeProcfs()

	return ret, nil
}

func (s *svc) HandleConfigEvent(cfg config.Config) *config.Error {
	s.Lock()
	defer s.Unlock()

	s.agentInfo = cfg.Agent

	s.packagePolicyID = cfg.PackagePolicy.ID
	s.packagePolicyRevision = cfg.PackagePolicy.Revision

	s.selectorNames = []string{}
	for _, sel := range cfg.Policy.File.Selectors {
		s.selectorNames = append(s.selectorNames, sel.Name)
	}
	for _, sel := range cfg.Policy.Process.Selectors {
		s.selectorNames = append(s.selectorNames, sel.Name)
	}

	return nil
}

func (s *svc) Started() bool {
	return s.ready
}

func (s *svc) Start() error {
	s.logger.Info("starting events service")

	go s.bf.run(s.ctx)
	go s.wq.Run(s.ctx)
	go s.si.run(s.ctx)

	s.ready = true
	for {
		select {
		case event, ok := <-s.wq.C():
			if !ok {
				break
			}

			s.handleSensorEvent(event)
			s.mtrs.IncrementMetric(metrics.SensorEvent)
		case <-s.ctx.Done():
			return nil
		}
	}
}

func (s *svc) Stop() error { return nil }

func (s *svc) createFileDocument(pid uint32, eventMeta proto.Meta, filePath, eventKind, eventType string) *es.FileDocument {
	s.logger.Debug("sending file event")

	doc := s.newFileDocumentWithCommonFields()
	doc.Event.Kind = eventKind
	doc.Event.Category = "file"
	doc.Event.Type = []string{eventType}
	doc.Event.Action = []string{s.actionFromHookPoint(eventMeta.HookPoint)}

	doc.Message = s.formulateEventMessage(doc.Event.Category, eventType)

	doc.Process = s.getProcessECS(pid)
	doc.File = s.getFileECS(filePath)
	doc.Container = s.getContainerECS(pid)
	doc.Orchestrator = s.getOrchestratorECS(pid)
	doc.Cloud = s.getCloudECS(pid)
	doc.CloudDefend = s.getCloudDefendECS(eventMeta)

	// we duplicate these top level for ECS reasons
	doc.User.ID = doc.Process.User.ID
	doc.Group.ID = doc.Process.Group.ID

	return doc
}

func (s *svc) sendFileDocumentAlert(pid uint32, eventMeta proto.Meta, filePath, eventType string) {
	doc := s.createFileDocument(pid, eventMeta, filePath, "alert", eventType)

	err := s.es.WriteAlerts(doc)
	if err != nil {
		s.logger.Errorf("failed to write file alert document to index: %v", err)
	}
}

func (s *svc) sendFileDocumentLog(pid uint32, eventMeta proto.Meta, filePath, eventType string) {
	doc := s.createFileDocument(pid, eventMeta, filePath, "event", eventType)

	err := s.es.WriteFileLogs(doc)
	if err != nil {
		s.logger.Errorf("failed to write file log document to index: %v", err)
	}
}

func (s *svc) createProcessDocument(pid uint32, eventMeta proto.Meta, eventKind, eventType string) *es.ProcessDocument {
	doc := s.newProcessDocumentWithCommonFields()
	doc.Event.Kind = eventKind
	doc.Event.Category = "process"
	doc.Event.Type = []string{eventType}
	doc.Event.Action = []string{s.actionFromHookPoint(eventMeta.HookPoint)}

	doc.Message = s.formulateEventMessage(doc.Event.Category, eventType)

	doc.Process = s.getProcessECS(pid)
	doc.Container = s.getContainerECS(pid)
	doc.Orchestrator = s.getOrchestratorECS(pid)
	doc.Cloud = s.getCloudECS(pid)
	doc.CloudDefend = s.getCloudDefendECS(eventMeta)

	// we duplicate these top level for ECS reasons
	doc.User.ID = doc.Process.User.ID
	doc.Group.ID = doc.Process.Group.ID

	return doc
}

func (s *svc) sendProcessDocumentAlert(doc *es.ProcessDocument) {
	err := s.es.WriteAlerts(doc)
	if err != nil {
		s.logger.Errorf("failed to write event: %v", err)
	}
}

func (s *svc) handleProcessForkEvent(event proto.Event) {
	processFork, ok := event.Body.(proto.ProcessForkEvent)
	if !ok {
		s.logger.DPanic("malformed process fork event")
		return
	}

	if event.Meta.Block {
		// Ensure parent pids are used here as the child was blocked from being created
		doc := s.createProcessDocument(processFork.ParentPids.Tgid, event.Meta, "block", "start")
		s.sendProcessDocumentAlert(doc)
		return
	}

	err := s.db.InsertFork(processFork)
	if err != nil {
		s.logger.Errorf("failed to insert fork event into process DB: %v", err)
		return
	}

	if !inK8sContainer(processFork.PidsSsCgroupPath) {
		return
	}

	s.selectedProcesses[processFork.ChildPids.Tgid] = event.Meta.Log

	if event.Meta.Alert {
		doc := s.createProcessDocument(processFork.ChildPids.Tgid, event.Meta, "alert", "start")
		s.sendProcessDocumentAlert(doc)
	}

	if event.Meta.Log {
		doc := s.createProcessDocument(processFork.ChildPids.Tgid, event.Meta, "event", "start")
		s.bf.addDocument(doc)
	}
}

func (s *svc) handleProcessExecEvent(event proto.Event) {
	processExec, ok := event.Body.(proto.ProcessExecEvent)
	if !ok {
		s.logger.DPanic("malformed process exec event")
		return
	}

	if event.Meta.Block {
		doc := s.createProcessDocument(processExec.Pids.Tgid, event.Meta, "block", "start")
		s.sendProcessDocumentAlert(doc)
		return
	}

	err := s.db.InsertExec(processExec)
	if err != nil {
		s.logger.Errorf("failed to insert exec event into process DB: %v", err)
		return
	}

	if !inK8sContainer(processExec.PidsSsCgroupPath) {
		return
	}

	s.selectedProcesses[processExec.Pids.Tgid] = event.Meta.Log

	if event.Meta.Log {
		doc := s.createProcessDocument(processExec.Pids.Tgid, event.Meta, "event", "start")
		s.bf.addDocument(doc)
	}

	if event.Meta.Alert {
		doc := s.createProcessDocument(processExec.Pids.Tgid, event.Meta, "alert", "start")
		s.sendProcessDocumentAlert(doc)
	}
}

func (s *svc) handleProcessSetsidEvent(event proto.Event) {
	setSid, ok := event.Body.(proto.ProcessSetsidEvent)
	if !ok {
		s.logger.DPanic("malformed process setsid event")
		return
	}

	err := s.db.InsertSetsid(setSid)
	if err != nil {
		s.logger.Errorf("failed to insert setsid event into process DB: %v", err)
	}
}

func (s *svc) handleProcessExitEvent(event proto.Event) {
	processExit, ok := event.Body.(proto.ProcessExitEvent)
	if !ok {
		s.logger.DPanic("malformed process exit event")
		return
	}

	selected, ok := s.selectedProcesses[processExit.Pids.Tgid]
	if !ok {
		goto insert
	}

	if !inK8sContainer(processExit.PidsSsCgroupPath) {
		goto insert
	}

	delete(s.selectedProcesses, processExit.Pids.Tgid)
	if selected {
		// `InsertExit` will remove the process so get its info now and send it to the burst filter
		doc := s.createProcessDocument(processExit.Pids.Tgid, event.Meta, "event", "end")

		exitCode := int64(processExit.ExitCode)
		doc.Process.ExitCode = &exitCode

		reducedPrecisionStartTime := timeutils.ReduceTimestampPrecision(event.Meta.TimestampNs)
		doc.Process.End = timeutils.TimeFromNsSinceBoot(reducedPrecisionStartTime)

		s.bf.addDocument(doc)
	}

insert:
	err := s.db.InsertExit(processExit)
	if err != nil {
		s.logger.Errorf("failed to insert exit event into process DB: %v", err)
		return
	}
}

func (s *svc) handleFileCreateExecutableEvent(event proto.Event) {
	fileCreateExecutable, ok := event.Body.(proto.FileCreateExecutableEvent)
	if !ok {
		s.logger.DPanic("malformed create executable event")
		return
	}

	if event.Meta.Block {
		s.sendFileDocumentAlert(fileCreateExecutable.Pids.Tgid, event.Meta, fileCreateExecutable.Filename, "denied")
	}

	if event.Meta.Log {
		s.sendFileDocumentLog(fileCreateExecutable.Pids.Tgid, event.Meta, fileCreateExecutable.Filename, "creation")
	}

	if event.Meta.Alert {
		s.sendFileDocumentAlert(fileCreateExecutable.Pids.Tgid, event.Meta, fileCreateExecutable.Filename, "creation")
	}
}

func (s *svc) handleFileModifyExecutableEvent(event proto.Event) {
	fileModifyExecutable, ok := event.Body.(proto.FileModifyExecutableEvent)
	if !ok {
		s.logger.DPanic("malformed modify executable event")
		return
	}

	if event.Meta.Block {
		s.sendFileDocumentAlert(fileModifyExecutable.Pids.Tgid, event.Meta, fileModifyExecutable.Filename, "denied")
	}

	if event.Meta.Log {
		s.sendFileDocumentLog(fileModifyExecutable.Pids.Tgid, event.Meta, fileModifyExecutable.Filename, "change")
	}

	if event.Meta.Alert {
		s.sendFileDocumentAlert(fileModifyExecutable.Pids.Tgid, event.Meta, fileModifyExecutable.Filename, "change")
	}
}

func (s *svc) handleFileCreateFileEvent(event proto.Event) {
	fileCreateFile, ok := event.Body.(proto.FileCreateFileEvent)
	if !ok {
		s.logger.DPanic("malformed create file event")
		return
	}

	if event.Meta.Block {
		s.sendFileDocumentAlert(fileCreateFile.Pids.Tgid, event.Meta, fileCreateFile.Filename, "denied")
	}

	if event.Meta.Log {
		s.sendFileDocumentLog(fileCreateFile.Pids.Tgid, event.Meta, fileCreateFile.Filename, "creation")
	}

	if event.Meta.Alert {
		s.sendFileDocumentAlert(fileCreateFile.Pids.Tgid, event.Meta, fileCreateFile.Filename, "creation")
	}
}

func (s *svc) handleFileModifyFileEvent(event proto.Event) {
	fileModifyFile, ok := event.Body.(proto.FileModifyFileEvent)
	if !ok {
		s.logger.DPanic("malformed modify file event")
		return
	}

	if event.Meta.Block {
		s.sendFileDocumentAlert(fileModifyFile.Pids.Tgid, event.Meta, fileModifyFile.Filename, "denied")
	}

	if event.Meta.Log {
		s.sendFileDocumentLog(fileModifyFile.Pids.Tgid, event.Meta, fileModifyFile.Filename, "change")
	}

	if event.Meta.Alert {
		s.sendFileDocumentAlert(fileModifyFile.Pids.Tgid, event.Meta, fileModifyFile.Filename, "change")
	}
}

func (s *svc) handleFileDeleteFileEvent(event proto.Event) {
	fileDeleteFile := event.Body.(proto.FileDeleteFileEvent)

	if event.Meta.Block {
		s.sendFileDocumentAlert(fileDeleteFile.Pids.Tgid, event.Meta, fileDeleteFile.Filename, "denied")
	}

	if event.Meta.Log {
		s.sendFileDocumentLog(fileDeleteFile.Pids.Tgid, event.Meta, fileDeleteFile.Filename, "deletion")
	}

	if event.Meta.Alert {
		s.sendFileDocumentAlert(fileDeleteFile.Pids.Tgid, event.Meta, fileDeleteFile.Filename, "deletion")
	}
}

func (s *svc) handleSensorEvent(event proto.Event) {
	s.Lock()
	defer s.Unlock()

	switch event.Meta.Type {
	case proto.ProcessFork:
		s.handleProcessForkEvent(event)
	case proto.ProcessExec:
		s.handleProcessExecEvent(event)
	case proto.ProcessSetsid:
		s.handleProcessSetsidEvent(event)
	case proto.ProcessExit:
		s.handleProcessExitEvent(event)
	case proto.FileCreateExecutable:
		s.handleFileCreateExecutableEvent(event)
	case proto.FileModifyExecutable:
		s.handleFileModifyExecutableEvent(event)
	case proto.FileCreateFile:
		s.handleFileCreateFileEvent(event)
	case proto.FileModifyFile:
		s.handleFileModifyFileEvent(event)
	case proto.FileDeleteFile:
		s.handleFileDeleteFileEvent(event)
	default:
		s.logger.DPanicf("unhandled event type: %s", event.Meta.Type.String())
	}
}
