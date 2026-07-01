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
	"path"
	"sync"
	"time"

	"github.com/elastic/cloud-defend/modules/es"
	"github.com/elastic/cloud-defend/pkg/log"
	"k8s.io/utils/strings/slices"
)

type previousProcess struct {
	Executable string   `json:"executable,omitempty"`
	Args       []string `json:"args,omitempty"`
}

type docWithMeta struct {
	// Event document
	doc *es.ProcessDocument
	// Whether the event is already sent or not
	sent bool
}

// Type for aggregating multiple events in quick succession into one document
type processBurstFilter struct {
	sync.RWMutex
	period time.Duration
	logger log.Logger
	es     es.ESService

	// All events received for a PID. The entry will be deleted only after an exit
	// event is seen
	documents map[uint32]*docWithMeta
}

func newProcessBurstFilter(period time.Duration, logger log.Logger, elasticsearch es.ESService) *processBurstFilter {
	return &processBurstFilter{
		period:    period,
		logger:    logger.Named("process-burst-filter"),
		es:        elasticsearch,
		documents: make(map[uint32]*docWithMeta),
	}
}

func (p *processBurstFilter) run(ctx context.Context) {
	p.logger.Infof("starting burst filter")
	ticker := time.NewTicker(p.period)
	for {
		select {
		case <-ticker.C:
			p.scanAndSendDocuments()
		case <-ctx.Done():
			p.sendAllDocuments()
			return
		}
	}
}

func (p *processBurstFilter) freshProcessEventIsValid(fresh *es.ProcessDocument) bool {
	if len(fresh.CloudDefend.HookPoint) != 1 {
		p.logger.DPanic("fresh events should only ever have one hook point")
		return false
	}

	// Fresh events MUST only have one value for `event.type`.
	if len(fresh.Event.Type) != 1 {
		p.logger.DPanic("fresh events should only have one member in event.type")
		return false
	}

	freshType := fresh.Event.Type[0]
	// The fresh event.type MUST be one of the following
	allowedTypes := []string{"start", "end"}
	if !slices.Contains(allowedTypes, freshType) {
		p.logger.DPanic("unsupported action in process documentation merge: " + freshType)
		return false
	}

	// Fresh events MUST only have one value for `event.action`.
	if len(fresh.Event.Action) != 1 {
		p.logger.DPanic("fresh events should only have one member in event.action")
		return false
	}

	freshAction := fresh.Event.Action[0]
	// The fresh event.action MUST be one of the following
	allowedActions := []string{"fork", "exec", "end"}
	if !slices.Contains(allowedActions, freshAction) {
		p.logger.DPanicf("unsupported action in process documentation merge: %s", freshAction)
		return false
	}

	return true
}

func (p *processBurstFilter) staleProcessEventIsValid(stale *es.ProcessDocument) bool {
	// No matter what we should have "start" as the only value in `stale`'s
	// `event.type`. Only an exit event would add "end" as a value, but then it
	// should be immediately sent to ES, and removed from the filter
	if len(stale.Event.Type) != 1 {
		p.logger.DPanic("stale events should only ever have one value in event.type")
		return false
	}

	if stale.Event.Type[0] != "start" {
		p.logger.DPanic("stale events should only have 'start' for event.type")
		return false
	}

	return true
}

func dedupeStringSlice(vals []string) []string {
	seen := make(map[string]bool)
	ret := []string{}

	for _, val := range vals {
		if _, ok := seen[val]; !ok {
			seen[val] = true
			ret = append(ret, val)
		}
	}

	return ret
}

func (p *processBurstFilter) mergeProcessDocuments(stale, fresh *docWithMeta) *docWithMeta {
	// If our program is not correct then it should rightly crash
	if !p.freshProcessEventIsValid(fresh.doc) {
		return stale
	}
	if !p.staleProcessEventIsValid(stale.doc) {
		return stale
	}

	// Mark the fresh event as not sent
	fresh.sent = false

	// Preserve the @timestamp of the stale event
	if !stale.sent {
		fresh.doc.Timestamp = stale.doc.Timestamp
	}

	// We concat and dedupe all hook points
	fresh.doc.CloudDefend.HookPoint = dedupeStringSlice(append(stale.doc.CloudDefend.HookPoint, fresh.doc.CloudDefend.HookPoint[0]))

	// We concat and dedupe all matching selectors
	fresh.doc.CloudDefend.MatchedSelectors = dedupeStringSlice(append(stale.doc.CloudDefend.MatchedSelectors, fresh.doc.CloudDefend.MatchedSelectors...))

	// If we get an exec, then push the previous fork/exec onto the previous array
	if fresh.doc.Event.Action[0] == "exec" {
		fresh.doc.Process.Previous = append(stale.doc.Process.Previous, previousProcess{
			Executable: stale.doc.Process.Executable,
			Args:       stale.doc.Process.Args,
		})
	} else {
		fresh.doc.Process.Previous = stale.doc.Process.Previous
	}

	if !stale.sent && fresh.doc.Event.Action[0] == "end" {
		// In the case of an exit event, we'll tack on "end" if the stale event not sent yet.
		fresh.doc.Event.Type = append(stale.doc.Event.Type, fresh.doc.Event.Type[0])
	}

	// combine append stale event actions with fresh action, but only if stale event not sent yet.
	if !stale.sent {
		fresh.doc.Event.Action = append(stale.doc.Event.Action, fresh.doc.Event.Action[0])
	}

	// If the fresh event has an executable path of /proc/self/exe, it has
	// exec'd itself, so preserve the old executable path
	if fresh.doc.Process.Executable == "/proc/self/exe" {
		fresh.doc.Process.Executable = stale.doc.Process.Executable
		fresh.doc.Process.Name = path.Base(fresh.doc.Process.Executable)
	}

	return fresh
}

func (p *processBurstFilter) addDocument(doc *es.ProcessDocument) {
	p.Lock()
	defer p.Unlock()

	p.logger.Debugf("got document: %d", doc.Process.PID)

	// Future optimization opportunity:
	//
	// Instead of consuming a document and potentially discarding it, change
	// the API to deal with specific process event information. Leaving it
	// simple for now since we haven't fully fleshed out the datamodel and
	// integrating LSM hook events. This would likely cause an annoying amount
	// of churn on this foretold API, so lets wait for the dust to settle.

	new := &docWithMeta{doc: doc}

	pid := doc.Process.PID
	existing, ok := p.documents[pid]
	if !ok {
		if p.freshProcessEventIsValid(doc) {
			p.documents[pid] = new
		}
		return
	}

	p.documents[pid] = p.mergeProcessDocuments(existing, new)
	if slices.Contains(doc.Event.Action, "end") {
		// If the received document is an exit event, then we send it
		// immediately to the ES service
		p.logger.Debugf("sending up after getting exit: %d", pid)

		err := p.es.WriteProcessLogs(p.documents[pid].doc)
		if err != nil {
			// This would happen if the channel for sending documents is full.
			// Keep the event as "not sent" instead of deleting it.
			p.logger.Errorf("failed to queue document: %v", err)
			return
		}

		delete(p.documents, pid)
	}
}

// Any documents that are older than 1 period ago are sent to the ES service
// and marked as "sent".
func (p *processBurstFilter) scanAndSendDocuments() {
	p.Lock()
	defer p.Unlock()

	now := time.Now()
	for _, dm := range p.documents {
		// Skip already sent documents
		if dm.sent {
			continue
		}

		diff := now.Sub(*dm.doc.Timestamp)
		if diff.Seconds() < p.period.Seconds() {
			continue
		}

		err := p.es.WriteProcessLogs(dm.doc)
		if err != nil {
			// This would happen if the channel for sending documents is full.
			// Event will be not marked as "sent".
			p.logger.Errorf("failed to queue document: %v", err)
			continue
		}

		dm.sent = true
	}
}

// Send and clear all documents in the filter
func (p *processBurstFilter) sendAllDocuments() {
	p.Lock()
	defer p.Unlock()

	for pid, dm := range p.documents {
		// Skip already sent documents
		if dm.sent {
			continue
		}

		err := p.es.WriteProcessLogs(dm.doc)
		if err != nil {
			// This would happen if the channel for sending documents is full.
			// This method is called on shutdown, so no retries can be made.
			p.logger.Errorf("failed to queue document: %v", err)
		}

		delete(p.documents, pid)
	}
}
