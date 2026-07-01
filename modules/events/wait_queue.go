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
	"fmt"
	"time"

	k8s "github.com/elastic/cloud-defend/modules/kubernetes"
	"github.com/elastic/cloud-defend/modules/sensor/proto"
	"github.com/elastic/cloud-defend/pkg/log"
)

type WaitQueue interface {
	Run(ctx context.Context)
	C() <-chan proto.Event
}

// The`cgroup path` is sourced from kernel space BPF events, and the k8s
// metadata arrives from a userspace API. Kernel events come fast and furious,
// and sometimes userspace APIs are delayed. This behaviour means there is
// inherently a race condition between the two data sources.
// The system must wait for metadata to arrive from userspace before decorating an event.
//
// This wait queue mechanism will allow reprocessing of a sensor event if an
// event with a valid `cgroup path` arrives from the kernel before the
// Kubernetes API has notified us of a pod's existence. The wait queue
// accomplishes this procedure by storing the events in a queue and then
// retransmitting them to the sensor event handler in modules/events/watcher.go
// when k8s information has arrived.
type waitQueue struct {
	c          chan proto.Event
	sensorChan <-chan proto.Event
	ks         k8s.KubernetesService
	logger     log.Logger
	events     []wqEvent
	pidSet     pidSet

	interval   time.Duration
	maxRetries int
}

type wqEvent struct {
	event   proto.Event
	podID   string
	ctrID   string
	pids    []uint32
	retries int
}

type pidSet map[uint32]int

func (ps pidSet) update(pids []uint32, delta int) {
	for _, pid := range pids {
		if val, ok := ps[pid]; ok {
			ps[pid] = val + delta
		} else {
			ps[pid] = 1
		}
	}
}

func (ps pidSet) contains(pids []uint32) bool {
	for _, pid := range pids {
		_, ok := ps[pid]
		if ok {
			return true
		}
	}
	return false
}

func newWaitQueue(interval time.Duration, maxRetries int, sensorChan <-chan proto.Event, ks k8s.KubernetesService, logger log.Logger) WaitQueue {
	return &waitQueue{
		c:          make(chan proto.Event),
		sensorChan: sensorChan,
		ks:         ks,
		logger:     logger.Named("wait-queue"),
		pidSet:     make(pidSet),

		interval:   interval,
		maxRetries: maxRetries,
	}
}

func (wq *waitQueue) k8sInfoAvailable(podID, ctrID string) bool {
	pod, err := wq.ks.GetPod(podID)
	if err != nil {
		return false
	}

	_, err = pod.GetContainer(ctrID)
	return err == nil
}

func (wq *waitQueue) Run(ctx context.Context) {
	wq.logger.Info("starting event wait queue")
	ticker := time.NewTicker(wq.interval)

loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case evt := <-wq.sensorChan:
			wq.add(evt)
		case <-ticker.C:
			wq.scan()
		}
	}

	wq.logger.Info("done, exiting")
}

func (wq *waitQueue) scan() {
	// Scan all events in the waitqueue and write out ones for which we have
	// k8s information, or for which we've hit the maximum number of retries
	//
	// This function is written to work around a race condition. If we were to
	// do this in just one loop, e.g.
	//
	// for each event {
	//     if kubernetes.GetPod(event.podID) exists {
	//         sendEvent(event)
	//     }
	// }
	//
	// We could end up in a circumstance where we have a queue like this:
	//
	// [ fork, ....., exec, ......., exit]
	//
	// ...and while we're processing the exec, or the exit, k8s data arrives.
	// This would result in us writing out the exit or exec first, followed by
	// the fork (on the next scan). The watcher assumes events come in in the
	// right order, and if they don't, we'll mess up the state of the
	// processdb.
	//
	// To fix this, we do a single scan of the queue and record the pid of each
	// event for which we have k8s data. We then do another scan and write out
	// every event with a pid in the constructed pid set. This means that even
	// if new k8s data arrives in the middle of the first loop, we'll write out
	// all matching events (in the correct order) in the second loop.
	//
	// This could be done with one loop by adding a .Lock() method to the
	// kubernetes service and a GetPodUnlocked function, but this method keeps
	// all the complexity pretty localized.

	ps := make(pidSet)
	for _, evt := range wq.events {
		if wq.k8sInfoAvailable(evt.podID, evt.ctrID) || evt.retries > wq.maxRetries {
			ps.update(evt.pids, 1)
		}
	}

	newEvents := make([]wqEvent, 0, len(wq.events))
	for _, evt := range wq.events {
		if ps.contains(evt.pids) {
			wq.logger.Debugf("wait queue dequeuing event %s", evt.event.Meta.Type.String())
			wq.c <- evt.event
			wq.pidSet.update(evt.pids, -1)
		} else {
			evt.retries++
			newEvents = append(newEvents, evt)
		}
	}

	wq.events = newEvents
}

func (wq *waitQueue) C() <-chan proto.Event {
	return wq.c
}

func (wq *waitQueue) add(event proto.Event) {
	wq.logger.Debugf("wait queue received event %s", event.Meta.Type.String())

	cgPath, pids, err := wq.getPidsAndCGPath(event)
	if err != nil {
		wq.logger.Errorf("could not get pids/cgroup path: %s", err)
		wq.c <- event
		return
	}

	if !inK8sContainer(cgPath) {
		wq.logger.Debugf("not queueing event %s, cgroup path %s not in k8s container", event.Meta.Type.String(), cgPath)
		wq.c <- event
		return
	}

	podID, ctrID, err := splitCgroupPath(cgPath)
	if err != nil {
		wq.logger.Errorf("could not split cg path (%s): %s", cgPath, err)
		wq.c <- event
		return
	}

	// We queue the event in two circumstances
	//
	// 1) If there are other events currently queued with the same pid. If this
	//    is the case, we must queue this event to maintain ordering of events
	//    with the same tgid (even if we have k8s information for it) so that e.g.
	//    an exit doesn't come before a fork
	// 2) If we don't yet have k8s information for the event, the problem the
	//    waitqueue is meant to solve
	//
	// In all other cases, we can immediately write out the event

	if wq.pidSet.contains(pids) || !wq.k8sInfoAvailable(podID, ctrID) {
		wq.logger.Debugf("queueing event %s, k8s info not present or pid exists in queue", event.Meta.Type.String())
		wq.events = append(wq.events, wqEvent{
			event:   event,
			pids:    pids,
			podID:   podID,
			ctrID:   ctrID,
			retries: 0,
		})

		wq.pidSet.update(pids, 1)
	} else if wq.k8sInfoAvailable(podID, ctrID) {
		wq.logger.Debugf("not queueing event %s, k8s info present", event.Meta.Type.String())
		wq.c <- event
	}
}

func (wq *waitQueue) getPidsAndCGPath(event proto.Event) (string, []uint32, error) {
	switch event.Meta.Type {
	// This repetition is due to PidsSsCgroupPath being in the _typed_ body of
	// each event. If more events are added in the future, it might be a good
	// idea to move it to the header.

	// We could get rid of a few lines here by making the switch a type
	// assertion against event.Body, but that way we can't check that the event
	// type in event.Meta.Type matches the actual type of the body (which we
	// definitely want to do to catch malformed events early in development)
	case proto.ProcessFork:
		body, ok := event.Body.(proto.ProcessForkEvent)
		if !ok {
			goto malformed
		}
		return body.PidsSsCgroupPath, []uint32{body.ParentPids.Tgid, body.ChildPids.Tgid}, nil
	case proto.ProcessExec:
		body, ok := event.Body.(proto.ProcessExecEvent)
		if !ok {
			goto malformed
		}
		return body.PidsSsCgroupPath, []uint32{body.Pids.Tgid}, nil
	case proto.ProcessExit:
		body, ok := event.Body.(proto.ProcessExitEvent)
		if !ok {
			goto malformed
		}
		return body.PidsSsCgroupPath, []uint32{body.Pids.Tgid}, nil
	case proto.ProcessSetsid:
		body, ok := event.Body.(proto.ProcessSetsidEvent)
		if !ok {
			goto malformed
		}
		return body.PidsSsCgroupPath, []uint32{body.Pids.Tgid}, nil
	case proto.FileCreateExecutable:
		body, ok := event.Body.(proto.FileCreateExecutableEvent)
		if !ok {
			goto malformed
		}
		return body.PidsSsCgroupPath, []uint32{body.Pids.Tgid}, nil
	case proto.FileModifyExecutable:
		body, ok := event.Body.(proto.FileModifyExecutableEvent)
		if !ok {
			goto malformed
		}
		return body.PidsSsCgroupPath, []uint32{body.Pids.Tgid}, nil
	case proto.FileCreateFile:
		body, ok := event.Body.(proto.FileCreateFileEvent)
		if !ok {
			goto malformed
		}
		return body.PidsSsCgroupPath, []uint32{body.Pids.Tgid}, nil
	case proto.FileModifyFile:
		body, ok := event.Body.(proto.FileModifyFileEvent)
		if !ok {
			goto malformed
		}
		return body.PidsSsCgroupPath, []uint32{body.Pids.Tgid}, nil
	case proto.FileDeleteFile:
		body, ok := event.Body.(proto.FileDeleteFileEvent)
		if !ok {
			goto malformed
		}
		return body.PidsSsCgroupPath, []uint32{body.Pids.Tgid}, nil
	default:
		wq.logger.DPanicf("unhandled event type: %d", event.Meta.Type)
		return "", nil, fmt.Errorf("unhandled event type in getCGPath: %d", event.Meta.Type)
	}

malformed:
	wq.logger.DPanicf("malformed event with type %d", event.Meta.Type)
	return "", nil, fmt.Errorf("event with type %d is malformed", event.Meta.Type)
}
