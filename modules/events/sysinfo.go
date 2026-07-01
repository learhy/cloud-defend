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
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/elastic/cloud-defend/pkg/log"
	sys "github.com/elastic/go-sysinfo"
	systypes "github.com/elastic/go-sysinfo/types"
)

const (
	// Interval at which we update system info that is subject to change
	variableInfoUpdateInterval = time.Minute
)

type sysInfo struct {
	sync.Mutex

	logger log.Logger

	fixed    fixedSystemInfo
	variable variableSystemInfo
}

type variableSystemInfo struct {
	netAddrs []string
	macs     []string
}

type fixedSystemInfo struct {
	arch          string
	pidNsInode    uint64
	bootID        string
	kernelVersion string
	fqdn          string
	hostname      string
	uniqueID      string
	osFull        string
	osFamily      string
	osType        string
	osName        string
	osPlatform    string
	osVersion     string
	bootTime      time.Time
}

func newSysInfo(logger log.Logger) *sysInfo {
	s := &sysInfo{
		logger: logger.Named("sysinfo"),
	}

	s.setFixed()
	s.updateVariableSysInfo()

	return s
}

func (s *sysInfo) fxd() *fixedSystemInfo {
	// s.fixed never changes, no lock needed
	return &s.fixed
}

func (s *sysInfo) netAddrs() []string {
	s.Lock()
	defer s.Unlock()
	return s.variable.netAddrs
}

func (s *sysInfo) macs() []string {
	s.Lock()
	defer s.Unlock()
	return s.variable.macs
}

func (s *sysInfo) run(ctx context.Context) {
	ticker := time.NewTicker(variableInfoUpdateInterval)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.updateVariableSysInfo()
		}
	}
}

func (s *sysInfo) updateVariableSysInfo() {
	s.logger.Infof("updating variable system info")

	if err := s.updateNetAddrs(); err != nil {
		s.logger.Errorf("could not update network addrs: %v", err)
	}

	if err := s.updateMacs(); err != nil {
		s.logger.Errorf("could not update MAC addresses: %v", err)
	}
}

func (s *sysInfo) updateNetAddrs() error {
	// WARNING: This function is extremely expensive to call (it opens a
	// netlink socket and reads a ton of data). We therefore update the system
	// network addresses once per minute and used the cached version to enrich
	// documents. _Do not_ call this function once per document in the
	// enrichment code or you'll cause a huge performance regression.
	netaddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}

	as := make([]string, 0)
	for _, a := range netaddrs {
		if ip, ok := a.(*net.IPNet); ok {
			as = append(as, ip.IP.String())
		}
	}

	s.variable.netAddrs = as
	return nil
}

func (s *sysInfo) updateMacs() error {
	// WARNING: This function is extremely expensive to call (see note above in
	// updateNetAddrs). _Do not_ call this function once per document in the
	// enrichment code or you'll cause a huge performance regression.
	h, err := sys.Host()
	if err != nil {
		return err
	}

	s.variable.macs = h.Info().MACs
	return nil
}

func (s *sysInfo) setFixed() {
	h, err := sys.Host()
	if err == nil {
		hi := h.Info()
		s.fixed.bootTime = hi.BootTime
		s.fixed.uniqueID = hi.UniqueID
		s.fixed.hostname = hi.Hostname
		s.fixed.kernelVersion = hi.KernelVersion
		s.fixed.osFull = osFull(hi.OS)
		s.fixed.osFamily = hi.OS.Family
		s.fixed.osType = hi.OS.Type
		s.fixed.osName = hi.OS.Name
		s.fixed.osPlatform = hi.OS.Platform
		s.fixed.osVersion = hi.OS.Version

		if fqdn, err := h.FQDN(); err == nil {
			s.fixed.fqdn = fqdn
		} else {
			s.logger.Errorf("could not get FQDN: %v", err)
		}
	} else {
		s.logger.Errorf("could not get host info: %v", err)
	}

	if bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		s.fixed.bootID = strings.TrimRight(string(bootID), "\n")
	} else {
		s.logger.Errorf("could not read /proc/sys/kernel/random/boot_id: %v", err)
	}

	if pidNsInodeRaw, err := os.Readlink("/proc/self/ns/pid"); err == nil {
		if _, err2 := fmt.Sscanf(pidNsInodeRaw, "pid:[%d]", &s.fixed.pidNsInode); err2 != nil {
			s.logger.Errorf("could not parse pid ns inode (%s): %v", pidNsInodeRaw, err2)
		}
	} else {
		s.logger.Errorf("could not read /proc/self/ns/pid: %v", err)
	}

	s.fixed.arch = runtime.GOARCH
}

// https://github.com/elastic/elastic-agent/blob/be3c48e98171548f61f7aa4de16e48d1a288cff7/internal/pkg/agent/application/info/agent_metadata.go#L226
func osFull(os *systypes.OSInfo) string {
	var sb strings.Builder
	sb.WriteString(os.Name)
	if codeName := os.Codename; codeName != "" {
		sb.WriteString(" ")
		sb.WriteString(codeName)
	}

	if version := os.Version; version != "" {
		sb.WriteString("(")
		sb.WriteString(version)
		sb.WriteString(")")
	}

	return sb.String()
}
