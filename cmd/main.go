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
	"context"
	"flag"
	"fmt"
	golog "log"
	"os"
	"strings"
	"syscall"

	eacc "github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/oklog/run"

	"github.com/elastic/cloud-defend/modules/api"
	"github.com/elastic/cloud-defend/modules/config"
	"github.com/elastic/cloud-defend/modules/es"
	"github.com/elastic/cloud-defend/modules/events"
	"github.com/elastic/cloud-defend/modules/heartbeat"
	"github.com/elastic/cloud-defend/modules/kubernetes"
	"github.com/elastic/cloud-defend/modules/metrics"
	"github.com/elastic/cloud-defend/modules/sensor"
	"github.com/elastic/cloud-defend/modules/service"
	"github.com/elastic/cloud-defend/pkg/buildinfo"
	"github.com/elastic/cloud-defend/pkg/cloud"
	"github.com/elastic/cloud-defend/pkg/diagnostic"
	"github.com/elastic/cloud-defend/pkg/log"
	"github.com/elastic/cloud-defend/pkg/procfs"
)

type arrayFlags []string

func (i *arrayFlags) String() string {
	s := strings.Builder{}
	for _, f := range *i {
		s.WriteString(f)
		s.WriteString(",")
	}
	return s.String()
}

func (i *arrayFlags) Set(value string) error {
	*i = append(*i, value)
	return nil
}

type flags struct {
	agentManaged         bool
	configFile           string
	kubernetesConfigFile string
	apiAddress           string
	diagnosticLogsBuffer int
	logLevel             int
	sighupPolicyReload   bool
	heartbeatOnly        bool

	// https://github.com/elastic/elastic-agent/issues/2182
	//
	// Due to vestigial/historical reasons, agent currently passes the
	// beats-specific argument -E to us. We must simply ignore it, so read it
	// into here.
	extraFlags arrayFlags
}

func main() {
	var f flags

	flag.BoolVar(&f.agentManaged, "agent-managed", false, "Launch cloud-defend in elastic-agent-managed mode")
	flag.StringVar(&f.configFile, "config", "", "Path to config file, precludes the use of --agent-managed")
	flag.StringVar(&f.kubernetesConfigFile, "kubernetes-config", "", "Path to kubernetes config file")
	flag.StringVar(&f.apiAddress, "api-address", "", "Address for local API server")
	flag.IntVar(&f.diagnosticLogsBuffer, "diagnostic-logs-buffer", 0, "Buffer for diagnostic logs")
	flag.IntVar(&f.logLevel, "log-level", 1, "Log level. Defaults to warn")
	flag.BoolVar(&f.sighupPolicyReload, "sighup-policy-reload", false, "Reload policy via SIGHUP")
	flag.BoolVar(&f.heartbeatOnly, "heartbeat-only", false, "Launch cloud-defend without attaching probes or gathering data")
	flag.Var(&f.extraFlags, "E", "accepted and ignored as agent passes this to us for historical reasons")
	flag.Parse()

	if err := Run(f); err != nil {
		golog.Fatalf("cloud-defend: %v\n", err)
	}
}

func Run(f flags) error {
	var (
		g           run.Group
		err         error
		agentClient eacc.V2
		cfg         config.ConfigManager
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g.Add(run.SignalHandler(ctx, os.Interrupt, syscall.SIGINT, syscall.SIGTERM))

	heartbeatMode := false
	if _, err := os.Stat("/cloud-defend-heartbeat"); !os.IsNotExist(err) || f.heartbeatOnly {
		heartbeatMode = true
	}

	dr := diagnostic.NewRegistry(f.diagnosticLogsBuffer)
	logger := log.New(log.Options{
		DiagRegistry: dr,
		Level:        f.logLevel,
		Development:  buildinfo.DevBuild(),
	})
	r := service.NewRepository(logger, &g, f.agentManaged)
	logger.Infof("cloud defend version %s", buildinfo.VersionString())

	if f.agentManaged {
		if f.configFile != "" {
			return fmt.Errorf("both --agent-managed and --config-file are specified")
		}

		agentClient, _, err = eacc.NewV2FromReader(os.Stdin, eacc.VersionInfo{
			Name:    config.ReportedName,
			Version: buildinfo.VersionString(),
		})
		if err != nil {
			return fmt.Errorf("initialize elastic-agent client: %w", err)
		}

		agentClient.RegisterDiagnosticHook(
			"cloud-defend",
			"cloud defend diagnostics",
			"cloud-defend.tar.gz",
			"application/tar+gzip",
			eacc.DiagnosticHook(dr.AgentDiagnosticHook),
		)

		cfg, err = config.NewAgentConfigManager(ctx, agentClient, logger.Named("agent-config-mgr"), dr)
		if err != nil {
			return fmt.Errorf("agent config-manager service: %w", err)
		}

		if heartbeatMode {
			ess, err := es.NewService(ctx, logger.Named("elasticsearch"))
			if err != nil {
				return fmt.Errorf("elasticsearch service: %w", err)
			}
			r.Add(ctx, cancel, "elasticsearch", ess)

			hb, err := heartbeat.NewService(ctx, logger.Named("heartbeat"), agentClient, ess)
			if err != nil {
				return fmt.Errorf("heartbeat service: %w", err)
			}

			r.Add(ctx, cancel, "heartbeat", hb)
			cfg.RegisterConfigHandler(hb)

			cfg.RegisterConfigHandler(ess)
			r.Add(ctx, cancel, "config-manager", cfg)
			r.SetErrorCallback(func(err error) {
				cfg.UpdateCloudDefendState(
					config.NewCloudDefendState(
						eacc.UnitStateFailed,
						fmt.Sprintf("Startup error: %s", err),
						true,
						err,
					),
				)
			})

			return g.Run()
		}
	} else {
		if f.configFile == "" {
			return fmt.Errorf("both --agent-managed and --config-file are missing")
		}

		if f.heartbeatOnly {
			return fmt.Errorf("--heartbeat-only requires --agent-managed to be set")
		}

		cfg, err = config.NewOnDiskConfigManager(ctx, logger.Named("ondisk-config-mgr"), f.configFile, dr, f.sighupPolicyReload)
		if err != nil {
			return fmt.Errorf("ondisk config-manager service: %w", err)
		}

		srv, err := api.NewService(ctx, logger.Named("api"), f.apiAddress, dr)
		if err != nil {
			return fmt.Errorf("api server: %w", err)
		}
		r.Add(ctx, cancel, "api-server", srv)
	}

	cf := cloud.NewCloudFetcher(ctx, logger.Named("cloud"), dr)
	go cf.Start()

	ess, err := es.NewService(ctx, logger.Named("elasticsearch"))
	if err != nil {
		return fmt.Errorf("elasticsearch service: %w", err)
	}
	r.Add(ctx, cancel, "elasticsearch", ess)

	mtrs, err := metrics.NewService(ctx, logger.Named("metrics"), ess)
	if err != nil {
		return fmt.Errorf("metrics service: %w", err)
	}
	r.Add(ctx, cancel, "metrics", mtrs)

	ks, err := kubernetes.NewService(ctx, logger.Named("kubernetes"), dr, f.kubernetesConfigFile, buildinfo.DebugLocal())
	if err != nil {
		return fmt.Errorf("kubernetes service: %w", err)
	}
	r.Add(ctx, cancel, "kubernetes", ks)

	snsr, err := sensor.NewService(ctx, logger.Named("ebpf-sensor"), ks, cf, dr)
	if err != nil {
		return fmt.Errorf("sensor service: %w", err)
	}
	r.Add(ctx, cancel, "ebpf-sensor", snsr)

	evnts, err := events.NewService(ctx, logger.Named("events"), snsr, ks, cf, ess, mtrs, procfs.NewProcfsReader(logger))
	if err != nil {
		return fmt.Errorf("events service: %w", err)
	}
	r.Add(ctx, cancel, "events", evnts)

	if f.agentManaged {
		hb, err := heartbeat.NewService(ctx, logger.Named("heartbeat"), agentClient, ess)
		if err != nil {
			return fmt.Errorf("heartbeat service: %w", err)
		}
		r.Add(ctx, cancel, "heartbeat", hb)
		cfg.RegisterConfigHandler(hb)
	}

	cfg.RegisterConfigHandler(ess)
	cfg.RegisterConfigHandler(snsr)
	cfg.RegisterConfigHandler(evnts)
	r.Add(ctx, cancel, "config-manager", cfg)
	r.SetErrorCallback(func(err error) {
		cfg.UpdateCloudDefendState(
			config.NewCloudDefendState(
				eacc.UnitStateFailed,
				fmt.Sprintf("Startup error: %s", err),
				true,
				err,
			),
		)
	})

	return g.Run()
}
