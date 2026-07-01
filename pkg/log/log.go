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

package log

import (
	"fmt"
	golog "log"
	"sync"
	"time"

	"github.com/elastic/elastic-agent-libs/logp"
	"go.uber.org/zap"

	"github.com/elastic/cloud-defend/pkg/diagnostic"
)

var configureOnce struct {
	sync.Once
	l *logger
}

type Logger interface {
	Named(name string) Logger
	Debug(args ...any)
	Debugf(format string, args ...any)
	Info(args ...any)
	Infof(format string, args ...any)
	Warn(args ...any)
	Warnf(format string, args ...any)
	Error(args ...any)
	Errorf(format string, args ...any)
	Fatal(args ...any)
	Fatalf(format string, args ...any)
	Panic(args ...any)
	Panicf(format string, args ...any)
	DPanic(args ...any)
	DPanicf(format string, args ...any)
}

type Options struct {
	Development      bool
	Testing          bool
	TestWithoutPanic bool
	Level            int
	DiagRegistry     diagnostic.Registry
}

type hook func(name string, level int8, msg string, args ...any)

type logger struct {
	name   string
	dr     diagnostic.Registry
	logger *logp.Logger
	hooks  []hook
}

func New(opts Options) Logger {
	if configureOnce.l != nil {
		configureOnce.l.Warn("logger already configured")
	}
	configureOnce.Do(func() {
		l := &logger{name: "root"}

		logOpts := []zap.Option{
			zap.AddCallerSkip(1),
		}
		if opts.Testing {
			if opts.TestWithoutPanic {
				if err := logp.Configure(logp.Config{
					ToStderr: true,
				}); err != nil {
					golog.Fatalf("failed to initialize logging: %v", err)
				}
			} else {
				if err := logp.TestingSetup(); err != nil {
					golog.Fatalf("initialize logp for testing: %v", err)
				}
			}

			l.logger = logp.NewLogger("test", logOpts...)
		} else if opts.Development {
			setLogLevel := func(level logp.Level) logp.Option {
				return func(cfg *logp.Config) {
					cfg.Level = level
				}
			}
			if err := logp.DevelopmentSetup(setLogLevel(logp.Level(opts.Level))); err != nil {
				golog.Fatalf("initialize logp for development: %v", err)
			}

			l.logger = logp.NewLogger("dev", logOpts...)
		} else {
			if err := logp.Configure(logp.Config{
				Level:    logp.Level(opts.Level),
				ToStderr: true,
			}); err != nil {
				golog.Fatalf("failed to initialize logging: %v", err)
			}

			l.dr = opts.DiagRegistry
			l.logger = logp.NewLogger("", logOpts...)

			if l.dr != nil {
				l.hooks = append(l.hooks, func(name string, level int8, msg string, args ...any) {
					l.dr.Log(l.name, level, time.Now(), fmt.Sprintf(msg, args))
				})
			}
		}

		configureOnce.l = l
	})

	return configureOnce.l
}

func (l *logger) executeHooks(level int8, msg string, args ...any) {
	for _, h := range l.hooks {
		h(l.name, level, msg, args...)
	}
}

func (l *logger) Named(name string) Logger {
	// This requires a copy
	var new logger

	new.name = name
	new.dr = l.dr
	new.logger = l.logger.Named(name)
	if l.hooks != nil {
		copy(new.hooks, l.hooks)
	}

	return &new
}

func (l *logger) Debug(args ...any) {
	l.executeHooks(-1, "", args)
	l.logger.Debug(args...)
}

func (l *logger) Debugf(format string, args ...any) {
	l.executeHooks(-1, format, args)
	l.logger.Debugf(format, args...)
}

func (l *logger) Info(args ...any) {
	l.executeHooks(0, "", args)
	l.logger.Info(args...)
}

func (l *logger) Infof(format string, args ...any) {
	l.executeHooks(0, format, args)
	l.logger.Infof(format, args...)
}

func (l *logger) Warn(args ...any) {
	l.executeHooks(1, "", args)
	l.logger.Warn(args...)
}

func (l *logger) Warnf(format string, args ...any) {
	l.executeHooks(1, format, args)
	l.logger.Warnf(format, args...)
}

func (l *logger) Error(args ...any) {
	l.executeHooks(2, "", args)
	l.logger.Error(args...)
}

func (l *logger) Errorf(format string, args ...any) {
	l.executeHooks(2, format, args)
	l.logger.Errorf(format, args...)
}

func (l *logger) Fatal(args ...any) {
	l.executeHooks(3, "", args)
	l.logger.Fatal(args...)
}

func (l *logger) Fatalf(format string, args ...any) {
	l.executeHooks(3, format, args)
	l.logger.Fatalf(format, args...)
}

func (l *logger) Panic(args ...any) {
	l.executeHooks(4, "", args)
	l.logger.Panic(args...)
}

func (l *logger) Panicf(format string, args ...any) {
	l.executeHooks(4, format, args)
	l.logger.Panicf(format, args...)
}

func (l *logger) DPanic(args ...any) {
	l.executeHooks(5, "", args)
	l.logger.DPanic(args...)
}

func (l *logger) DPanicf(format string, args ...any) {
	l.executeHooks(5, format, args)
	l.logger.DPanicf(format, args...)
}
