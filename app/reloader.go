// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package app

import (
	"context"
	"errors"
	"fmt"
	commoncfg "github.com/prometheus/common/config"
	"log/slog"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/common/model"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/api"
	v2 "github.com/prometheus/alertmanager/api/v2"
	"github.com/prometheus/alertmanager/cluster"
	"github.com/prometheus/alertmanager/config"
	"github.com/prometheus/alertmanager/config/receiver"
	"github.com/prometheus/alertmanager/dispatch"
	"github.com/prometheus/alertmanager/eventrecorder"
	"github.com/prometheus/alertmanager/inhibit"
	"github.com/prometheus/alertmanager/labelset"
	"github.com/prometheus/alertmanager/nflog"
	"github.com/prometheus/alertmanager/nflog/nflogpb"
	"github.com/prometheus/alertmanager/notify"
	"github.com/prometheus/alertmanager/provider"
	"github.com/prometheus/alertmanager/silence"
	"github.com/prometheus/alertmanager/template"
	"github.com/prometheus/alertmanager/timeinterval"
	"github.com/prometheus/alertmanager/tracing"
)

// reloader owns the configuration-scoped subgraph of an Alertmanager
// instance: the routing tree, receivers, notification pipeline, inhibitor
// and dispatcher. These are rebuilt and atomically swapped on every
// config apply (reload), whereas the long-lived singletons it depends on
// (alerts, silences, notification log, API, event recorder, tracing,
// cluster peer) are constructed once in setup and only updated in place.
//
// Splitting this out of setup keeps the swap ordering — which is subtle
// (stop old, build new, start + wait-for-loading, then publish) — in one
// cohesive, independently testable place.
type reloader struct {
	actionDial api.ActionDialer
	actions    *nativeActions
	// Long-lived components: created once during startup.
	alerts            provider.Alerts
	apih              *api.API
	dispatcherMetrics *dispatch.DispatcherMetrics
	eventRecorder     eventrecorder.Recorder
	logger            *slog.Logger
	metrics           *metrics
	notificationLog   notify.NotificationLog
	peer              *cluster.Peer
	pipelineBuilder   *notify.PipelineBuilder
	silencer          *silence.Silencer
	tracingMgr        *tracing.Manager

	// Short-lived components: atomically swapped on every reload.
	dispatcher atomic.Pointer[dispatch.Dispatcher]
	inhibitor  atomic.Pointer[inhibit.Inhibitor]

	// Functions and values used during reload.
	waitFunc    func() time.Duration
	timeoutFunc func(time.Duration) time.Duration
	externalURL *url.URL
	startTime   time.Time

	// Static configuration values.
	dispatchStartDelay          time.Duration
	dispatchMaintenanceInterval time.Duration
	retention                   time.Duration

	// Test hooks for the timing outage boundaries; nil in production.
	afterTimingPause    func()
	beforeTimingPublish func()
}

// groups returns the alert groups from the currently active dispatcher.
// It is wired into the API as its GroupFunc.
func (r *reloader) groups(ctx context.Context, routeFilter func(*dispatch.Route) bool, alertFilter dispatch.AlertFilter) (dispatch.AlertGroups, map[model.Fingerprint][]string, error) {
	if r.actions != nil && r.actions.recovery != nil {
		filter := alertFilter
		alertFilter = func(m *alert.Alert, now time.Time) (alert.AlertStatus, bool) {
			view := r.actions.ReadView(m.ProviderSource())
			if view == nil || !view.Labels.Equal(m.Labels) {
				return alert.AlertStatus{}, false
			}
			return filter(m, now)
		}
	}
	return r.dispatcher.Load().Groups(ctx, routeFilter, alertFilter)
}

// reload rebuilds the config-scoped subgraph from conf and atomically
// swaps it in. It is registered as the config coordinator's subscriber,
// so it runs once for the initial config and again on every reload.
//
// All fallible work (template/receiver parsing, tracing config) happens
// before any live state is touched, so a failed reload leaves the
// previously active configuration — event recorder, inhibitor, dispatcher
// and tracing — fully intact.
func (r *reloader) reload(conf *config.Config) error {
	if err := r.apih.ValidatePersistenceConfig(conf); err != nil {
		return err
	}
	// configLogger tags messages emitted by the reload itself; subsystem
	// constructors get the base logger and apply their own component tag.
	configLogger := r.logger.With("component", "configuration")

	tmpl, err := template.FromGlobs(conf.Templates)
	if err != nil {
		return fmt.Errorf("failed to parse templates: %w", err)
	}
	tmpl.ExternalURL = r.externalURL

	// Build the routing tree and record which receivers are used.
	routes := dispatch.NewRoute(conf.Route, nil)
	activeReceivers := make(map[string]struct{})
	routes.Walk(func(rt *dispatch.Route) {
		activeReceivers[rt.RouteOpts.Receiver] = struct{}{}
	})

	// Build the map of receiver to integrations.
	receivers := make(map[string][]notify.Integration, len(activeReceivers))
	var integrationsNum int
	for _, rcv := range conf.Receivers {
		if _, found := activeReceivers[rcv.Name]; !found {
			// No need to build a receiver if no route is using it.
			configLogger.Info("skipping creation of receiver not referenced by any route", "receiver", rcv.Name)
			continue
		}
		var opts []commoncfg.HTTPClientOption
		if r.actionDial != nil {
			opts = append(opts, commoncfg.WithDialContextFunc(r.actionDial))
		}
		integrations, err := receiver.BuildReceiverIntegrations(rcv, tmpl, r.logger, opts...)
		if err != nil {
			return err
		}
		// rcv.Name is guaranteed to be unique across all receivers.
		receivers[rcv.Name] = integrations
		integrationsNum += len(integrations)
	}

	// Build the map of time interval names to time interval definitions.
	timeIntervals := make(map[string][]timeinterval.TimeInterval, len(conf.MuteTimeIntervals)+len(conf.TimeIntervals))
	for _, ti := range conf.MuteTimeIntervals {
		timeIntervals[ti.Name] = ti.TimeIntervals
	}
	for _, ti := range conf.TimeIntervals {
		timeIntervals[ti.Name] = ti.TimeIntervals
	}

	intervener := timeinterval.NewIntervener(timeIntervals)

	// Everything above is fallible but side-effect-free on the running
	// instance. From here down the steps either cannot fail or only
	// replace live components, so reaching this point means the reload
	// will succeed.
	//
	// Apply tracing first: it is the last step that can fail, and doing
	// it before stopping the old components keeps them running if it
	// errors.
	var actionTargets map[string][]actionIntegration
	var supported bool
	var recipientKey func() []byte
	if r.actions != nil && r.actions.canInstall() {
		actionTargets, supported, err = actionDestinations(conf, receivers)
		if err != nil {
			return err
		}
		recipientKey = r.actions.bindingKey()
		if recipientKey == nil {
			for _, targets := range actionTargets {
				for _, target := range targets {
					if target.prepared != nil {
						supported = false
					}
				}
			}
		}
		supported = supported && v2.ActionCallbackConfigReady(conf, r.actions.key, r.actions.scheme, r.actions.caFile)
		if old := r.actions.snapshot(); !supported && old != nil && old.supported {
			return errors.New("active native action graph cannot switch to unsupported receivers")
		}
	}
	if err := r.tracingMgr.ApplyConfig(conf.TracingConfig); err != nil {
		return fmt.Errorf("failed to apply tracing config: %w", err)
	}
	r.apih.PauseTiming()
	if r.actions != nil {
		r.actions.pause()
	}
	if r.afterTimingPause != nil {
		r.afterTimingPause()
	}

	// Reload event recorder outputs before stopping the old dispatcher so
	// events emitted while it shuts down go to the new outputs.
	r.eventRecorder.ApplyConfig(conf.EventRecorder)

	if old := r.inhibitor.Load(); old != nil {
		old.Stop()
	}
	if old := r.dispatcher.Load(); old != nil {
		old.Stop()
	}

	newInhibitor := inhibit.NewInhibitor(r.alerts, conf.InhibitRules, r.logger, r.eventRecorder)

	// An interface value that holds a nil concrete value is non-nil.
	// Therefore we explicitly pass an empty interface, to detect if the
	// cluster is not enabled in notify.
	var pipelinePeer notify.Peer
	if r.peer != nil {
		pipelinePeer = r.peer
	}

	pipeline := r.pipelineBuilder.New(
		receivers,
		r.waitFunc,
		newInhibitor,
		r.silencer,
		intervener,
		r.notificationLog,
		pipelinePeer,
	)

	r.metrics.configuredReceivers.Set(float64(len(activeReceivers)))
	r.metrics.configuredIntegrations.Set(float64(integrationsNum))
	r.metrics.configuredInhibitionRules.Set(float64(len(conf.InhibitRules)))

	var stage notify.Stage = pipeline
	var graph *actionGraph
	if actions := r.actions; supported || actions != nil && actions.recovery != nil {
		ctx, cancel := context.WithCancel(context.Background())
		graph = &actionGraph{graphID: uuid.NewString(), key: recipientKey, log: r.notificationLog, supported: supported, ctx: ctx, cancel: cancel, routes: routes, targets: actionTargets, inhibitor: newInhibitor, silencer: r.silencer, timeMuter: intervener, pipeline: pipeline, ledger: actions.newLedger()}
		graph.adapter = actions
		for _, targets := range actionTargets {
			for _, t := range targets {
				graph.canonical = graph.canonical || t.canonical
			}
		}
		newInhibitor.Project = func(s *alert.Alert, use func(*alert.Alert)) { actions.graphView(graph, s, false, use) }
		stage = notify.StageFunc(func(ctx context.Context, l *slog.Logger, members ...*alert.Alert) (context.Context, []*alert.Alert, error) {
			reader := func(ctx context.Context, receiver, name string, index int, members []*alert.Alert, due func([]*alert.Alert) bool) (notify.OrdinaryBatch, error) {
				return actions.prepare(ctx, graph, receiver, name, index, members, due)
			}
			return pipeline.Exec(notify.WithOrdinaryReader(ctx, reader), l, members...)
		})
	}
	newDispatcher := dispatch.NewDispatcher(
		r.alerts,
		routes,
		stage,
		intervener,
		r.timeoutFunc,
		r.dispatchMaintenanceInterval,
		nil,
		r.logger,
		r.eventRecorder,
		r.dispatcherMetrics,
		tmpl,
	)
	routes.Walk(func(rt *dispatch.Route) {
		if rt.RouteOpts.RepeatInterval > r.retention {
			configLogger.Warn(
				"repeat_interval is greater than the data retention period. It can lead to notifications being repeated more often than expected.",
				"repeat_interval", rt.RouteOpts.RepeatInterval,
				"retention", r.retention,
				"route", rt.Key(),
			)
		}
		if rt.RouteOpts.RepeatInterval < rt.RouteOpts.GroupInterval {
			configLogger.Warn(
				"repeat_interval is less than group_interval. Notifications will not repeat until the next group_interval.",
				"repeat_interval", rt.RouteOpts.RepeatInterval,
				"group_interval", rt.RouteOpts.GroupInterval,
				"route", rt.Key(),
			)
		}
	})

	// Populate the new inhibition cache before publishing a route and status
	// callback from the same configuration generation. In-flight readers retain
	// the old callback and its inhibitor after the reload.
	if graph != nil {
		graph.dispatcher = newDispatcher
		graph.retired = make(chan *alert.Alert, 256)
		newDispatcher.Project = func(s *alert.Alert, use func(*alert.Alert)) { r.actions.graphView(graph, s, true, use) }
		newDispatcher.SweepRetired = func() bool { return graph.sweepRetired.Swap(false) }
		newDispatcher.Retired = func(s *alert.Alert) bool { return r.actions.retired(graph, s) }
	}
	go newInhibitor.Run()
	newInhibitor.WaitForLoading()
	r.inhibitor.Store(newInhibitor)
	r.apih.Update(conf, func(ctx context.Context, labels labelset.LabelSet) {
		newInhibitor.Mutes(ctx, labels)
		r.silencer.Mutes(ctx, labels)
	})

	// Next, start the dispatcher and wait for it to load before swapping
	// the dispatcher pointer. This ensures that the API doesn't see the new
	// dispatcher before it finishes populating the aggrGroups.
	go newDispatcher.Run(r.startTime.Add(r.dispatchStartDelay))
	newDispatcher.WaitForLoading()
	r.dispatcher.Store(newDispatcher)

	timingIntegrations := make(map[string][]api.TimingIntegration, len(receivers))
	for name, integrations := range receivers {
		for i := range integrations {
			timingIntegrations[name] = append(timingIntegrations[name], api.TimingIntegration{Name: integrations[i].Name(), Index: uint32(integrations[i].Index())})
		}
	}
	var timingLookup api.TimingLookupFunc
	if log, ok := r.notificationLog.(interface {
		LookupTiming(string, *nflogpb.Receiver, []uint64, int) nflog.TimingLookup
	}); ok {
		timingLookup = log.LookupTiming
	}
	if r.beforeTimingPublish != nil {
		r.beforeTimingPublish()
	}
	r.apih.PublishTiming(conf, timingIntegrations, intervener, timingLookup)
	if graph != nil {
		r.actions.installed(graph)
	}

	return nil
}

// stop tears down the currently active inhibitor and dispatcher. It is
// registered on the App's cleanup stack and is safe to call when no
// config has been applied yet (both pointers nil).
func (r *reloader) stop() error {
	r.apih.PauseTiming()
	if r.actions != nil {
		r.actions.pause()
	}
	if i := r.inhibitor.Load(); i != nil {
		i.Stop()
	}
	if d := r.dispatcher.Load(); d != nil {
		d.Stop()
	}
	return nil
}
