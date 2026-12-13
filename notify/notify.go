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

package notify

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/cespare/xxhash/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/model"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/eventrecorder"
	"github.com/prometheus/alertmanager/featurecontrol"
	"github.com/prometheus/alertmanager/inhibit"
	"github.com/prometheus/alertmanager/nflog"
	"github.com/prometheus/alertmanager/nflog/nflogpb"
	"github.com/prometheus/alertmanager/silence"
	"github.com/prometheus/alertmanager/timeinterval"
	"github.com/prometheus/alertmanager/tracing"
)

var tracer = tracing.NewTracer("github.com/prometheus/alertmanager/notify")

// ResolvedSender returns true if resolved notifications should be sent.
type ResolvedSender interface {
	SendResolved() bool
}

// Peer represents the cluster node from where we are the sending the notification.
type Peer interface {
	// WaitReady waits until the node silences and notifications have settled before attempting to send a notification.
	WaitReady(context.Context) error
}

// MinTimeout is the minimum timeout that is set for the context of a call
// to a notification pipeline.
const MinTimeout = 10 * time.Second

// NotifyVerdict is the outcome of a notification attempt.
type NotifyVerdict struct {
	retry      bool
	retryAfter time.Duration
	err        error
	reason     Reason
}

// Retry returns the verdict for a notification that failed with err and is
// worth another attempt. A zero retryAfter leaves it to the retry logic to
// pick the delay before that attempt.
func Retry(retryAfter time.Duration, err error, reason Reason) NotifyVerdict {
	return NotifyVerdict{
		retry:      true,
		retryAfter: retryAfter,
		err:        err,
		reason:     reason,
	}
}

// Unrecoverable returns the verdict for a notification that failed and can't
// be retried.
func Unrecoverable(err error, reason Reason) NotifyVerdict {
	return NotifyVerdict{err: err, reason: reason}
}

// Success returns the verdict for a delivered notification.
func Success() NotifyVerdict {
	return NotifyVerdict{}
}

// Err returns the error of the failed attempt, nil if it succeeded.
func (v NotifyVerdict) Err() error {
	return v.err
}

// ShouldRetry reports whether another attempt is worthwhile.
func (v NotifyVerdict) ShouldRetry() bool {
	return v.retry
}

// Delay returns the minimum time to wait before the next attempt.
func (v NotifyVerdict) Delay() time.Duration {
	return v.retryAfter
}

// Reason returns the failure reason.
func (v NotifyVerdict) Reason() Reason {
	return v.reason
}

// Notifier notifies about alerts under constraints of the given context. The
// returned verdict tells whether the notification succeeded and, if it did not,
// whether the failure is recoverable.
type Notifier interface {
	Notify(context.Context, ...*alert.Alert) NotifyVerdict
}

// Integration wraps a notifier and its configuration to be uniquely identified
// by name and index from its origin in the configuration.
type Integration struct {
	notifier     Notifier
	rs           ResolvedSender
	name         string
	idx          int
	receiverName string
}

// NewIntegration returns a new integration.
func NewIntegration(notifier Notifier, rs ResolvedSender, name string, idx int, receiverName string) Integration {
	return Integration{
		notifier:     notifier,
		rs:           rs,
		name:         name,
		idx:          idx,
		receiverName: receiverName,
	}
}

// Notify implements the Notifier interface.
func (i *Integration) Notify(ctx context.Context, alerts ...*alert.Alert) (verdict NotifyVerdict) {
	ctx, span := tracer.Start(ctx, "notify.Integration.Notify",
		trace.WithAttributes(attribute.String("alerting.notify.integration.name", i.name)),
		trace.WithAttributes(attribute.Int("alerting.alerts.count", len(alerts))),
		trace.WithSpanKind(trace.SpanKindClient),
	)

	defer func() {
		span.SetAttributes(attribute.Bool("alerting.notify.error.recoverable", verdict.ShouldRetry()))
		if err := verdict.Err(); err != nil {
			if CurrentProviderEntry(ctx) != nil {
				verdict = Unrecoverable(err, verdict.Reason())
			}
			i.recordFailure(span, verdict.Reason(), err)
		}
		span.End()
	}()

	if i.name != "webhook" {
		for _, a := range alerts {
			if a.ManagedReceiver {
				// A config reload may leave an older integration in flight. Only
				// the canonical webhook can consume a managed eligibility proof.
				ordinary := make([]*alert.Alert, 0, len(alerts))
				for _, member := range alerts {
					if !member.ManagedReceiver {
						ordinary = append(ordinary, member)
					}
				}
				if len(ordinary) == 0 {
					return Success()
				}
				if e := CurrentProviderEntry(ctx); e != nil && e.Select != nil {
					e.Select(ordinary)
				}
				return i.notifier.Notify(ctx, ordinary...)
			}
		}
	}
	return i.notifier.Notify(ctx, alerts...)
}

func (i *Integration) recordFailure(span trace.Span, reason Reason, err error) {
	span.SetAttributes(
		attribute.String("alerting.notify.error.reason", reason.String()),
		attribute.String("alerting.notify.receiver.name", i.receiverName),
		attribute.String("alerting.notify.integration.name", i.name),
		attribute.Int("alerting.notify.integration.index", i.idx),
	)
	span.SetStatus(codes.Error, err.Error())
	span.RecordError(err)
}

// SendResolved implements the ResolvedSender interface.
func (i *Integration) SendResolved() bool {
	return i.rs.SendResolved()
}

// Name returns the name of the integration.
func (i *Integration) Name() string {
	return i.name
}

// Index returns the index of the integration.
func (i *Integration) Index() int {
	return i.idx
}

// String implements the Stringer interface.
func (i *Integration) String() string {
	return fmt.Sprintf("%s[%d]", i.name, i.idx)
}

// A Stage processes alerts under the constraints of the given context.
type Stage interface {
	Exec(ctx context.Context, l *slog.Logger, alerts ...*alert.Alert) (context.Context, []*alert.Alert, error)
}

// StageFunc wraps a function to represent a Stage.
type StageFunc func(ctx context.Context, l *slog.Logger, alerts ...*alert.Alert) (context.Context, []*alert.Alert, error)

// Exec implements Stage interface.
func (f StageFunc) Exec(ctx context.Context, l *slog.Logger, alerts ...*alert.Alert) (context.Context, []*alert.Alert, error) {
	return f(ctx, l, alerts...)
}

type NotificationLog interface {
	Log(r *nflogpb.Receiver, gkey string, firingAlerts, resolvedAlerts, mutedAlerts []uint64, store *nflog.Store, expiry time.Duration) error
	Query(params ...nflog.QueryParam) ([]*nflogpb.Entry, error)
}

type PipelineBuilder struct {
	metrics  *Metrics
	ff       featurecontrol.Flagger
	recorder eventrecorder.Recorder
}

func NewPipelineBuilder(r prometheus.Registerer, ff featurecontrol.Flagger, recorder eventrecorder.Recorder) *PipelineBuilder {
	return &PipelineBuilder{
		metrics:  NewMetrics(r, ff),
		ff:       ff,
		recorder: recorder,
	}
}

// New returns a map of receivers to Stages.
func (pb *PipelineBuilder) New(
	receivers map[string][]Integration,
	wait func() time.Duration,
	inhibitor *inhibit.Inhibitor,
	silencer *silence.Silencer,
	intervener *timeinterval.Intervener,
	notificationLog NotificationLog,
	peer Peer,
) RoutingStage {
	rs := make(RoutingStage, len(receivers))

	ms := NewClusterGossipSettleStage(peer)
	confirmed := StageFunc(persistenceStage)
	is := NewMuteStage(inhibitor, pb.metrics)
	tas := NewTimeActiveStage(intervener, pb.metrics)
	tms := NewTimeMuteStage(intervener, pb.metrics)
	ss := NewMuteStage(silencer, pb.metrics)

	for name := range receivers {
		st := createReceiverStage(name, receivers[name], wait, notificationLog, pb.metrics, pb.recorder, pb.ff)
		if pb.ff.EnableMutedAlertsInNflog() {
			rs[name] = MutedMultiStage{ms, confirmed, is, tas, tms, ss, st}
			continue
		}
		rs[name] = MultiStage{ms, confirmed, is, tas, tms, ss, st}
	}

	pb.metrics.InitializeFor(receivers)

	return rs
}

// Filter unconfirmed members before deduplication, preserving unrelated traffic.
func persistenceStage(ctx context.Context, _ *slog.Logger, alerts ...*alert.Alert) (context.Context, []*alert.Alert, error) {
	var out []*alert.Alert
	for i, a := range alerts {
		if ready := a.ProviderSource().PersistenceReady; ready != nil && !ready() {
			if out == nil {
				out = make([]*alert.Alert, i, len(alerts))
				copy(out, alerts[:i])
			}
			continue
		}
		if out != nil {
			out = append(out, a)
		}
	}
	if out == nil {
		return ctx, alerts, nil
	}
	return ctx, out, nil
}

// createReceiverStage creates a pipeline of stages for a receiver.
func createReceiverStage(
	name string,
	integrations []Integration,
	wait func() time.Duration,
	notificationLog NotificationLog,
	metrics *Metrics,
	recorder eventrecorder.Recorder,
	ff featurecontrol.Flagger,
) Stage {
	var fs FanoutStage
	for i := range integrations {
		recv := &nflogpb.Receiver{
			GroupName:   name,
			Integration: integrations[i].Name(),
			Idx:         uint32(integrations[i].Index()),
		}
		stages := []Stage{
			NewClusterWaitStage(wait),
			NewDedupStage(&integrations[i], notificationLog, recv),
			NewRetryStage(integrations[i], name, metrics, recorder),
			NewSetNotifiesStage(notificationLog, recv, ff),
		}

		if ff.EnableMutedAlertsInNflog() {
			fs = append(fs, MutedMultiStage(stages))
			continue
		}
		fs = append(fs, MultiStage(stages))
	}
	return fs
}

// RoutingStage executes the inner stages based on the receiver specified in
// the context.
type RoutingStage map[string]Stage

// Exec implements the Stage interface.
func (rs RoutingStage) Exec(ctx context.Context, l *slog.Logger, alerts ...*alert.Alert) (context.Context, []*alert.Alert, error) {
	receiver, ok := ReceiverName(ctx)
	if !ok {
		return ctx, nil, errors.New("receiver missing")
	}

	ctx, span := tracer.Start(ctx, "notify.RoutingStage.Exec",
		trace.WithAttributes(
			attribute.String("alerting.notify.receiver.name", receiver),
			attribute.Int("alerting.alerts.count", len(alerts)),
		),
		trace.WithSpanKind(trace.SpanKindInternal),
	)
	defer span.End()

	s, ok := rs[receiver]
	if !ok {
		return ctx, nil, errors.New("stage for receiver missing")
	}

	return s.Exec(ctx, l, alerts...)
}

// A MultiStage executes a series of stages sequentially. It stops as soon as
// no alerts are left in the pipeline.
type MultiStage []Stage

// Exec implements the Stage interface.
func (ms MultiStage) Exec(ctx context.Context, l *slog.Logger, alerts ...*alert.Alert) (context.Context, []*alert.Alert, error) {
	return execStages(ctx, l, ms, false, alerts...)
}

// A MutedMultiStage executes a series of stages sequentially, and keeps going
// when a mute stage has removed every alert from the pipeline. A group whose
// alerts are all muted is not the same as a group with nothing in it, and the
// stages that record the group's state have to run either way.
type MutedMultiStage []Stage

// Exec implements the Stage interface.
func (ms MutedMultiStage) Exec(ctx context.Context, l *slog.Logger, alerts ...*alert.Alert) (context.Context, []*alert.Alert, error) {
	return execStages(ctx, l, ms, true, alerts...)
}

// execStages runs the given stages in order. It stops early once no alerts are
// left, unless continueWhenMuted is set and a mute stage has recorded the
// alerts it removed.
func execStages(ctx context.Context, l *slog.Logger, stages []Stage, continueWhenMuted bool, alerts ...*alert.Alert) (context.Context, []*alert.Alert, error) {
	var err error
	for _, s := range stages {
		if len(alerts) == 0 {
			// A group whose alerts were all muted still has to reach the
			// stages that record its state.
			if !continueWhenMuted || !hasMutedAlerts(ctx) {
				return ctx, nil, nil
			}
		}

		ctx, alerts, err = s.Exec(ctx, l, alerts...)
		if err != nil {
			return ctx, nil, err
		}
	}
	return ctx, alerts, nil
}

// hasMutedAlerts reports whether a mute stage has removed any alert from the
// pipeline for this group.
func hasMutedAlerts(ctx context.Context) bool {
	muted, ok := MutedAlerts(ctx)
	return ok && len(muted) > 0
}

// FanoutStage executes its stages concurrently.
type FanoutStage []Stage

// Exec attempts to execute all stages concurrently and discards the results.
// It returns its input alerts and an error if one or more stages fail.
func (fs FanoutStage) Exec(ctx context.Context, l *slog.Logger, alerts ...*alert.Alert) (context.Context, []*alert.Alert, error) {
	var (
		wg   sync.WaitGroup
		mtx  sync.Mutex
		errs error
	)
	wg.Add(len(fs))

	for _, s := range fs {
		go func(s Stage) {
			if _, _, err := s.Exec(ctx, l, alerts...); err != nil {
				mtx.Lock()
				errs = errors.Join(errs, err)
				mtx.Unlock()
			}
			wg.Done()
		}(s)
	}
	wg.Wait()

	return ctx, alerts, errs
}

type NotifyReason int

const (
	ReasonDoNotNotify NotifyReason = iota
	ReasonFirstNotification
	ReasonNewAlertsInGroup
	ReasonNewResolvedAlerts
	ReasonAllAlertsResolved
	ReasonRepeatIntervalElapsed
	ReasonUnknown
)

func (r NotifyReason) shouldNotify() bool {
	return r != ReasonDoNotNotify
}

func (r NotifyReason) String() string {
	switch r {
	case ReasonDoNotNotify:
		return "none"
	case ReasonFirstNotification:
		return "first notification"
	case ReasonNewAlertsInGroup:
		return "new alerts added"
	case ReasonNewResolvedAlerts:
		return "some alerts resolved"
	case ReasonAllAlertsResolved:
		return "all alerts resolved"
	case ReasonRepeatIntervalElapsed:
		return "repeat interval elapsed"
	default:
		return "unknown"
	}
}

func utcNow() time.Time {
	return time.Now().UTC()
}

// Wrap a slice in a struct so we can store a pointer in sync.Pool.
type hashBuffer struct {
	buf []byte
}

var hashBuffers = sync.Pool{
	New: func() any { return &hashBuffer{buf: make([]byte, 0, 1024)} },
}

func hashAlert(a *alert.Alert) uint64 {
	const sep = '\xff'

	hb := hashBuffers.Get().(*hashBuffer)
	defer hashBuffers.Put(hb)
	b := hb.buf[:0]

	names := make(model.LabelNames, 0, len(a.Labels))

	for ln := range a.Labels {
		names = append(names, ln)
	}
	sort.Sort(names)

	for _, ln := range names {
		b = append(b, string(ln)...)
		b = append(b, sep)
		b = append(b, string(a.Labels[ln])...)
		b = append(b, sep)
	}

	if source := a.ProviderSource().Fingerprint(); source != a.Fingerprint() {
		// Extra separators distinguish projected membership from every UTF-8 label tuple.
		b = append(b, sep, sep)
		b = binary.BigEndian.AppendUint64(b, uint64(source))
	}
	hash := xxhash.Sum64(b)

	return hash
}

// HashAlert returns the hash used for alert membership in the notification log.
// It differs from Alert.Fingerprint, which is used by the alerts API.
func HashAlert(a *alert.Alert) uint64 {
	return hashAlert(a)
}
