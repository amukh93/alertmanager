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

package mem

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/model"
	"github.com/prometheus/common/promslog"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/eventrecorder"
	"github.com/prometheus/alertmanager/provider"
)

var autoResolveLabels = model.LabelSet{"alertname": "AutoResolveRepeat", "resolution_mode": "trap_clear"}

// post builds what api/v2 stores for one receiver post: an explicit endsAt is the
// sender's; none means the resolve timeout (1 h) from the post time.
func post(at time.Time, start time.Time, ends time.Time, annotations model.LabelSet) *alert.Alert {
	timeout := ends.IsZero()
	if timeout {
		ends = at.Add(time.Hour)
	}
	a := alert.New(model.Alert{Labels: autoResolveLabels.Clone(), Annotations: annotations, StartsAt: start, EndsAt: ends}, at, timeout)
	a.EndTimeSource = alert.EndTimeSourceSender
	if timeout {
		a.EndTimeSource, a.ResolveTimeout = alert.EndTimeSourceAlertmanagerTimeout, time.Hour
	}
	return a
}

func storeOf(t *testing.T) *Alerts {
	t.Helper()
	alerts, err := NewAlerts(context.Background(), 30*time.Minute, 0, noopCallback{}, promslog.NewNopLogger(), eventrecorder.NopRecorder(), prometheus.NewRegistry(), nil)
	require.NoError(t, err)
	t.Cleanup(alerts.Close)
	return alerts
}

func put(t *testing.T, alerts *Alerts, a *alert.Alert) *alert.Alert {
	t.Helper()
	require.NoError(t, alerts.Put(context.Background(), a))
	stored, err := alerts.Get(a.Fingerprint())
	require.NoError(t, err)
	return stored
}

// OSC-1405: unstamped repeats of a stamped, active alert restart its own clock.
func TestUnstampedRepeatKeepsTheAutoResolveClock(t *testing.T) {
	alerts := storeOf(t)
	start := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	marked := model.LabelSet{"summary": "s", AutoResolveAnnotation: "24h"}
	put(t, alerts, post(start, start, start.Add(24*time.Hour), marked))

	first := start.Add(30 * time.Minute)
	stored := put(t, alerts, post(first, first, time.Time{}, model.LabelSet{"summary": "s2"}))
	require.Equal(t, first.Add(24*time.Hour), stored.EndsAt)
	require.True(t, stored.Timeout, "as 26.4.6 after a kept sender end: the next post replaces this end")
	require.Equal(t, alert.EndTimeSourceSender, stored.EndTimeSource)
	require.Equal(t, model.LabelSet{"summary": "s2"}, stored.Annotations, "the post's annotations are not changed")
	require.Equal(t, 24*time.Hour, stored.AutoResolveAfter)

	second := start.Add(90 * time.Minute)
	stored = put(t, alerts, post(second, second, time.Time{}, model.LabelSet{"summary": "s3"}))
	require.Equal(t, second.Add(24*time.Hour), stored.EndsAt, "a second unstamped repeat must not fall back to the 1 h timeout")
	require.Equal(t, model.LabelSet{"summary": "s3"}, stored.Annotations)
	require.Equal(t, 24*time.Hour, stored.AutoResolveAfter)
	require.Equal(t, start, stored.StartsAt)
}

// OSC-1405: a duration equal to the timeout is kept; a shorter one is left to the timeout (never earlier than before).
func TestUnstampedRepeatKeepsADurationEqualToTheTimeout(t *testing.T) {
	alerts := storeOf(t)
	start := time.Now().Add(-time.Minute).Truncate(time.Second)
	put(t, alerts, post(start, start, start.Add(time.Hour), model.LabelSet{AutoResolveAnnotation: "3600s"}))
	at := start.Add(time.Minute)
	stored := put(t, alerts, post(at, at, time.Time{}, nil))
	require.Equal(t, at.Add(time.Hour), stored.EndsAt)
	require.Equal(t, alert.EndTimeSourceSender, stored.EndTimeSource)
	require.Equal(t, time.Hour, stored.AutoResolveAfter)
}

func TestUnstampedRepeatLeavesAShortDurationToTheTimeout(t *testing.T) {
	alerts := storeOf(t)
	start := time.Now().Add(-time.Minute).Truncate(time.Second)
	put(t, alerts, post(start, start, start.Add(5*time.Minute), model.LabelSet{AutoResolveAnnotation: "300s"}))
	at := start.Add(time.Minute)
	stored := put(t, alerts, post(at, at, time.Time{}, nil))
	require.True(t, stored.Timeout)
	require.Equal(t, at.Add(time.Hour), stored.EndsAt, "unchanged upstream merge: the later timeout end wins")
	_, marked := stored.Annotations[AutoResolveAnnotation]
	require.False(t, marked)
}

func TestUnstampedRepeatWithoutMarkerKeepsTheTimeout(t *testing.T) {
	alerts := storeOf(t)
	start := time.Now().Add(-time.Minute).Truncate(time.Second)
	put(t, alerts, post(start, start, time.Time{}, model.LabelSet{"summary": "s"}))
	at := start.Add(30 * time.Second)
	stored := put(t, alerts, post(at, at, time.Time{}, model.LabelSet{"summary": "s"}))
	require.True(t, stored.Timeout)
	require.Equal(t, alert.EndTimeSourceAlertmanagerTimeout, stored.EndTimeSource)
	require.Equal(t, at.Add(time.Hour), stored.EndsAt)
	_, marked := stored.Annotations[AutoResolveAnnotation]
	require.False(t, marked)
}

func TestRepeatAfterTheStampedTimeStartsAfresh(t *testing.T) {
	alerts := storeOf(t)
	start := time.Now().Add(-3 * time.Hour).Truncate(time.Second)
	put(t, alerts, post(start, start, start.Add(time.Hour), model.LabelSet{AutoResolveAnnotation: "1h"}))
	at := time.Now().Truncate(time.Second)
	stored := put(t, alerts, post(at, at, time.Time{}, nil))
	require.True(t, stored.Timeout, "the alert had already ended: a new occurrence gets no inherited time")
	_, marked := stored.Annotations[AutoResolveAnnotation]
	require.False(t, marked)
}

func TestUnparseableMarkerKeepsTheTimeout(t *testing.T) {
	alerts := storeOf(t)
	start := time.Now().Add(-time.Minute).Truncate(time.Second)
	put(t, alerts, post(start, start, start.Add(24*time.Hour), model.LabelSet{AutoResolveAnnotation: "soon"}))
	at := start.Add(30 * time.Second)
	stored := put(t, alerts, post(at, at, time.Time{}, nil))
	require.True(t, stored.Timeout, "unchanged upstream merge: no inherited clock")
	require.Equal(t, start.Add(24*time.Hour), stored.EndsAt, "upstream Merge keeps the later explicit end once")
	_, marked := stored.Annotations[AutoResolveAnnotation]
	require.False(t, marked)
}

func TestStampedRepeatIsUnchanged(t *testing.T) {
	alerts := storeOf(t)
	start := time.Now().Add(-time.Minute).Truncate(time.Second)
	put(t, alerts, post(start, start, start.Add(24*time.Hour), model.LabelSet{AutoResolveAnnotation: "24h"}))
	at := start.Add(30 * time.Second)
	stored := put(t, alerts, post(at, at, at.Add(2*time.Hour), model.LabelSet{AutoResolveAnnotation: "2h"}))
	require.Equal(t, start.Add(24*time.Hour), stored.EndsAt, "upstream Merge: the later explicit end is kept")
	require.Equal(t, model.LabelValue("2h"), stored.Annotations[AutoResolveAnnotation])
}

func TestParseAutoResolve(t *testing.T) {
	for value, want := range map[model.LabelValue]time.Duration{
		"24h": 24 * time.Hour, " 24H ": 24 * time.Hour, "30m": 30 * time.Minute, "2d": 48 * time.Hour,
		"86400s": 24 * time.Hour, "0h": 0, "": 0, "24": 0, "1w": 0,
		"365d": 365 * 24 * time.Hour, "31536000s": 365 * 24 * time.Hour, "366d": 0, "110000d": 0,
		"999999999d": 0, "999999999s": 0, "8760h": 365 * 24 * time.Hour, "8761h": 0,
	} {
		got, ok := parseAutoResolve(value)
		require.Equal(t, want, got, value)
		require.Equal(t, want != 0, ok, value)
	}
}

// Kiro r3 F1: a marker beyond the cap leaves the post as before (no overflowed end).
func TestOversizedMarkerKeepsTheTimeout(t *testing.T) {
	alerts := storeOf(t)
	start := time.Now().Add(-time.Minute).Truncate(time.Second)
	put(t, alerts, post(start, start, start.Add(24*time.Hour), model.LabelSet{AutoResolveAnnotation: "110000d"}))
	at := start.Add(30 * time.Second)
	stored := put(t, alerts, post(at, at, time.Time{}, nil))
	require.True(t, stored.Timeout)
	require.Equal(t, start.Add(24*time.Hour), stored.EndsAt)
}

// Kiro r3 F4: a clear post never restarts a clock. Alertmanager identity is every label, so a clear
// shares a fingerprint only with an alert that has the same clear labels; the guard holds even then.
func TestClearPostDoesNotRestartTheClock(t *testing.T) {
	for _, clear := range []model.LabelSet{{"severity": "Cleared"}, {"is_resolution": "true"}} {
		alerts := storeOf(t)
		labels := autoResolveLabels.Merge(clear)
		start := time.Now().Add(-time.Minute).Truncate(time.Second)
		first := alert.New(model.Alert{Labels: labels, Annotations: model.LabelSet{AutoResolveAnnotation: "24h"},
			StartsAt: start, EndsAt: start.Add(24 * time.Hour)}, start, false)
		first.EndTimeSource = alert.EndTimeSourceSender
		put(t, alerts, first)
		at := start.Add(30 * time.Second)
		repeat := alert.New(model.Alert{Labels: labels.Clone(), StartsAt: at, EndsAt: at.Add(time.Hour)}, at, true)
		repeat.EndTimeSource, repeat.ResolveTimeout = alert.EndTimeSourceAlertmanagerTimeout, time.Hour
		stored := put(t, alerts, repeat)
		require.True(t, stored.Timeout, clear)
		_, marked := stored.Annotations[AutoResolveAnnotation]
		require.False(t, marked, clear)
	}
}

// Plan r4 review F1 (Claude) and F3 (Kiro): the inherited duration is internal, and a later
// stamped repeat with a shorter time wins as on 26.4.6; the next unstamped repeat follows it.
func TestInheritedDurationIsInternalAndFollowsTheLatestStamp(t *testing.T) {
	alerts := storeOf(t)
	start := time.Now().Add(-time.Hour).Truncate(time.Second)
	put(t, alerts, post(start, start, start.Add(24*time.Hour), model.LabelSet{AutoResolveAnnotation: "24h"}))
	first := start.Add(time.Minute)
	put(t, alerts, post(first, first, time.Time{}, nil))
	stamped := start.Add(2 * time.Minute)
	stored := put(t, alerts, post(stamped, stamped, stamped.Add(2*time.Hour), model.LabelSet{AutoResolveAnnotation: "2h"}))
	require.Equal(t, stamped.Add(2*time.Hour), stored.EndsAt, "26.4.6 result for a stamped repeat after an unstamped one")
	require.Equal(t, time.Duration(0), stored.AutoResolveAfter)
	last := start.Add(3 * time.Minute)
	stored = put(t, alerts, post(last, last, time.Time{}, nil))
	require.Equal(t, last.Add(2*time.Hour), stored.EndsAt, "last repeat + the latest stamped time")
	require.Equal(t, 2*time.Hour, stored.AutoResolveAfter)
	_, marked := stored.Annotations[AutoResolveAnnotation]
	require.False(t, marked)
}

// Plan r5 review F6 (fork main only): a post admitted by native persistence keeps
// today's merge, so its journaled lease end still equals the stored end.
func TestPersistenceAdmittedRepeatIsLeftAsBefore(t *testing.T) {
	alerts := storeOf(t)
	start := time.Now().Add(-time.Minute).Truncate(time.Second)
	put(t, alerts, post(start, start, start.Add(24*time.Hour), model.LabelSet{AutoResolveAnnotation: "24h"}))
	at := start.Add(30 * time.Second)
	repeat := post(at, at, time.Time{}, nil)
	ctx := context.WithValue(context.Background(), persistenceContext{}, func(*alert.Alert) error { return nil })
	alerts.mtx.Lock()
	var messages []*provider.Alert
	err := alerts.putLocked(ctx, &messages, repeat)
	alerts.mtx.Unlock()
	require.NoError(t, err)
	stored, err := alerts.Get(repeat.Fingerprint())
	require.NoError(t, err)
	require.Equal(t, start.Add(24*time.Hour), stored.EndsAt, "unchanged upstream merge")
	require.Equal(t, time.Duration(0), stored.AutoResolveAfter)
}

// A restore that replaces the stored occurrence keeps its journaled end, even when it is an unstamped repeat.
func TestReplacingRestoreKeepsItsExactEnd(t *testing.T) {
	alerts := storeOf(t)
	start := time.Now().Add(-time.Minute).Truncate(time.Second)
	put(t, alerts, post(start, start, start.Add(24*time.Hour), model.LabelSet{AutoResolveAnnotation: "24h"}))
	at := start.Add(30 * time.Second)
	restored := post(at, at, time.Time{}, nil)
	end := restored.EndsAt
	ctx := context.WithValue(context.Background(), persistenceReplace{}, true)
	alerts.mtx.Lock()
	var messages []*provider.Alert
	err := alerts.putLocked(ctx, &messages, restored)
	alerts.mtx.Unlock()
	require.NoError(t, err)
	stored, err := alerts.Get(restored.Fingerprint())
	require.NoError(t, err)
	require.Equal(t, end, stored.EndsAt)
	require.Equal(t, time.Duration(0), stored.AutoResolveAfter)
}

// OSC-1807 stores an ordered webhook repeat without Merge. It must restart the alert's own clock too,
// and an ordered clear must still end the alert at once.
func TestOrderedWebhookRepeatKeepsTheAutoResolveClock(t *testing.T) {
	alerts := storeOf(t)
	start := time.Now().Add(-time.Minute).Truncate(time.Second)
	order := func(kind byte, at time.Time) model.LabelSet {
		return model.LabelSet{alert.WebhookOrder: model.LabelValue(fmt.Sprintf("v1:%064x:%c:%d", 1, kind, at.UnixMicro()))}
	}
	first := order('f', start)
	first[AutoResolveAnnotation] = "24h"
	put(t, alerts, post(start, start, start.Add(24*time.Hour), first))
	for _, after := range []time.Duration{10 * time.Second, 20 * time.Second} {
		at := start.Add(after)
		stored := put(t, alerts, post(at, at, time.Time{}, order('f', at)))
		require.Equal(t, start, stored.StartsAt)
		require.Equal(t, at.Add(24*time.Hour), stored.EndsAt)
		require.Equal(t, 24*time.Hour, stored.AutoResolveAfter)
	}
	at := start.Add(30 * time.Second)
	stored := put(t, alerts, post(at, at, at, order('c', at)))
	require.Equal(t, at, stored.EndsAt)
	require.True(t, stored.Resolved())
}

// Code review r1 F3: a stored later sender end still wins over the inherited clock (26.4.6 result).
func TestStoredLaterSenderEndStillWins(t *testing.T) {
	alerts := storeOf(t)
	start := time.Now().Add(-time.Minute).Truncate(time.Second)
	put(t, alerts, post(start, start, start.Add(24*time.Hour), model.LabelSet{AutoResolveAnnotation: "24h"}))
	stamped := start.Add(10 * time.Second)
	put(t, alerts, post(stamped, stamped, stamped.Add(2*time.Hour), model.LabelSet{AutoResolveAnnotation: "2h"}))
	at := start.Add(20 * time.Second)
	stored := put(t, alerts, post(at, at, time.Time{}, nil))
	require.Equal(t, start.Add(24*time.Hour), stored.EndsAt)
}
