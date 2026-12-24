// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/promslog"
	"net/http"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/config"
	"github.com/prometheus/alertmanager/eventrecorder"
	"github.com/prometheus/alertmanager/provider/mem"
	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"
)

func TestReceiver(t *testing.T) {
	for _, retry := range []bool{true, false} {
		name := "first-late-clear"
		if retry {
			name = "retried-late-clear"
		}
		t.Run(name, func(t *testing.T) { testReceiver(t, retry) })
	}
}

func testReceiver(t *testing.T, retry bool) {
	t.Parallel()
	s, _, n := fixture(t)
	now := n
	token := strings.Repeat("a", 32)
	var sent []model.Alert
	var fail bool
	build := func(db *Store) *Receiver {
		r, err := NewReceiver(db, "site", "producer", "infra", token, func(_ context.Context, a model.Alert) error {
			if fail {
				return ErrCapacity
			}
			sent = append(sent, a)
			return nil
		})
		require.NoError(t, err)
		r.now = func() time.Time { return now }
		return r
	}
	r := build(s)
	rules := []config.PersistenceRule{{ID: "1777bf37-9333-4d2b-96fc-731c346470b5", Name: "cpu", DurationSeconds: 60, Matchers: []config.ManagedInhibitionMatcher{{Label: "alertname", Operator: "=", Value: "cpu"}}}}
	settings := TypeSettings{Included: []string{"vmalert"}}
	require.NoError(t, r.Publish(1, settings, rules))
	post := func(auth string, batch ...model.Alert) int {
		raw, err := json.Marshal(batch)
		require.NoError(t, err)
		req := httptest.NewRequest("POST", "https://receiver/api/v2/alerts", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+auth)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	now = n.Add(time.Second)
	sample := func(instance string) model.Alert {
		return model.Alert{Labels: model.LabelSet{"type": "vmalert", "alertname": "cpu", "alertgroup": "infra", "instance": model.LabelValue(instance)}, StartsAt: now, EndsAt: now.Add(5 * time.Minute)}
	}
	a, b := sample("a"), sample("b")
	require.Equal(t, 401, post("bad", a))
	require.Equal(t, 400, post(token, a, a))
	brief := sample("short")
	brief.EndsAt = now.Add(5 * time.Second)
	require.Equal(t, 503, post(token, brief))
	b.Labels["alertgroup"] = "other"
	require.Equal(t, 400, post(token, a, b))
	b.Labels["alertgroup"] = "infra"
	require.Empty(t, s.rows(t))
	b.Labels["severity"] = "critical"
	fail = true
	require.Equal(t, 503, post(token, a, b))
	fail = false
	now = now.Add(61 * time.Second)
	require.Equal(t, 200, post(token, a, b))
	require.Empty(t, s.deliveries(t))
	// Severity is part of native identity. A warning remains held even if
	// a critical alert with the same other labels bypasses the wait.
	b.Labels = b.Labels.Clone()
	b.Labels["severity"] = "warning"
	b.EndsAt = b.EndsAt.Add(time.Minute)
	require.Equal(t, 200, post(token, b))
	require.Len(t, s.rows(t), 2)
	require.Len(t, sent, 1)
	a.EndsAt = now
	b.EndsAt = now
	require.Equal(t, 200, post(token, a, b))
	require.Empty(t, s.rows(t))
	c := sample("c")
	require.Equal(t, 200, post(token, c))
	db := restart(t, s, now)
	r = build(db)
	require.NoError(t, r.Publish(2, TypeSettings{}, []config.PersistenceRule{}))
	require.Equal(t, 200, post(token, a))
	require.Len(t, sent, 1)
	now = now.Add(61 * time.Second)
	c.EndsAt = now.Add(5 * time.Minute)
	// Expiry while queued must not turn a live refresh into a clear.
	for _, tick := range []int{2, 3} {
		calls := 0
		r.now = func() time.Time {
			calls++
			if calls >= tick {
				return c.EndsAt
			}
			return now
		}
		require.Equal(t, 503, post(token, c))
		require.Empty(t, db.deliveries(t))
		require.Len(t, db.rows(t), 1)
	}
	r.now = func() time.Time { return now }
	fail = true
	require.Equal(t, 503, post(token, c))
	require.Empty(t, db.rows(t))
	require.Empty(t, db.deliveries(t))
	fail = false
	require.Equal(t, 200, post(token, c))
	c.EndsAt = c.EndsAt.Add(time.Minute)
	require.Equal(t, 200, post(token, c))
	require.Len(t, sent, 3)
	require.NoError(t, r.Publish(3, settings, rules))
	now = now.Add(time.Second)
	c.EndsAt = now
	if retry {
		fail = true
		require.Equal(t, 503, post(token, c))
		fail = false
	}
	if retry {
		now = now.Add(time.Second)
	} else {
		now = now.Add(7 * time.Minute)
	}
	next := sample("c")
	require.Equal(t, 200, post(token, next))
	require.Len(t, db.rows(t), 1)
	// Retry the failed clear after the original lease sweep, with a
	// newer occurrence still waiting under the same labels.
	if retry {
		now = now.Add(7 * time.Minute)
	}
	require.Equal(t, 200, post(token, c))
	require.Len(t, sent, 4)
	require.Equal(t, c, sent[3])
	require.Len(t, db.rows(t), 1)
	require.Empty(t, db.deliveries(t))
	require.NoError(t, r.Publish(4, TypeSettings{}, []config.PersistenceRule{}))
	require.NoError(t, db.Close())
	require.Equal(t, 200, post(token, sample("ordinary")))
	// Ordinary traffic stays independent of the wait store.
	old := sample("old")
	require.Equal(t, 200, post(token, old))
	for i := 0; i <= db.limit; i++ {
		require.Equal(t, 200, post(token, sample(strings.Repeat("x", i+1))))
	}
	require.NoError(t, r.Publish(5, settings, rules))
	require.Equal(t, 200, post(token, old))
	count := len(sent)
	clearOld := old
	clearOld.EndsAt = now
	require.Equal(t, 200, post(token, clearOld))
	require.Equal(t, 200, post(token, old))
	require.Len(t, sent, count+1)
}

func TestExpiredReceiverFence(t *testing.T) {
	t.Parallel()
	for _, clearFirst := range []bool{true, false} {
		s, e, n := fixture(t)
		a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Minute)}
		_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
		require.NoError(t, err)
		at := n.Add(20 * time.Minute)
		require.NoError(t, s.Advance(at))
		db := restart(t, s, at)
		require.Empty(t, db.rows(t))
		if clearFirst {
			a.EndsAt = at
			state, err := db.ObserveVMAlert(e.Key, vmSource, a, Policy{}, at)
			require.NoError(t, err)
			require.Equal(t, Discarded, state)
		}
		a.EndsAt = at.Add(time.Minute)
		state, err := db.ObserveVMAlert(e.Key, vmSource, a, policy(), at)
		if clearFirst {
			require.ErrorIs(t, err, ErrStale)
		} else {
			require.NoError(t, err)
			require.Equal(t, Pending, state)
			require.Equal(t, at, db.rows(t)[0].FirstSeen)
		}
		require.Empty(t, db.deliveries(t))
	}
}

func TestExpiredOriginalLease(t *testing.T) {
	t.Parallel()
	for _, enabled := range []bool{false, true} {
		s, e, n := fixture(t)
		a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Hour)}
		_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
		require.NoError(t, err)
		at := n.Add(18 * time.Minute)
		require.NoError(t, s.Advance(at))
		db := restart(t, s, at)
		var p Policy
		if enabled {
			p = policy()
		}
		_, err = db.ObserveVMAlert(e.Key, vmSource, a, p, at)
		require.ErrorIs(t, err, ErrStale)
		a.EndsAt = a.EndsAt.Add(time.Minute)
		state, err := db.ObserveVMAlert(e.Key, vmSource, a, p, at)
		require.NoError(t, err)
		if enabled {
			require.Equal(t, Pending, state)
		} else {
			require.Equal(t, Immediate, state)
		}
	}
}

func TestReceiverTLSProvider(t *testing.T) {
	t.Parallel()
	s, _, _ := fixture(t)
	alerts, err := mem.NewAlerts(t.Context(), time.Minute, 0, nil, promslog.NewNopLogger(), eventrecorder.NopRecorder(), prometheus.NewRegistry(), nil)
	require.NoError(t, err)
	t.Cleanup(alerts.Close)
	token := strings.Repeat("b", 32)
	r, err := NewReceiver(s, "site", "producer", "infra", token, func(ctx context.Context, a model.Alert) error {
		stored := alert.New(a, time.Now(), false)
		stored.EndTimeSource = alert.EndTimeSourceSender
		return alerts.Put(ctx, stored)
	})
	require.NoError(t, err)
	now := time.Now()
	r.now = func() time.Time { return now }
	rules := []config.PersistenceRule{{ID: "1777bf37-9333-4d2b-96fc-731c346470b5", Name: "cpu", DurationSeconds: 60, Matchers: []config.ManagedInhibitionMatcher{{Label: "alertname", Operator: "=", Value: "cpu"}}}}
	require.NoError(t, r.Publish(1, TypeSettings{Included: []string{"vmalert"}}, rules))
	server := httptest.NewTLSServer(r)
	defer server.Close()
	now = now.Add(time.Second)
	held := model.Alert{Labels: model.LabelSet{"type": "vmalert", "alertgroup": "infra", "alertname": "cpu"}, StartsAt: now, EndsAt: now.Add(5 * time.Minute)}
	other := held
	other.Labels = held.Labels.Clone()
	other.Labels["alertname"] = "disk"
	send := func(batch ...model.Alert) {
		body, err := json.Marshal(batch)
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(t.Context(), "POST", server.URL+"/api/v2/alerts", bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := server.Client().Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, 200, resp.StatusCode)
	}
	send(held, other)
	_, err = alerts.Get(other.Fingerprint())
	require.NoError(t, err)
	_, err = alerts.Get(held.Fingerprint())
	require.Error(t, err)
	require.Len(t, s.rows(t), 1)
	now = now.Add(time.Second)
	require.NoError(t, r.Publish(2, TypeSettings{}, []config.PersistenceRule{}))
	refresh := held
	refresh.Labels = held.Labels.Clone()
	refresh.Labels["__oscar_managed_native"] = "reserved"
	refresh.Labels["__oscar_managed_lifecycle"] = "reserved"
	refresh.EndsAt = held.EndsAt.Add(time.Minute)
	send(refresh)
	_, err = alerts.Get(refresh.Fingerprint())
	require.Error(t, err)
	_, err = alerts.Get(held.Fingerprint())
	require.Error(t, err)
	require.Len(t, s.rows(t), 1)
	held.EndsAt = now
	send(held)
	require.Empty(t, s.rows(t))
	require.Empty(t, s.deliveries(t))
	_, err = alerts.Get(held.Fingerprint())
	require.Error(t, err)
}

// Volatile publication is reserved for isolated receiver tests.
var NewReceiver = newReceiver

func (r *Receiver) Publish(revision int64, settings TypeSettings, rules []config.PersistenceRule) error {
	current := r.policy.Load()
	if current != nil && current.receipt.Revision >= revision {
		return ErrConflict
	}
	next := &compiledPolicy{enabled: true, since: r.now(), receipt: Receipt{Revision: revision}}
	if err := next.rules.Publish(revision, settings, rules); err != nil {
		return err
	}
	r.policy.Store(next)
	return nil
}

func TestOrdinaryReleaseRejectsExperimentalJournal(t *testing.T) {
	s, e, n := fixture(t)
	require.NoError(t, s.CheckOrdinaryRelease())
	released(t, s, e, n)
	require.ErrorIs(t, s.CheckOrdinaryRelease(), ErrConflict)
	pending := s.deliveries(t)
	require.Len(t, pending, 1)
	require.NoError(t, s.Ack(pending[0].ID))
	require.Empty(t, s.deliveries(t))
	require.ErrorIs(t, s.CheckOrdinaryRelease(), ErrConflict)
}

func TestOrdinaryRotationPreservesFreshWait(t *testing.T) {
	s, _, now := fixture(t)
	sent := 0
	r, err := NewReceiver(s, "site", "producer", "infra", strings.Repeat("b", 32), func(context.Context, model.Alert) error { sent++; return nil })
	require.NoError(t, err)
	r.now = func() time.Time { return now }
	rules := []config.PersistenceRule{{ID: "1777bf37-9333-4d2b-96fc-731c346470b5", Name: "cpu", DurationSeconds: 60, Matchers: []config.ManagedInhibitionMatcher{{Label: "alertname", Operator: "=", Value: "cpu"}}}}
	require.NoError(t, r.Publish(1, TypeSettings{Included: []string{"vmalert"}}, rules))
	now = now.Add(time.Second)
	makeSample := func(name string) sample {
		a := model.Alert{Labels: model.LabelSet{"type": "vmalert", "alertgroup": "infra", "alertname": model.LabelValue(name)}, StartsAt: now, EndsAt: now.Add(5 * time.Minute)}
		raw, err := json.Marshal([]model.Alert{a})
		require.NoError(t, err)
		items, err := r.decode(bytes.NewReader(raw), now)
		require.NoError(t, err)
		return items[0]
	}
	for i := 1; i <= s.limit+1; i++ {
		require.NoError(t, r.receive(t.Context(), makeSample(strings.Repeat("x", i)), now))
	}
	cpu := makeSample("cpu")
	require.NoError(t, r.receive(t.Context(), cpu, now))
	require.Len(t, s.rows(t), 1)
	require.Equal(t, s.limit+1, sent)
	now = now.Add(61 * time.Second)
	cpu.vm.EndsAt = cpu.vm.EndsAt.Add(time.Minute)
	cpu.alert.EndsAt = cpu.vm.EndsAt
	require.NoError(t, r.receive(t.Context(), cpu, now))
	require.Empty(t, s.rows(t))
	for i := 1; i <= s.limit+1; i++ {
		require.NoError(t, r.receive(t.Context(), makeSample(strings.Repeat("y", i)), now))
	}
	before := sent
	require.NoError(t, r.receive(t.Context(), cpu, now))
	require.Equal(t, before+1, sent)
	require.Empty(t, s.rows(t))
}

func TestOrdinaryReleaseRejectsUnindexedAccepted(t *testing.T) {
	s, e, n := fixture(t)
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	cmd := Release{Key: e.Key, Occurrence: e.Occurrence, Revision: 5, Actor: "admin", Reason: "wrong rule", Request: "r1-cpu", Authorized: true}
	require.NoError(t, s.Release(cmd, n))
	require.NoError(t, s.Ack(s.deliveries(t)[0].ID))
	require.ErrorIs(t, s.CheckOrdinaryRelease(), ErrConflict)
}

func TestReleasedAlertsDoNotConsumeWaitSlots(t *testing.T) {
	s, _, now := fixture(t)
	s.limit = 1
	var sent []model.Alert
	r, err := NewReceiver(s, "site", "producer", "infra", strings.Repeat("b", 32), func(_ context.Context, a model.Alert) error { sent = append(sent, a); return nil })
	require.NoError(t, err)
	r.now = func() time.Time { return now }
	rules := []config.PersistenceRule{{ID: "1777bf37-9333-4d2b-96fc-731c346470b5", Name: "cpu", DurationSeconds: 60, Matchers: []config.ManagedInhibitionMatcher{{Label: "alertname", Operator: "=", Value: "cpu"}}}}
	require.NoError(t, r.Publish(1, TypeSettings{Included: []string{"vmalert"}}, rules))
	send := func(instance string, start time.Time) {
		a := model.Alert{Labels: model.LabelSet{"type": "vmalert", "alertgroup": "infra", "alertname": "cpu", "instance": model.LabelValue(instance)}, StartsAt: start, EndsAt: now.Add(5 * time.Minute)}
		raw, err := json.Marshal([]model.Alert{a})
		require.NoError(t, err)
		items, err := r.decode(bytes.NewReader(raw), now)
		require.NoError(t, err)
		require.NoError(t, r.receive(t.Context(), items[0], now))
	}
	now = now.Add(time.Second)
	first := now
	send("a", first)
	now = now.Add(61 * time.Second)
	send("a", first)
	require.Len(t, sent, 1)
	second := now
	send("b", second)
	for range 3 {
		now = now.Add(21 * time.Second)
		send("a", first)
		send("b", second)
	}
	require.Len(t, sent, 5)
	require.Equal(t, model.LabelValue("b"), sent[4].Labels["instance"])
	now = now.Add(6 * time.Minute)
	send("a", first)
	require.Len(t, sent, 6)
	clear := sent[4]
	clear.EndsAt = now
	raw, err := json.Marshal([]model.Alert{clear})
	require.NoError(t, err)
	items, err := r.decode(bytes.NewReader(raw), now)
	require.NoError(t, err)
	require.NoError(t, r.receive(t.Context(), items[0], now))
	require.Len(t, sent, 7)
	require.Equal(t, clear, sent[6])
	require.Empty(t, s.rows(t))
}

func TestSharedNotifier(t *testing.T) {
	s, _, now := fixture(t)
	token := strings.Repeat("v", 32)
	var sent []model.Alert
	var fail bool
	r, err := NewReceiver(s, "site", "producer", "infra", token, func(_ context.Context, a model.Alert) error {
		if fail {
			return ErrDelivery
		}
		sent = append(sent, a)
		return nil
	})
	require.NoError(t, err)
	r.now = func() time.Time { return now }
	require.NoError(t, r.Publish(1, TypeSettings{Included: []string{"vmalert"}}, []config.PersistenceRule{{ID: "1777bf37-9333-4d2b-96fc-731c346470b5", Name: "cpu", DurationSeconds: 60, Matchers: []config.ManagedInhibitionMatcher{{Label: "alertname", Operator: "=", Value: "cpu"}}}}))
	now = now.Add(time.Second)
	shared := (&ManagedReceiver{receiver: r}).SharedNotifier()
	post := func(handler http.Handler, scheme, auth string, batch ...model.Alert) int {
		raw, err := json.Marshal(batch)
		require.NoError(t, err)
		req := httptest.NewRequest("POST", scheme+"://vm/api/v2/alerts", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+auth)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code
	}
	send := func(batch ...model.Alert) int { return post(shared, "https", token, batch...) }
	item := func(group, kind string) model.Alert {
		return model.Alert{Labels: model.LabelSet{"alertname": "cpu", "alertgroup": model.LabelValue(group), "type": model.LabelValue(kind)}, StartsAt: now, EndsAt: now.Add(time.Minute)}
	}
	held, other, missing, excluded := item("infra", "vmalert"), item("other", "vmalert"), item("infra", ""), item("infra", "webhook")
	other.EndsAt = now.Add(2 * time.Second)
	other.Annotations = model.LabelSet{"__oscar_managed_lifecycle": "discard"}
	require.Equal(t, 401, post(shared, "http", token, other))
	require.Equal(t, 401, post(shared, "https", "bad", other))
	require.Equal(t, 400, post(r, "https", token, other))
	require.Equal(t, 400, send(other, held, model.Alert{}))
	require.Equal(t, 400, send(other, other))
	require.Empty(t, sent)
	require.Empty(t, s.rows(t))
	for i, validity := range []time.Duration{20, 29, 30, 31} {
		short := item("infra", "vmalert")
		short.Labels["instance"] = model.LabelValue(now.Format(time.RFC3339Nano))
		other.EndsAt = now.Add(2 * time.Second)
		short.EndsAt = now.Add(validity * time.Second)
		batch := []model.Alert{short, other}
		if i%2 != 0 {
			batch[0], batch[1] = batch[1], batch[0]
		}
		require.Equal(t, 200, send(batch...))
		require.Len(t, sent, 1)
		require.True(t, sent[0].EndsAt.After(now))
		require.Len(t, s.rows(t), 1)
		now = short.EndsAt.Add(time.Second)
		require.Equal(t, 200, send(batch...))
		require.Len(t, sent, 2)
		require.True(t, sent[1].EndsAt.Equal(other.EndsAt))
		// A replay at the original end cannot clear the wait.
		require.Len(t, s.rows(t), 1)
		short.EndsAt = now
		require.Equal(t, 200, send(short))
		require.Empty(t, s.rows(t))

		sent = nil
	}
	tooLong := item("infra", "vmalert")
	tooLong.EndsAt = now.Add(25 * time.Hour)
	other.EndsAt = now.Add(2 * time.Second)
	require.Equal(t, 400, send(tooLong, other))
	require.Equal(t, 400, send(other, tooLong))
	require.Empty(t, sent)
	require.Empty(t, s.rows(t))
	sent = nil
	held = item("infra", "vmalert")
	require.Equal(t, 200, send(other, held, missing, excluded))
	require.Len(t, sent, 3)
	require.Empty(t, sent[0].Annotations)
	require.True(t, sent[0].EndsAt.Equal(other.EndsAt))
	require.NotContains(t, sent[1].Labels, model.LabelName("type"))
	require.Equal(t, excluded.Labels, sent[2].Labels)
	require.Len(t, s.rows(t), 1)
	require.Empty(t, r.ordinary)
	require.NoError(t, r.Publish(2, TypeSettings{}, []config.PersistenceRule{}))
	shortRetry := held
	shortRetry.EndsAt = now.Add(10 * time.Second)
	require.Equal(t, 200, send(shortRetry))
	require.Len(t, sent, 3)
	require.Len(t, s.rows(t), 1)
	r.capacity = 0
	fail = true
	require.Equal(t, 503, send(other))
	fail = false
	require.Equal(t, 200, send(other))
	require.Len(t, sent, 4)
	ticks := 0
	r.now = func() time.Time {
		ticks++
		if ticks == 1 {
			return now
		}
		return now.Add(3 * time.Second)
	}
	require.Equal(t, 503, send(other))
	require.Len(t, sent, 4)
	r.now = func() time.Time { return now }
	now = now.Add(time.Second)
	held.EndsAt = now
	other.EndsAt = now
	require.Equal(t, 200, send(held, other))
	require.Len(t, sent, 5)
	require.True(t, sent[4].EndsAt.Equal(now))
	require.Empty(t, r.ordinary)
	r.policy.Store(nil)
	require.Equal(t, 503, send(held, other))
	require.Len(t, sent, 6)
}

func TestSharedOrdinaryShortLease(t *testing.T) {
	s, _, now := fixture(t)
	token := strings.Repeat("v", 32)
	calls := 0
	fail := false
	r, err := NewReceiver(s, "site", "vm", "infra", token, func(context.Context, model.Alert) error {
		if fail {
			return ErrDelivery
		}
		calls++
		return nil
	})
	require.NoError(t, err)
	r.now = func() time.Time { return now }
	r.capacity = 1
	shared := (&ManagedReceiver{receiver: r}).SharedNotifier()
	send := func(name string, start, end time.Time) int {
		raw, err := json.Marshal([]model.Alert{{Labels: model.LabelSet{"type": "vmalert", "alertgroup": "infra", "alertname": model.LabelValue(name)}, StartsAt: start, EndsAt: end}})
		require.NoError(t, err)
		req := httptest.NewRequest("POST", "https://vm/api/v2/alerts", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		shared.ServeHTTP(w, req)
		return w.Code
	}
	require.NoError(t, r.Publish(1, TypeSettings{}, []config.PersistenceRule{}))
	require.NoError(t, s.Close())
	now = now.Add(time.Second)
	start := now
	end := now.Add(10 * time.Second)
	fail = true
	require.Equal(t, 503, send("cpu", start, end))
	fail = false
	require.Equal(t, 200, send("cpu", start, end))
	require.Equal(t, 503, send("other", start, end))
	now = now.Add(time.Second)
	require.Equal(t, 200, send("cpu", start, now))
	require.NoError(t, r.Publish(2, TypeSettings{Included: []string{"vmalert"}}, scopeSelection().Rules))
	require.Equal(t, 200, send("cpu", start, end))
	require.Equal(t, 2, calls)
	r.capacity = 2
	now = now.Add(time.Second)
	require.Equal(t, 200, send("unmatched", now, end))
	require.Equal(t, 3, calls)
}

func TestSharedReadiness(t *testing.T) {
	s, _, _ := fixture(t)
	zero, err := s.InitializePublication(Binding{"site", "vm", "infra"})
	require.NoError(t, err)
	token := strings.Repeat("p", 32)
	owner, err := Attach(s, zero, "false", token, func(context.Context, model.Alert) error {
		t.Fatal("readiness dispatched an alert")
		return nil
	})
	require.NoError(t, err)
	shared := owner.SharedNotifier()
	probe := func(ctx context.Context, handler http.Handler, auth, body string, values ...string) int {
		req := httptest.NewRequestWithContext(ctx, "POST", "https://native/api/v2/alerts", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+auth)
		for _, v := range values {
			req.Header.Add("X-OSCAR-Qualification-Probe", v)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code == 204 {
			require.Equal(t, []string{"shared-v1"}, w.Header().Values("X-OSCAR-Qualification-Ready"))
		} else {
			require.Empty(t, w.Header().Values("X-OSCAR-Qualification-Ready"))
		}
		return w.Code
	}
	ctx := t.Context()
	require.Equal(t, 204, probe(ctx, shared, token, "[]", "shared-v1"))
	require.Equal(t, 401, probe(ctx, shared, "bad", "[]", "shared-v1"))
	require.Equal(t, 400, probe(ctx, owner, token, "[]", "shared-v1"))
	require.Equal(t, 400, probe(ctx, shared, token, "[]"))
	require.Equal(t, 400, probe(ctx, shared, token, "[]", "shared-v1", "shared-v1"))
	require.Equal(t, 400, probe(ctx, shared, token, "[] ", "shared-v1"))
	require.Equal(t, 400, probe(ctx, shared, token, "[]", "unknown"))
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	require.Equal(t, 503, probe(cancelled, shared, token, "[]", "shared-v1"))
	owner.receiver.policy.Store(nil)
	require.Equal(t, 503, probe(ctx, shared, token, "[]", "shared-v1"))
	require.Empty(t, s.rows(t))
}

// OSC-1648: exercise the shared HTTP route with the real wait store.
func TestFastVMAlert(t *testing.T) {
	for _, tc := range []struct {
		name     string
		seconds  time.Duration
		expireAt int
	}{
		{"5s", 5, 0}, {"10s", 10, 0}, {"15s", 15, 0}, {"30s", 30, 0},
		{"restart", 5, 0}, {"receiver-lock", 5, 2}, {"store-lock", 5, 3}, {"handoff", 5, 4},
		{"queued-restart", 5, 2}, {"queued-clear", 5, 3}, {"timer", 5, 2}, {"transfer", 5, 3},
	} {
		step := tc.seconds * time.Second
		t.Run(tc.name, func(t *testing.T) {
			s, _, now := fixture(t)
			token := strings.Repeat("v", 32)
			var sent []model.Alert
			var handler http.Handler
			var receiver *Receiver
			attach := func() {
				r, err := NewReceiver(s, "site", "producer", "infra", token, func(_ context.Context, a model.Alert) error {
					sent = append(sent, a)
					return nil
				})
				require.NoError(t, err)
				r.now = func() time.Time { return now }
				rules := scopeSelection().Rules
				rules[0].DurationSeconds = 240
				require.NoError(t, r.Publish(1, TypeSettings{Included: []string{"vmalert"}}, rules))
				handler = (&ManagedReceiver{receiver: r}).SharedNotifier()
				receiver = r
			}
			attach()
			now = now.Add(time.Second)
			start := now
			send := func(end time.Time) {
				raw, err := json.Marshal([]model.Alert{{Labels: model.LabelSet{"type": "vmalert", "alertgroup": "infra", "alertname": "cpu"}, StartsAt: start, EndsAt: end}})
				require.NoError(t, err)
				req := httptest.NewRequest("POST", "https://vm/api/v2/alerts", bytes.NewReader(raw))
				req.Header.Set("Authorization", "Bearer "+token)
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, req)
				require.Equal(t, 200, w.Code)
			}
			deadline := start.Add(240 * time.Second)
			var end time.Time
			for now.Before(deadline) {
				end = now.Add(4 * step)
				send(end)
				rows := s.rows(t)
				require.Len(t, rows, 1)
				require.Equal(t, deadline, rows[0].Deadline)
				now = now.Add(step)
			}
			if tc.name == "restart" {
				now = deadline.Add(-time.Second)
				s = restart(t, s, now)
				attach()
				now = deadline.Add(time.Second)
				send(end)
				rows := s.rows(t)
				require.Len(t, rows, 1)
				require.Equal(t, Verifying, rows[0].State)
			} else {
				send(now.Add(4 * step))
			}
			require.Empty(t, sent)
			now = deadline.Add(step)
			require.NoError(t, s.Advance(now))
			require.Empty(t, s.deliveries(t))
			if tc.expireAt != 0 {
				// Clock reads at arrival, receiver lock, store lock, then handoff.
				ticks := 0
				end = now.Add(4 * step)
				receiver.now = func() time.Time {
					ticks++
					if ticks >= tc.expireAt {
						return end
					}
					return now
				}
				send(end)
				require.GreaterOrEqual(t, ticks, tc.expireAt)
				first := end
				if strings.HasPrefix(tc.name, "queued-") {
					now = now.Add(step)
					end = end.Add(step)
					ticks = 0
					send(end)
					now = end.Add(time.Second)
					s = restart(t, s, now)
					attach()
				} else {
					now = end
				}
				receiver.now = func() time.Time { return now }
				if tc.name == "timer" {
					now = deadline.Add(refreshWindow + time.Second)
					require.NoError(t, s.Advance(now))
					send(first)
					send(now.Add(4 * step))
					require.Len(t, s.rows(t), 1)
					send(first)
					require.Len(t, s.rows(t), 1)
					now = now.Add(240*time.Second + step)
				}
				if tc.name == "transfer" {
					end = now.Add(4 * step)
					receiver.now = func() time.Time {
						if len(receiver.ordinary) > 0 {
							return end
						}
						return now
					}
					send(end)
					now = end
					// A second queued expiry now belongs to ordinary intake.
					later := now.Add(4 * step)
					ticks = 0
					receiver.now = func() time.Time {
						ticks++
						if ticks >= 2 {
							return later
						}
						return now
					}
					send(later)
					now = later
					receiver.now = func() time.Time { return now }
					send(later)
				}
				send(first)
				send(end)
				require.Empty(t, sent)
				if strings.HasPrefix(tc.name, "queued-") {
					require.Len(t, s.rows(t), 1)
					if tc.name == "queued-clear" {
						send(now)
						require.Empty(t, s.rows(t))
						require.Empty(t, sent)
						return
					}
				}
			}
			send(now.Add(4 * step))
			require.Len(t, sent, 1)
			require.True(t, sent[0].EndsAt.After(now))
			require.Empty(t, s.rows(t))
			now = now.Add(time.Second)
			send(now)
			require.Len(t, sent, 2)
			require.True(t, sent[1].EndsAt.Equal(now))
		})
	}
}
