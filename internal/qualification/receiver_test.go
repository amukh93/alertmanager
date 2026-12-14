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
	t.Parallel()
	s, _, n := fixture(t)
	now := n
	token := strings.Repeat("a", 32)
	var sent []model.Alert
	var renewed []model.Alert
	var fire Delivery
	var lease time.Time
	var fail bool
	build := func(db *Store) *Receiver {
		r, err := NewReceiver(db, "site", "producer", "infra", token, func(_ context.Context, a model.Alert) error {
			if fail {
				return ErrCapacity
			}
			sent = append(sent, a)
			return nil
		}, func(ctx context.Context, k Key, occurrence uint64, a model.Alert) error {
			require.NoError(t, ctx.Err())
			require.Equal(t, fire.Key, k)
			require.Equal(t, fire.Occurrence, occurrence)
			renewed = append(renewed, a)
			if fail {
				return ErrCapacity
			}
			if a.EndsAt.After(lease) {
				lease = a.EndsAt
			}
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
	b.Labels["severity"] = "warning"
	b.EndsAt = b.EndsAt.Add(time.Minute)
	require.Equal(t, 200, post(token, b))
	require.Len(t, s.rows(t), 1)
	require.Len(t, sent, 2)
	a.EndsAt = now
	require.Equal(t, 200, post(token, a))
	require.Empty(t, s.rows(t))
	c := sample("c")
	require.Equal(t, 200, post(token, c))
	db := restart(t, s, now)
	r = build(db)
	require.NoError(t, r.Publish(2, TypeSettings{}, []config.PersistenceRule{}))
	require.Equal(t, 200, post(token, a))
	require.Len(t, sent, 2)
	now = now.Add(61 * time.Second)
	c.EndsAt = now.Add(5 * time.Minute)
	require.Equal(t, 200, post(token, c))
	require.Len(t, db.deliveries(t), 1)
	require.Len(t, sent, 2)
	fire = db.deliveries(t)[0]
	require.NoError(t, db.Ack(fire.ID))
	db = restart(t, db, now)
	r = build(db)
	require.NoError(t, r.Publish(3, TypeSettings{}, []config.PersistenceRule{}))
	c.EndsAt = c.EndsAt.Add(time.Minute)
	// A live refresh that expires behind the lock must not become a clear.
	arrival := now
	r.now = func() time.Time { previous := arrival; arrival = c.EndsAt; return previous }
	require.Equal(t, 503, post(token, c))
	require.Empty(t, renewed)
	require.Empty(t, db.deliveries(t))
	// The first guard is before the store mutex. Advance the test clock
	// at the under-lock check and verify the failed refresh left no mark.
	callsToClock := 0
	r.now = func() time.Time {
		callsToClock++
		if callsToClock >= 3 {
			return c.EndsAt
		}
		return now
	}
	require.Equal(t, 503, post(token, c))
	require.Empty(t, db.marks)
	require.Empty(t, db.deliveries(t))
	require.Empty(t, renewed)
	r.now = func() time.Time { return now }
	fail = true
	require.Equal(t, 503, post(token, c))
	shorter := c
	shorter.EndsAt = c.EndsAt.Add(-time.Second)
	require.Equal(t, 200, post(token, shorter))
	fail = false
	require.Equal(t, 200, post(token, c))
	older := c
	c.EndsAt = c.EndsAt.Add(time.Minute)
	require.Equal(t, 200, post(token, c))
	require.Equal(t, 200, post(token, older))
	require.Equal(t, []model.Alert{older, older, c}, renewed)
	require.Empty(t, db.deliveries(t))
	db = restart(t, db, now)
	r = build(db)
	require.NoError(t, r.Publish(4, TypeSettings{}, []config.PersistenceRule{}))
	require.Equal(t, 200, post(token, older))
	require.Equal(t, c.EndsAt, lease)
	calls := len(renewed)
	c.EndsAt = now
	require.Equal(t, 200, post(token, c))
	require.True(t, db.deliveries(t)[0].Clear)
	require.Len(t, renewed, calls)
	require.Len(t, sent, 2)
	require.NoError(t, db.Close())
	require.Equal(t, 200, post(token, sample("ordinary")))
	require.Len(t, sent, 3)
	// The receiver can rotate its ordinary cache without depending on storage.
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
	}, rejectRenewal)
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

func rejectRenewal(context.Context, Key, uint64, model.Alert) error { return ErrInvalid }

// An expired replay and a clear can be wire-identical. Enrollment must
// exclude producers capable of replaying old raises after their lease.
func TestVMAlertExpiredReplayAmbiguity(t *testing.T) {
	s, _, now := fixture(t)
	token := strings.Repeat("x", 32)
	r, err := NewReceiver(s, "site", "producer", "infra", token, func(context.Context, model.Alert) error { return ErrInvalid }, rejectRenewal)
	require.NoError(t, err)
	a := model.Alert{Labels: model.LabelSet{"type": "vmalert", "alertname": "cpu", "alertgroup": "infra"}, StartsAt: now, EndsAt: now.Add(time.Minute)}
	raw, err := json.Marshal([]model.Alert{a})
	require.NoError(t, err)
	live, err := r.decode(bytes.NewReader(raw), now)
	require.NoError(t, err)
	expired, err := r.decode(bytes.NewReader(raw), a.EndsAt)
	require.NoError(t, err)
	require.Equal(t, live, expired)
}
