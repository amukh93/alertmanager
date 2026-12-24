// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/config"
)

func TestAdmissionCapacityAndRetryHorizon(t *testing.T) {
	s, _, now := fixture(t)
	token := strings.Repeat("b", 32)
	calls := 0
	fail := false
	r, err := newReceiver(s, "site", "producer", "infra", token, func(context.Context, model.Alert) error {
		calls++
		if fail {
			return ErrCapacity
		}
		return nil
	})
	require.NoError(t, err)
	r.capacity = 2
	r.now = func() time.Time { return now }
	require.NoError(t, r.Publish(1, TypeSettings{}, []config.PersistenceRule{}))
	start := now.Add(-time.Minute)
	lease := now.Add(time.Hour)
	send := func(instance string, end time.Time) int {
		a := model.Alert{Labels: model.LabelSet{"type": "vmalert", "alertgroup": "infra", "alertname": "disk", "instance": model.LabelValue(instance)}, StartsAt: start, EndsAt: end}
		raw, err := json.Marshal([]model.Alert{a})
		require.NoError(t, err)
		req := httptest.NewRequest("POST", "https://receiver/", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	require.Equal(t, http.StatusOK, send("a", lease))
	require.Equal(t, http.StatusOK, send("b", lease))
	for i := 0; i < 20; i++ {
		require.Equal(t, 503, send(strconv.Itoa(i), lease))
		require.Equal(t, 200, send("a", lease.Add(time.Duration(i)*time.Second)))
	}
	require.Len(t, r.expiry, 2)
	require.Len(t, r.ordinary, 2)
	require.Equal(t, 22, calls)
	fail = true
	require.Equal(t, 503, send("a", now))
	fail = false
	require.Equal(t, 200, send("a", lease))
	require.Equal(t, 24, calls)
	require.Equal(t, 200, send("b", now))
	require.Equal(t, 200, send("b", lease))
	require.Equal(t, 25, calls)
	now = now.Add(admissionGrace)
	require.Equal(t, 200, send("c", lease))
	require.Len(t, r.expiry, 2)
	fail = true
	require.Equal(t, 503, send("a", now))
	now = lease.Add(admissionGrace + 20*time.Second)
	fail = false
	require.Equal(t, 200, send("d", now.Add(time.Hour)))
	require.Len(t, r.ordinary, 1)
	require.Len(t, r.expiry, 1)
}

// Excludes HTTP decoding and downstream provider work. Populate distinct
// keys before timing steady-state refreshes through the private receiver.
func BenchmarkPrivateRefresh(b *testing.B) {
	for _, n := range []int{1, 10000, 65536} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			now := time.Now().UTC()
			r, err := newReceiver(&Store{limit: 100000}, "site", "vm", "infra", strings.Repeat("x", 32), func(context.Context, model.Alert) error { return nil })
			if err != nil {
				b.Fatal(err)
			}
			r.now = func() time.Time { return now }
			if err := r.Publish(1, TypeSettings{}, []config.PersistenceRule{}); err != nil {
				b.Fatal(err)
			}
			batch := make([]sample, n)
			for i := range batch {
				a := model.Alert{StartsAt: now, EndsAt: now.Add(time.Hour)}
				batch[i] = sample{a, Key{"site", "vm", strconv.Itoa(i)}, VMAlert{StartsAt: now, EndsAt: a.EndsAt}}
				if err := r.receive(b.Context(), batch[i], now); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				item := &batch[i%n]
				item.vm.EndsAt = item.vm.EndsAt.Add(time.Second)
				item.alert.EndsAt = item.vm.EndsAt
				if err := r.receive(b.Context(), *item, now); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestSuccessfulClearGraceStartsAtCompletion(t *testing.T) {
	s, _, now := fixture(t)
	start := now.Add(-time.Minute)
	clears := 0
	r, err := newReceiver(s, "site", "producer", "infra", strings.Repeat("x", 32), func(_ context.Context, a model.Alert) error {
		if !a.EndsAt.After(now) {
			clears++
			now = now.Add(5 * time.Second)
		}
		return nil
	})
	require.NoError(t, err)
	r.now = func() time.Time { return now }
	rules := []config.PersistenceRule{{ID: "1777bf37-9333-4d2b-96fc-731c346470b5", Name: "cpu", DurationSeconds: 1800, Matchers: []config.ManagedInhibitionMatcher{{Label: "alertname", Operator: "=", Value: "cpu"}}}}
	require.NoError(t, r.Publish(1, TypeSettings{Included: []string{"vmalert"}}, rules))
	send := func(at, end time.Time) {
		a := model.Alert{Labels: model.LabelSet{"type": "vmalert", "alertgroup": "infra", "alertname": "cpu"}, StartsAt: at, EndsAt: end}
		raw, err := json.Marshal([]model.Alert{a})
		require.NoError(t, err)
		items, err := r.decode(bytes.NewReader(raw), now)
		require.NoError(t, err)
		require.NoError(t, r.receive(t.Context(), items[0], now))
	}
	send(start, now.Add(time.Hour))
	arrival := now
	send(start, arrival)
	deadline := now.Add(admissionGrace)
	send(now, now.Add(time.Hour))
	require.Len(t, s.rows(t), 1)
	now = arrival.Add(admissionGrace + 2*time.Second)
	send(start, arrival)
	require.Equal(t, 2, clears)
	require.Len(t, s.rows(t), 1)
	require.Len(t, r.expiry, 1)
	require.Equal(t, deadline, r.expiry[0].until)
}

func TestHeldReleaseAtOrdinaryCapacity(t *testing.T) {
	s, _, now := fixture(t)
	sent := 0
	r, err := newReceiver(s, "site", "producer", "infra", strings.Repeat("x", 32), func(context.Context, model.Alert) error { sent++; return nil })
	require.NoError(t, err)
	r.capacity = 1
	r.now = func() time.Time { return now }
	rules := []config.PersistenceRule{{ID: "1777bf37-9333-4d2b-96fc-731c346470b5", Name: "cpu", DurationSeconds: 60, Matchers: []config.ManagedInhibitionMatcher{{Label: "alertname", Operator: "=", Value: "cpu"}}}}
	require.NoError(t, r.Publish(1, TypeSettings{Included: []string{"vmalert"}}, rules))
	now = now.Add(time.Second)
	start := now
	send := func(name string) error {
		a := model.Alert{Labels: model.LabelSet{"type": "vmalert", "alertgroup": "infra", "alertname": model.LabelValue(name)}, StartsAt: start, EndsAt: now.Add(time.Hour)}
		raw, err := json.Marshal([]model.Alert{a})
		require.NoError(t, err)
		items, err := r.decode(bytes.NewReader(raw), now)
		require.NoError(t, err)
		return r.receive(t.Context(), items[0], now)
	}
	require.NoError(t, send("cpu"))
	require.NoError(t, send("disk"))
	require.ErrorIs(t, send("other"), ErrCapacity)
	now = now.Add(30 * time.Second)
	require.NoError(t, send("cpu"))
	require.Equal(t, 1, sent)
	now = now.Add(31 * time.Second)
	require.NoError(t, send("cpu"))
	require.Equal(t, 2, sent)
	require.Len(t, r.ordinary, 2)
	require.Empty(t, s.rows(t))
	require.NoError(t, send("cpu"))
	require.NoError(t, send("disk"))
	require.ErrorIs(t, send("other"), ErrCapacity)
}
