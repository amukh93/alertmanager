// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/google/uuid"
	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFinalRestart(t *testing.T)  { checkRenewal(t, 180) }
func TestControlTimely(t *testing.T) { checkRenewal(t, 30) }
func checkRenewal(t *testing.T, seconds time.Duration) {
	s, _, _ := fixture(t)
	n := time.Now().UTC().Add(-10 * time.Second)
	zero, err := s.InitializePublication(Binding{"site", "vm", "infra"})
	require.NoError(t, err)
	r := attachTest(t, s, zero, "true")
	now := n
	r.receiver.now = func() time.Time { return now }
	sel := scopeSelection()
	sel.Rules[0].DurationSeconds = 1800
	receipt, err := r.Apply(0, uuid.NewString(), sel)
	require.NoError(t, err)
	now = n.Add(time.Second)
	a := model.Alert{Labels: model.LabelSet{"type": "vmalert", "alertname": "cpu", "alertgroup": "infra", "instance": "one"}, StartsAt: now}
	post := func() {
		a.EndsAt = now.Add(time.Minute)
		raw, err := json.Marshal([]model.Alert{a})
		require.NoError(t, err)
		req := httptest.NewRequest("POST", "https://receiver/api/v2/alerts", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+strings.Repeat("x", 32))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		require.Less(t, w.Code, 300, w.Body.String())
	}
	post()
	require.Len(t, s.rows(t), 1)
	require.Equal(t, Pending, s.rows(t)[0].State)
	now = n.Add(10 * time.Second)
	s = restart(t, s, now)
	r = attachTest(t, s, receipt, "true")
	r.receiver.now = func() time.Time { return now }
	sent := 0
	orig := r.receiver.submit
	r.receiver.submit = func(ctx context.Context, a model.Alert) error { sent++; return orig(ctx, a) }
	now = n.Add(seconds * time.Second)
	require.NoError(t, s.Advance(now))
	post()
	t.Logf("ordinary sends after %ds of 1800s wait = %d", seconds-1, sent)
	require.Zero(t, sent)
	require.Len(t, s.rows(t), 1)
	if seconds == 180 {
		require.Equal(t, now, s.rows(t)[0].FirstSeen)
	}
}

func TestFinalRetention(t *testing.T)  { checkRetention(t, 40) }
func TestControlCapacity(t *testing.T) { checkRetention(t, 39) }
func checkRetention(t *testing.T, count int) {
	s, _, _ := fixture(t)
	now := time.Now().UTC().Add(-48*time.Hour - 80*time.Second)
	zero, err := s.InitializePublication(Binding{"site", "vm", "infra"})
	require.NoError(t, err)
	r := attachTest(t, s, zero, "true")
	r.receiver.now = func() time.Time { return now }
	receipt, err := r.Apply(0, uuid.NewString(), scopeSelection())
	require.NoError(t, err)
	post := func(a model.Alert) int {
		raw, err := json.Marshal([]model.Alert{a})
		require.NoError(t, err)
		req := httptest.NewRequest("POST", "https://receiver/api/v2/alerts", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+strings.Repeat("x", 32))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	for i := 0; i < count; i++ {
		now = now.Add(time.Second)
		a := model.Alert{Labels: model.LabelSet{"type": "vmalert", "alertname": "cpu", "alertgroup": "infra", "instance": model.LabelValue(uuid.NewString())}, StartsAt: now, EndsAt: now.Add(time.Minute)}
		require.Less(t, post(a), 300)
		now = now.Add(time.Second)
		a.EndsAt = now
		require.Less(t, post(a), 300)
	}
	require.Empty(t, s.rows(t))
	now = time.Now().UTC()
	s = restart(t, s, now)
	r = attachTest(t, s, receipt, "true")
	r.receiver.now = func() time.Time { return now }
	now = now.Add(time.Second)
	a := model.Alert{Labels: model.LabelSet{"type": "vmalert", "alertname": "cpu", "alertgroup": "infra", "instance": "last"}, StartsAt: now, EndsAt: now.Add(time.Minute)}
	code := post(a)
	t.Logf("new key after %d early clears, 48h and restart, pending limit 10, HTTP %d", count, code)
	require.Less(t, code, 300)
}

func TestOperatorPermitOrdinary(t *testing.T) {
	for _, mode := range []string{"refresh", "clear", "expire", "restart"} {
		t.Run(mode, func(t *testing.T) {
			s, _, now := fixture(t)
			zero, err := s.InitializePublication(Binding{"site", "vm", "infra"})
			require.NoError(t, err)
			r := attachTest(t, s, zero, "true")
			r.receiver.now = func() time.Time { return now }
			a := VMAlert{StartsAt: now, EndsAt: now.Add(time.Minute)}
			k := Key{"site", "vm", strings.Repeat("a", 64)}
			observe := func() {
				_, err := s.observeVMAlertAt(k, vmSource, a, policy(), now, nil, new(skippedEnds))
				require.NoError(t, err)
			}
			observe()
			row := s.rows(t)[0]
			cmd := liveCommand{Operation: "release", Expected: Receipt{Binding: zero.Binding}, RequestID: uuid.NewString(), Permit: &permit{row.Episode(), uuid.NewString(), "wrong rule"}}
			invalid := cmd
			invalid.Permit = &permit{row.Episode() + "0", cmd.Permit.Actor, "wrong rule"}
			require.Equal(t, "rejected", r.execute(invalid).Operation)
			require.Equal(t, "release", r.execute(cmd).Operation)
			require.Equal(t, "release", r.execute(cmd).Operation)
			require.NoError(t, s.CheckOrdinaryRelease())
			if mode == "restart" {
				s = restart(t, s, now)
				require.NoError(t, s.CheckOrdinaryRelease())
			}
			now = now.Add(time.Second)
			if mode == "clear" {
				a.EndsAt = now
				observe()
				require.Empty(t, s.rows(t))
				require.Empty(t, s.deliveries(t))
				return
			}
			if mode == "expire" {
				now = now.Add(time.Hour)
				require.NoError(t, s.Advance(now))
			}
			a.EndsAt = now.Add(2 * time.Minute)
			state, err := s.observeVMAlertAt(k, vmSource, a, policy(), now, nil, new(skippedEnds))
			require.NoError(t, err)
			if mode == "expire" {
				require.Equal(t, Pending, state)
				require.False(t, s.rows(t)[0].Permit)
			} else {
				require.Equal(t, Immediate, state)
			}
			require.Empty(t, s.deliveries(t))
		})
	}
}

func TestVMRetentionSweep(t *testing.T) {
	s, e, n := fixture(t)
	a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Minute)}
	_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
	require.NoError(t, err)
	expired := n.Add(time.Hour)
	require.NoError(t, s.Advance(expired))
	require.NoError(t, s.Advance(expired.Add(vmRetention-time.Second)))
	_, ok := s.vmBound.Load(e.Key)
	require.True(t, ok)
	require.NoError(t, s.Advance(expired.Add(vmRetention)))
	_, ok = s.vmBound.Load(e.Key)
	require.False(t, ok)
}

func TestVerifiedBinding(t *testing.T) {
	r := &Receiver{scope: "oscar-local-v1", producer: "vmalert-direct-v1", group: "all-vmalert"}
	a := model.Alert{Labels: model.LabelSet{"type": "vmalert", "alertgroup": "snmp-polling"}}
	require.True(t, r.bound(a))
	for _, ty := range []string{"smtp", "snmp", "webhook", ""} {
		a.Labels["type"] = model.LabelValue(ty)
		require.False(t, r.bound(a))
	}
	r.scope = "site"
	a.Labels["type"] = "vmalert"
	require.False(t, r.bound(a))
	r.group = "snmp-polling"
	require.True(t, r.bound(a))
}
