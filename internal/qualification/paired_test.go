// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/config"
)

func TestPairedDelivery(t *testing.T) {
	python, script := os.Getenv("OSCAR_SCOPE_PYTHON"), os.Getenv("OSCAR_DELIVERY_SCRIPT")
	if python == "" || script == "" {
		t.Skip("requires paired backend test fixture")
	}
	s, _, now := fixture(t)
	token := strings.Repeat("b", 32)
	zero, err := s.InitializePublication(Binding{"site", "vm", "infra"})
	require.NoError(t, err)
	receiver, err := Attach(s, zero, "true", token, func(context.Context, model.Alert) error {
		t.Fatal("wait reached ordinary path")
		return nil
	}, rejectRenewal)
	require.NoError(t, err)
	receiver.receiver.now = func() time.Time { return now }
	rules := []config.PersistenceRule{{ID: "1777bf37-9333-4d2b-96fc-731c346470b5", Name: "cpu", DurationSeconds: 60, Matchers: []config.ManagedInhibitionMatcher{{Label: "alertname", Operator: "=", Value: "cpu"}}}}
	receipt, err := receiver.Apply(0, "1977bf37-9333-4d2b-96fc-731c346470b5", Selection{[]string{}, []string{"vmalert"}, rules})
	require.NoError(t, err)
	now = now.Add(time.Second)
	sample := model.Alert{Labels: model.LabelSet{"type": "vmalert", "alertgroup": "infra", "alertname": "cpu", "instance": "a&b"}, StartsAt: now, EndsAt: now.Add(5 * time.Minute)}
	send := func() {
		raw, err := json.Marshal([]model.Alert{sample})
		require.NoError(t, err)
		request := httptest.NewRequest("POST", "https://receiver/api/v2/alerts", bytes.NewReader(raw))
		request.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		receiver.ServeHTTP(w, request)
		require.Equal(t, 200, w.Code)
	}
	dir := t.TempDir()
	accept := func(ctx context.Context, group []Delivery) ([]string, error) {
		data, err := json.Marshal(group)
		require.NoError(t, err)
		cmd := exec.CommandContext(ctx, python, script, dir)
		cmd.Stdin = bytes.NewReader(data)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		require.NoError(t, err, stderr.String())
		var ids []string
		require.NoError(t, json.Unmarshal(out, &ids))
		return ids, nil
	}
	send()
	require.Empty(t, s.deliveries(t))
	now = now.Add(61 * time.Second)
	sample.EndsAt = now.Add(5 * time.Minute)
	send()
	require.ErrorIs(t, s.deliver(t.Context(), accept), ErrDelivery)
	require.Len(t, s.deliveries(t), 1)
	now = now.Add(time.Second)
	sample.EndsAt = now
	send()
	restored := restart(t, s, now)
	durable, err := restored.InspectPublication()
	require.NoError(t, err)
	require.Equal(t, receipt, durable)
	require.Len(t, restored.deliveries(t), 2)
	require.NoError(t, restored.deliver(t.Context(), accept))
	require.Empty(t, restored.deliveries(t))
}
