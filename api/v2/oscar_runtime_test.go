// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package v2

import (
	"bytes"
	"context"
	"encoding/json"

	"net/http"
	"net/http/httptest"
	"os"

	"path/filepath"
	"strings"

	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/model"
	"github.com/prometheus/common/promslog"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/config"
	"github.com/prometheus/alertmanager/eventrecorder"
	q "github.com/prometheus/alertmanager/internal/qualification"
	"github.com/prometheus/alertmanager/labelset"
	"github.com/prometheus/alertmanager/provider/mem"
)

func trialAPI(t *testing.T) *API {
	t.Helper()
	provider, err := mem.NewAlerts(t.Context(), time.Hour, 0, nil, promslog.NewNopLogger(), eventrecorder.NopRecorder(), prometheus.NewRegistry(), nil)
	require.NoError(t, err)
	t.Cleanup(provider.Close)
	api, err := NewAPI(provider, nil, nil, nil, promslog.NewNopLogger(), prometheus.NewRegistry())
	require.NoError(t, err)
	cfg, err := config.Load("route:\n  receiver: team\nreceivers:\n- name: team\n")
	require.NoError(t, err)
	api.Update(cfg, func(context.Context, labelset.LabelSet) {})
	return api
}

func trialConfig(t *testing.T) QualificationConfig {
	path := filepath.Join(t.TempDir(), "waits")
	s, err := q.Open(path, true, 100)
	require.NoError(t, err)
	receipt, err := s.InitializePublication(q.Binding{Scope: "site", Producer: "vm", Group: "infra"})
	require.NoError(t, err)
	require.NoError(t, s.Close())
	return QualificationConfig{Path: path, Limit: 100, Expected: receipt, Ceiling: "true", Token: strings.Repeat("x", 32),
		PublisherKey: bytes.Repeat([]byte("p"), 32), ReadKey: []byte(scopeTestKey)}
}

func TestQualificationStartup(t *testing.T) {
	api := trialAPI(t)
	c := trialConfig(t)
	for _, change := range []func(*QualificationConfig){
		func(x *QualificationConfig) { x.PublisherKey = []byte(x.Token) },
		func(x *QualificationConfig) { x.Expected.Scope = "wrong" },
		func(x *QualificationConfig) { x.Path += ".missing" },
		func(x *QualificationConfig) { x.ReadKey = nil },
	} {
		bad := c
		change(&bad)
		_, err := api.StartQualification(t.Context(), bad)
		require.Error(t, err)
		require.Nil(t, api.qualificationRead)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r, err := api.StartQualification(ctx, c)
	require.NoError(t, err)
	_, err = api.StartQualification(ctx, c)
	require.Error(t, err)
	cancel()
	require.NoError(t, r.Wait())
	w := httptest.NewRecorder()
	r.Intake.ServeHTTP(w, httptest.NewRequest("POST", "https://trial/alerts", nil))
	require.Equal(t, 503, w.Code)
}

func TestQualificationShutdownDuringIntake(t *testing.T) {
	api := trialAPI(t)
	config := trialConfig(t)
	admitted, release := make(chan struct{}), make(chan struct{})
	config.Submit = func(ctx context.Context, a model.Alert) error {
		close(admitted)
		<-ctx.Done()
		<-release
		return ctx.Err()
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r, err := api.StartQualification(ctx, config)
	require.NoError(t, err)
	now := time.Now()
	raw, err := json.Marshal([]model.Alert{{Labels: model.LabelSet{"alertname": "cpu", "alertgroup": "infra", "type": "vmalert"}, StartsAt: now, EndsAt: now.Add(time.Minute)}})
	require.NoError(t, err)
	req := httptest.NewRequest("POST", "https://receiver/api/v2/alerts", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+config.Token)
	response := httptest.NewRecorder()
	complete := make(chan struct{})
	go func() { defer close(complete); r.Intake.ServeHTTP(response, req) }()
	select {
	case <-admitted:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("ordinary callback was not admitted")
	}
	cancel()
	select {
	case <-r.done:
		close(release)
		t.Fatal("closed store while request in flight")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	select {
	case <-complete:
	case <-time.After(time.Second):
		t.Fatal("request did not receive application cancellation")
	}
	require.NoError(t, r.Wait())
	require.Equal(t, 503, response.Code)
	for _, h := range []http.Handler{r.Intake, r.Publication, r.Scoped} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "https://receiver/", nil))
		require.Equal(t, 503, w.Code)
	}
}

func TestQualificationCompletedDrainWins(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for range 64 {
		for _, result := range []error{nil, q.ErrConflict} {
			r := &QualificationRuntime{done: make(chan struct{}), err: result}
			close(r.done)
			require.ErrorIs(t, r.WaitContext(ctx), result)
		}
	}
}

func TestQualificationStartupActionCredentials(t *testing.T) {
	c := trialConfig(t)
	for _, enabled := range []bool{false, true} {
		api := trialAPI(t)
		file := func(name, value string) string {
			path := filepath.Join(t.TempDir(), name)
			require.NoError(t, os.WriteFile(path, []byte(value+"\n"), 0600))
			return path
		}
		owner := ActionOwnerConfig{Enabled: enabled, Scheme: "http", OperatorKeyFile: file("operator", c.Token)}
		if enabled {
			owner.StoreKeyFile = file("store", string(c.ReadKey))
			owner.PolicyKeyFile = file("policy", string(c.PublisherKey))
		}
		require.NoError(t, api.InstallActionOwner(owner))
		require.NoError(t, os.Remove(owner.OperatorKeyFile))
		for i := 0; i < 3; i++ {
			if !enabled && i != 0 {
				continue
			}
			bad := c
			if i != 0 {
				bad.Token = strings.Repeat("z", 32)
			}
			if i != 1 {
				bad.ReadKey = bytes.Repeat([]byte("y"), 32)
			}
			if i != 2 {
				bad.PublisherKey = bytes.Repeat([]byte("w"), 32)
			}
			_, err := api.StartQualification(t.Context(), bad)
			require.ErrorIs(t, err, q.ErrInvalid)
			require.Nil(t, api.qualificationRead)
		}
		good := c
		good.Token = strings.Repeat("z", 32)
		good.ReadKey = bytes.Repeat([]byte("y"), 32)
		good.PublisherKey = bytes.Repeat([]byte("w"), 32)
		ctx, cancel := context.WithCancel(t.Context())
		runtime, err := api.StartQualification(ctx, good)
		cancel()
		require.NoError(t, err)
		require.NoError(t, runtime.Wait())
	}
}
