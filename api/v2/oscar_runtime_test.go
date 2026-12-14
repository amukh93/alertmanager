// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package v2

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/model"
	"github.com/prometheus/common/promslog"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/api/v2/models"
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
		PublisherKey: bytes.Repeat([]byte("p"), 32), ReadKey: []byte(scopeTestKey),
		Renew:  func(context.Context, q.Key, uint64, model.Alert) error { return q.ErrInvalid },
		Submit: func(context.Context, model.Alert) error { return nil },
		Accept: func(context.Context, []q.Delivery) ([]string, error) { return nil, q.ErrDelivery }}
}

func TestQualificationStartup(t *testing.T) {
	api := trialAPI(t)
	c := trialConfig(t)
	for _, change := range []func(*QualificationConfig){
		func(x *QualificationConfig) { x.PublisherKey = []byte(x.Token) },
		func(x *QualificationConfig) { x.Expected.Scope = "wrong" },
		func(x *QualificationConfig) { x.Path += ".missing" },
		func(x *QualificationConfig) { x.Accept = nil },
		func(x *QualificationConfig) { x.Renew = nil },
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

func TestWholeAlertTrial(t *testing.T) {
	socket := os.Getenv("OSCAR_TRIAL_SOCKET")
	if socket == "" {
		t.Skip("run using paired OSCAR trial")
	}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	check := func(phase string) {
		t.Helper()
		res, err := client.Get("http://alertmanager-middleware:9400/trial/" + phase)
		require.NoError(t, err)
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		require.Equal(t, 200, res.StatusCode, string(body))
		t.Logf("%s %s", phase, body)
	}
	c := trialConfig(t)
	var ordinary, acks atomic.Int32
	c.Submit = func(_ context.Context, a model.Alert) error {
		if a.Labels["instance"] != "ordinary" {
			return q.ErrInvalid
		}
		ordinary.Add(1)
		return nil
	}
	var shown, retired atomic.Int32
	accept := projectingAcceptor(client, "http", bytes.Repeat([]byte("d"), 32), func(_ context.Context, d q.Delivery, decision string) error {
		switch decision {
		case "show":
			shown.Add(1)
		case "retire":
			retired.Add(1)
		default:
			return q.ErrInvalid
		}
		return nil
	})
	c.Accept = func(ctx context.Context, group []q.Delivery) ([]string, error) {
		ids, err := accept(ctx, group)
		if err == nil {
			acks.Add(1)
		}
		return ids, err
	}
	start := func() (*QualificationRuntime, func()) {
		api := trialAPI(t)
		ctx, cancel := context.WithCancel(t.Context())
		r, err := api.StartQualification(ctx, c)
		require.NoError(t, err)
		stop := func() { cancel(); require.NoError(t, r.Wait()) }
		t.Cleanup(stop)
		return r, stop
	}
	r, stop := start()
	publish := httptest.NewTLSServer(r.Publication)
	defer publish.Close()
	dir := t.TempDir()
	cert := filepath.Join(dir, "ca.pem")
	require.NoError(t, os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: publish.Certificate().Raw}), 0600))
	receipt := filepath.Join(dir, "receipt.json")
	cmd := exec.CommandContext(t.Context(), os.Getenv("OSCAR_SCOPE_PYTHON"), os.Getenv("OSCAR_PUBLICATION_SCRIPT"), publish.URL, cert, receipt)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	raw, err := os.ReadFile(receipt)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &c.Expected))
	require.EqualValues(t, 1, c.Expected.Revision)
	publish.Close()
	post := func(a model.Alert) {
		t.Helper()
		raw, err := json.Marshal([]model.Alert{a})
		require.NoError(t, err)
		req := httptest.NewRequest("POST", "https://receiver/api/v2/alerts", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+c.Token)
		w := httptest.NewRecorder()
		r.Intake.ServeHTTP(w, req)
		require.Equal(t, 200, w.Code)
	}
	page := func(team string) models.OscarAlertPage {
		t.Helper()
		body := fmt.Sprintf(`{"version":2,"scope":{"unrestricted":false,"allow":[{"items":[{"field":"label:team","operator":"equals","value":"%s"}]}],"deny":[]},"query":{}}`, team)
		w := newScopedRecorder()
		r.Scoped.ServeHTTP(w, scopedRequest(body, "native-scoped-page-v1", time.Now()))
		require.Equal(t, 200, w.Code, w.Body.String())
		var result models.OscarAlertPage
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
		return result
	}
	state := func(a model.Alert, want string) time.Time {
		t.Helper()
		require.Empty(t, page("red").Records)
		data := page("blue")
		require.Len(t, data.Records, 1)
		controls := data.DeliveryControlsByFingerprint[a.Fingerprint().String()]
		require.Len(t, controls.Pending, 1)
		require.Equal(t, want, *controls.Pending[0].Action)
		deadline, err := time.Parse(time.RFC3339Nano, *controls.Pending[0].EligibleAt)
		require.NoError(t, err)
		return deadline
	}
	alert := func(instance string) model.Alert {
		now := time.Now().UTC()
		return model.Alert{Labels: model.LabelSet{"alertname": "cpu", "type": "vmalert", "team": "blue", "alertgroup": "infra", "instance": model.LabelValue(instance), "severity": "warning"}, StartsAt: now, EndsAt: now.Add(5 * time.Minute)}
	}
	post(alert("ordinary"))
	require.EqualValues(t, 1, ordinary.Load())
	short := alert("node-short")
	post(short)
	deadline := state(short, "pending")
	check("pending")
	short.EndsAt = time.Now().UTC()
	require.True(t, short.EndsAt.Before(deadline))
	post(short)
	require.Empty(t, page("blue").Records)
	check("early-clear")
	long := alert("node-long")
	post(long)
	deadline = state(long, "pending")
	stop()
	r, _ = start()
	require.True(t, deadline.Equal(state(long, "verifying")))
	check("restart")
	require.Less(t, time.Until(deadline), 5*time.Second)
	// Give both one-second workers multiple turns, then force a completed
	// maintenance pass even if the scheduler delayed a timer tick.
	time.Sleep(max(0, time.Until(deadline)) + 4*time.Second)
	require.NoError(t, r.store.Advance(time.Now()))
	require.True(t, deadline.Equal(state(long, "verifying")))
	beforeRefresh, err := r.store.Outbox(4)
	require.NoError(t, err)
	require.Empty(t, beforeRefresh)
	require.Zero(t, acks.Load())
	check("awaiting-refresh")
	long.EndsAt = long.EndsAt.Add(time.Minute)
	post(long)
	drained := func(count int32) bool {
		group, err := r.store.Outbox(4)
		return err == nil && len(group) == 0 && acks.Load() == count
	}
	require.Eventually(t, func() bool { return drained(1) }, 8*time.Second, 20*time.Millisecond)
	check("retried")
	require.EqualValues(t, 1, shown.Load())
	require.Zero(t, retired.Load())
	long.EndsAt = time.Now().UTC()
	post(long)
	require.Eventually(t, func() bool { return drained(2) }, 6*time.Second, 20*time.Millisecond)
	check("resolved")
	require.EqualValues(t, 1, shown.Load())
	require.EqualValues(t, 1, retired.Load())
	require.Empty(t, page("blue").Records)
	require.EqualValues(t, 1, ordinary.Load())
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
