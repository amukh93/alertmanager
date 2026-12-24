// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package app

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/api"
	"github.com/prometheus/alertmanager/config"
	q "github.com/prometheus/alertmanager/internal/qualification"
	"github.com/prometheus/alertmanager/provider/mem"
)

func qualificationFixture(t *testing.T) *api.QualificationConfig {
	t.Helper()
	c := &api.QualificationConfig{Path: filepath.Join(t.TempDir(), "waits"), Limit: 100, Ceiling: "true", Token: strings.Repeat("x", 32), PublisherKey: bytes.Repeat([]byte("p"), 32), ReadKey: bytes.Repeat([]byte("r"), 32)}
	s, err := q.Open(c.Path, true, c.Limit)
	require.NoError(t, err)
	defer s.Close()
	receipt, err := s.InitializePublication(q.Binding{Scope: "site", Producer: "vm", Group: "infra"})
	require.NoError(t, err)
	r, err := q.Attach(s, receipt, c.Ceiling, c.Token, func(context.Context, model.Alert) error { return q.ErrInvalid })
	require.NoError(t, err)
	c.Expected, err = r.Apply(0, uuid.NewString(), q.Selection{Excluded: []string{"snmp", "smtp", "webhook"}, Included: []string{"vmalert"}, Rules: []config.PersistenceRule{{ID: "1777bf37-9333-4d2b-96fc-731c346470b5", Name: "cpu", DurationSeconds: 3, Matchers: []config.ManagedInhibitionMatcher{{Label: "alertname", Operator: "=", Value: "cpu"}}}}})
	require.NoError(t, err)
	return c
}

func newQualificationApp(t *testing.T, c *api.QualificationConfig) *App {
	t.Helper()
	opts := testOptions(t)
	opts.Qualification = c
	a, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = a.Stop(context.Background()) })
	return a
}

func qualificationPost(h http.Handler, token string, alert model.Alert) int {
	raw, _ := json.Marshal([]model.Alert{alert})
	req := httptest.NewRequest("POST", "https://private/api/v2/alerts", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w.Code
}

func qualificationPage(t *testing.T, client *http.Client, url string, key []byte, want int) string {
	t.Helper()
	return signedQualificationPage(t, client, url, key, want, 2)
}

func signedQualificationPage(t *testing.T, client *http.Client, url string, key []byte, want, version int) string {
	t.Helper()
	const path = "/api/v2/oscar/alerts/scoped-page"
	body := fmt.Sprintf(`{"version":%d,"scope":{"unrestricted":true,"allow":[],"deny":[]},"query":{}}`, version)
	req, err := http.NewRequest("POST", url+path, strings.NewReader(body))
	require.NoError(t, err)
	stamp := fmt.Sprint(time.Now().Unix())
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "native-scoped-page-v1\nPOST\n%s\noperator\nv1\n%s\nYWxpY2U\nread:alerts\n%x", path, stamp, sha256.Sum256([]byte(body)))
	for k, v := range map[string]string{"Sender": "operator", "Key-Id": "v1", "Time": stamp, "Subject": "YWxpY2U", "Grant": "read:alerts", "Signature": hex.EncodeToString(mac.Sum(nil))} {
		req.Header.Set("X-Oscar-Read-"+k, v)
	}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, want, resp.StatusCode, string(data))
	return string(data)
}

func TestAppQualificationRestart(t *testing.T) {
	c := qualificationFixture(t)
	var provider *mem.Alerts
	start := func() (*App, QualificationHandlers, *httptest.Server) {
		opts := testOptions(t)
		opts.Qualification = c
		opts.ProbeHandler = func(p *mem.Alerts) http.Handler { provider = p; return http.NotFoundHandler() }
		a, err := New(opts)
		require.NoError(t, err)
		t.Cleanup(func() { _ = a.Stop(context.Background()) })
		_, ok := a.QualificationHandlers()
		require.False(t, ok)
		require.NoError(t, a.Start())
		require.NoError(t, a.Start())
		waitHealthy(t, a.Addr())
		h, ok := a.QualificationHandlers()
		require.True(t, ok)
		checkPublication(t, a, h.Publication, c)
		private := httptest.NewTLSServer(h.Scoped)
		t.Cleanup(private.Close)
		return a, h, private
	}
	a, h, private := start()
	now := time.Now().UTC()
	alert := model.Alert{Labels: model.LabelSet{"alertgroup": "infra", "alertname": "cpu", "type": "vmalert", "severity": "warning"}, StartsAt: now, EndsAt: now.Add(5 * time.Minute)}
	require.Equal(t, 401, qualificationPost(h.Intake, "wrong", alert))
	require.Equal(t, 200, qualificationPost(h.Intake, c.Token, alert))
	for range 2 {
		require.Contains(t, qualificationPage(t, private.Client(), private.URL, c.ReadKey, 200), `"pending"`)
		qualificationPage(t, http.DefaultClient, "http://"+a.Addr(), c.ReadKey, 401)
		require.NoError(t, a.Reload())
	}
	require.NoError(t, a.Stop(t.Context()))
	require.NoError(t, a.Stop(t.Context()))
	require.Equal(t, 503, qualificationPost(h.Intake, c.Token, alert))
	_, ok := a.QualificationHandlers()
	require.False(t, ok)
	b, h, private := start()
	require.Contains(t, qualificationPage(t, private.Client(), private.URL, c.ReadKey, 200), `"verifying"`)
	time.Sleep(4 * time.Second)
	_, err := provider.Get(alert.Fingerprint())
	require.Error(t, err)
	require.Contains(t, qualificationPage(t, private.Client(), private.URL, c.ReadKey, 200), `"verifying"`)
	alert.EndsAt = alert.EndsAt.Add(time.Minute)
	require.Equal(t, 200, qualificationPost(h.Intake, c.Token, alert))
	stored, err := provider.Get(alert.Fingerprint())
	require.NoError(t, err)
	require.True(t, stored.StartsAt.Equal(alert.StartsAt))
	require.True(t, stored.EndsAt.Equal(alert.EndsAt))
	require.NotContains(t, qualificationPage(t, private.Client(), private.URL, c.ReadKey, 200), `"verifying"`)
	alert.EndsAt = alert.EndsAt.Add(time.Minute)
	require.Equal(t, 200, qualificationPost(h.Intake, c.Token, alert))
	stored, err = provider.Get(alert.Fingerprint())
	require.NoError(t, err)
	require.True(t, stored.EndsAt.Equal(alert.EndsAt))
	alert.EndsAt = time.Now().UTC()
	require.Equal(t, 200, qualificationPost(h.Intake, c.Token, alert))
	stored, err = provider.Get(alert.Fingerprint())
	require.NoError(t, err)
	require.True(t, stored.Resolved())
	require.NoError(t, b.Stop(t.Context()))
	s, err := q.OpenPinned(c.Path, c.Limit, c.Expected)
	require.NoError(t, err)
	require.NoError(t, s.CheckOrdinaryRelease())
	queued, err := s.Outbox(5)
	require.NoError(t, err)
	require.Empty(t, queued)
	require.NoError(t, s.Close())
}

func TestAppQualificationEnrollment(t *testing.T) {
	ordinary := newQualificationApp(t, nil)
	require.NoError(t, ordinary.Start())
	_, ok := ordinary.QualificationHandlers()
	require.False(t, ok)
	require.NoError(t, ordinary.Stop(t.Context()))
	c := qualificationFixture(t)
	before := newQualificationApp(t, c)
	require.NoError(t, before.Stop(t.Context()))
	for _, change := range []func(*Options){
		func(o *Options) { o.ClusterBindAddr = "127.0.0.1:0" },
		func(o *Options) { o.ActionOwner.PolicyKeyFile = "configured" },
		func(o *Options) {
			o.ActionOwner.Enabled = true
			copy := *c
			copy.Submit = func(context.Context, model.Alert) error { return nil }
			o.Qualification = &copy
		},
		func(o *Options) { o.PersistenceKey = bytes.Repeat([]byte("l"), 32) },
		func(o *Options) { o.InhibitionKey = c.ReadKey },
		func(o *Options) {
			o.InhibitionObservations = true
			o.InhibitionObservationURL = "https://example.invalid"
			o.InhibitionObservationKeyFile = filepath.Join(t.TempDir(), "key")
			require.NoError(t, os.WriteFile(o.InhibitionObservationKeyFile, c.ReadKey, 0600))
		},
	} {
		opts := testOptions(t)
		opts.Qualification = c
		change(&opts)
		_, err := New(opts)
		require.ErrorContains(t, err, "qualification")
	}
	c.Path += ".absent"
	bad := newQualificationApp(t, c)
	first := bad.Start()
	require.Error(t, first)
	require.ErrorIs(t, bad.Start(), first)
	require.NoFileExists(t, c.Path)
	require.NoError(t, bad.Stop(t.Context()))
}

func TestAppQualificationDrainDeadline(t *testing.T) {
	c := qualificationFixture(t)
	admitted, unblock := make(chan struct{}), make(chan struct{})
	c.Submit = func(ctx context.Context, _ model.Alert) error {
		close(admitted)
		<-ctx.Done()
		<-unblock
		return ctx.Err()
	}
	a := newQualificationApp(t, c)
	release := sync.OnceFunc(func() { close(unblock) })
	defer release()
	require.NoError(t, a.Start())
	waitHealthy(t, a.Addr())
	h, ok := a.QualificationHandlers()
	require.True(t, ok)
	now := time.Now().UTC()
	alert := model.Alert{Labels: model.LabelSet{"alertgroup": "infra", "alertname": "ordinary", "type": "vmalert"}, StartsAt: now, EndsAt: now.Add(5 * time.Minute)}
	reply := make(chan int, 1)
	go func() { reply <- qualificationPost(h.Intake, c.Token, alert) }()
	select {
	case <-admitted:
	case <-time.After(3 * time.Second):
		t.Fatal("ordinary submission did not start")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	err := a.Stop(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorContains(t, err, "qualification drain")
	_, ok = a.QualificationHandlers()
	require.False(t, ok)
	require.Equal(t, 503, qualificationPost(h.Intake, c.Token, alert))
	// The worker cannot give up its volume while an admitted request uses it.
	s, err := q.OpenPinned(c.Path, c.Limit, c.Expected)
	if s != nil {
		_ = s.Close()
	}
	require.Error(t, err)
	release()
	select {
	case code := <-reply:
		require.Equal(t, 503, code)
	case <-time.After(3 * time.Second):
		t.Fatal("request did not drain")
	}
	drain, done := context.WithTimeout(t.Context(), 3*time.Second)
	defer done()
	require.NoError(t, a.qualification.runtime.WaitContext(drain))
	s, err = q.OpenPinned(c.Path, c.Limit, c.Expected)
	require.NoError(t, err)
	require.NoError(t, s.Close())
}

func TestAppQualificationRun(t *testing.T) {
	c := qualificationFixture(t)
	opts := testOptions(t)
	opts.Qualification = c
	addr := freeLoopbackAddr(t)
	addrs := []string{addr}
	opts.WebConfig.WebListenAddresses = &addrs
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, opts) }()
	waitHealthy(t, addr)
	s, err := q.OpenPinned(c.Path, c.Limit, c.Expected)
	if s != nil {
		_ = s.Close()
	}
	require.Error(t, err)
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(8 * time.Second):
		t.Fatal("Run did not drain")
	}
	s, err = q.OpenPinned(c.Path, c.Limit, c.Expected)
	require.NoError(t, err)
	require.NoError(t, s.Close())
}

func checkPublication(t *testing.T, a *App, handler http.Handler, c *api.QualificationConfig) {
	t.Helper()
	private := httptest.NewTLSServer(handler)
	defer private.Close()
	checkPublicationURL(t, a, private.Client(), private.URL, c)
}

func checkPublicationURL(t *testing.T, a *App, client *http.Client, privateURL string, c *api.QualificationConfig) {
	t.Helper()
	const path = "/api/v2/internal/whole-publication"
	const header = "X-Oscar-Publication"
	raw, err := json.Marshal(struct {
		Operation         string
		Expected          q.Receipt
		RequestID, Digest string
		Selection         *q.Selection
	}{Operation: "status", Expected: q.Receipt{Binding: c.Expected.Binding}})
	require.NoError(t, err)
	sign := func(domain, prefix string, data []byte) string {
		mac := hmac.New(sha256.New, c.PublisherKey)
		fmt.Fprintf(mac, "whole-v1 POST %s %s\n%s\n", path, domain, prefix)
		mac.Write(data)
		return hex.EncodeToString(mac.Sum(nil))
	}
	prefix := fmt.Sprintf("%d.%s", time.Now().Unix(), strings.ReplaceAll(uuid.NewString(), "-", ""))
	proof := prefix + "." + sign("request", prefix, raw)
	for _, url := range []string{privateURL, "http://" + a.Addr()} {
		req, err := http.NewRequest("POST", url+path, bytes.NewReader(raw))
		require.NoError(t, err)
		req.Header.Set(header, proof)
		res, err := client.Do(req)
		require.NoError(t, err)
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		require.NoError(t, err)
		if url != privateURL {
			require.Equal(t, 404, res.StatusCode)
			require.Empty(t, res.Header.Get(header))
			continue
		}
		require.Equal(t, 200, res.StatusCode)
		require.Equal(t, sign("response", proof, body), res.Header.Get(header))
		var reply struct {
			Receipt   q.Receipt
			Operation string
		}
		require.NoError(t, json.Unmarshal(body, &reply))
		require.Equal(t, "status", reply.Operation)
		require.Equal(t, c.Expected, reply.Receipt)
	}
}

func TestAppQualificationWithOperator(t *testing.T) {
	c := qualificationFixture(t)
	opts := testOptions(t)
	opts.Qualification = c
	key := []byte(strings.Repeat("o", 32))
	opts.ActionOwner.OperatorKeyFile = filepath.Join(t.TempDir(), "operator")
	require.NoError(t, os.WriteFile(opts.ActionOwner.OperatorKeyFile, append(key, '\n'), 0600))
	for range 2 {
		opts.Registerer = prometheus.NewRegistry()
		a, err := New(opts)
		require.NoError(t, err)
		t.Cleanup(func() { _ = a.Stop(context.Background()) })
		require.NoError(t, a.Start())
		h, ok := a.QualificationHandlers()
		require.True(t, ok)
		private := httptest.NewTLSServer(h.Scoped)
		t.Cleanup(private.Close)
		signedQualificationPage(t, http.DefaultClient, "http://"+a.Addr(), key, 200, 1)
		qualificationPage(t, http.DefaultClient, "http://"+a.Addr(), key, 400)
		qualificationPage(t, private.Client(), private.URL, key, 401)
		qualificationPage(t, private.Client(), private.URL, c.ReadKey, 200)
		private.Close()
		require.NoError(t, a.Stop(t.Context()))
	}
}

func TestAppQualificationSharedNotifier(t *testing.T) {
	c := qualificationFixture(t)
	c.SharedNotifier = true
	opts := testOptions(t)
	opts.Qualification = c
	var provider *mem.Alerts
	opts.ProbeHandler = func(p *mem.Alerts) http.Handler { provider = p; return http.NotFoundHandler() }
	a, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = a.Stop(context.Background()) })
	require.NoError(t, a.Start())
	h, ok := a.QualificationHandlers()
	require.True(t, ok)
	now := time.Now().UTC()
	ordinary := model.Alert{Labels: model.LabelSet{"alertgroup": "oscar-housekeeping", "alertname": "OscarHousekeepingCleanupFailed"}, StartsAt: now, EndsAt: now.Add(time.Hour)}
	held := model.Alert{Labels: model.LabelSet{"alertgroup": "infra", "type": "vmalert", "alertname": "cpu"}, StartsAt: now, EndsAt: now.Add(time.Hour)}
	control := model.Alert{Labels: model.LabelSet{"alertgroup": "infra", "type": "vmalert", "alertname": "memory"}, StartsAt: now, EndsAt: now.Add(time.Hour)}
	post := func() {
		raw, err := json.Marshal([]model.Alert{ordinary, held, control})
		require.NoError(t, err)
		req := httptest.NewRequest("POST", "https://private/api/v2/alerts", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+c.Token)
		w := httptest.NewRecorder()
		h.Intake.ServeHTTP(w, req)
		require.Equal(t, 200, w.Code)
		_, err = provider.Get(held.Fingerprint())
		require.Error(t, err)
	}
	private := httptest.NewTLSServer(h.Scoped)
	defer private.Close()
	post()
	require.Contains(t, qualificationPage(t, private.Client(), private.URL, c.ReadKey, 200), `"pending"`)
	stored, err := provider.Get(ordinary.Fingerprint())
	require.NoError(t, err)
	require.True(t, stored.StartsAt.Equal(now))
	ordinary.EndsAt = time.Now().UTC()
	held.EndsAt = ordinary.EndsAt
	control.EndsAt = ordinary.EndsAt
	post()
	require.NotContains(t, qualificationPage(t, private.Client(), private.URL, c.ReadKey, 200), `"pending"`)
	stored, err = provider.Get(ordinary.Fingerprint())
	require.NoError(t, err)
	require.True(t, stored.Resolved())
	for _, sample := range []*model.Alert{&ordinary, &control} {
		before, err := provider.Get(sample.Fingerprint())
		require.NoError(t, err)
		require.True(t, before.Resolved())
		post()
		after, err := provider.Get(sample.Fingerprint())
		require.NoError(t, err)
		require.Same(t, before, after, "a repeated clear must not invalidate an in-flight dispatch")
		sample.Annotations = model.LabelSet{"summary": "updated"}
		post()
		updated, err := provider.Get(sample.Fingerprint())
		require.NoError(t, err)
		require.NotSame(t, after, updated)
		require.Equal(t, sample.Annotations, updated.Annotations)
	}
}
