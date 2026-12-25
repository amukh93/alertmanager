// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package v2

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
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

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/config"
	"github.com/prometheus/alertmanager/eventrecorder"
	"github.com/prometheus/alertmanager/provider/mem"
)

func persistenceFixture(t *testing.T) (*API, *alert.Alert, *time.Time, *[]persistenceEvent) {
	t.Helper()
	now := time.Now().UTC()
	a := alert.New(model.Alert{Labels: model.LabelSet{"alertname": "CPU", "severity": "major"}, StartsAt: now.Add(-time.Hour), EndsAt: now.Add(3 * time.Hour)}, now, false)
	p := newPersistence(t.TempDir())
	api := &API{persistence: p}
	p.now = func() time.Time { return now }
	p.term = 1
	p.verified, p.recovered = true, true
	var calls []persistenceEvent
	p.send = func(_ context.Context, e persistenceEvent) error { calls = append(calls, e); return nil }
	p.active = &config.PersistenceSet{Revision: 1, Rules: []config.PersistenceRule{
		{ID: "00000000-0000-4000-8000-000000000001", Name: "CPU", Matchers: []config.ManagedInhibitionMatcher{{Label: "alertname", Operator: "=", Value: "CPU"}}, DurationSeconds: 900, Actions: []string{"ticket", "email"}},
		{ID: "00000000-0000-4000-8000-000000000002", Name: "CPU ticket", Matchers: []config.ManagedInhibitionMatcher{{Label: "alertname", Operator: "=", Value: "CPU"}}, DurationSeconds: 1800, Actions: []string{"ticket"}},
	}}
	require.NoError(t, p.active.Compile())
	return api, a, &now, &calls
}

func TestPersistenceAdmissionBeforeCallbackAC1AC2(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"direct", "managed"} {
		t.Run(source, func(t *testing.T) {
			api, a, now, calls := persistenceFixture(t)
			if source == "managed" {
				a.ManagedMember = alert.ManagedMembership{Episode: "example", Generation: 1}
			}
			complete, err := api.persistence.begin(t.Context(), a)
			require.NoError(t, err)
			require.Len(t, *calls, 1)
			require.Equal(t, "reserve", (*calls)[0].Operation)
			require.NoError(t, complete.Complete(a))
			require.Equal(t, "commit", (*calls)[1].Operation)
			require.Equal(t, source, (*calls)[1].Source)
			pending, unknown := api.persistenceControls(a, *now)
			require.False(t, unknown)
			require.Len(t, pending, 2)
			require.Equal(t, now.Add(900*time.Second), pending[0].EligibleAt)
			require.Equal(t, now.Add(1800*time.Second), pending[1].EligibleAt)
			api.persistence.active = &config.PersistenceSet{Revision: 2}
			*now = now.Add(15 * time.Minute)
			a.ManagedMember.Generation++
			complete, err = api.persistence.begin(t.Context(), a)
			require.NoError(t, err)
			require.NoError(t, complete.Complete(a))
			due, _ := api.persistenceControls(a, *now)
			require.Equal(t, pending[1:], due)
			a.EndsAt = *now
			a.ManagedMember.Generation++
			complete, err = api.persistence.begin(t.Context(), a)
			require.NoError(t, err)
			require.NoError(t, complete.Complete(a))
			require.True(t, (*calls)[5].Resolved)
			due, _ = api.persistenceControls(a, *now)
			require.Empty(t, due)
		})
	}
}

func TestPersistenceCheckAC3AC4(t *testing.T) {
	t.Parallel()
	api, a, now, _ := persistenceFixture(t)
	p := api.persistence
	p.current = func(model.Fingerprint) (*alert.Alert, error) { return a, nil }
	muted := false
	p.restrictions = func(context.Context, *alert.Alert) (bool, bool, error) { return muted, false, nil }
	receipt, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, receipt.Accept(a))
	require.NoError(t, receipt.Complete(a))
	e := p.records[identity(a)]
	check := persistenceCheck{Fingerprint: e.Fingerprint, StartsAt: e.StartsAt, Source: e.Source, Generation: e.Generation, Incarnation: e.Incarnation, Term: e.Term, Revision: e.Persistence.Revision, Digest: e.Persistence.Digest}
	*now = now.Add(15 * time.Minute)
	result, err := api.checkPersistence(t.Context(), check)
	require.NoError(t, err)
	require.Equal(t, []string{"email"}, result.Eligible)
	muted = true
	result, err = api.checkPersistence(t.Context(), check)
	require.NoError(t, err)
	require.Empty(t, result.Eligible)
	check.Term++
	_, err = api.checkPersistence(t.Context(), check)
	require.ErrorIs(t, err, errStale)
}

func TestPersistenceCriticalAC3(t *testing.T) {
	t.Parallel()
	api, a, now, _ := persistenceFixture(t)
	r := api.persistence.active.Rules[1]
	r.Matchers = append(r.Matchers, config.ManagedInhibitionMatcher{Label: "severity", Operator: "=", Value: "critical"})
	r.CriticalConfirmed = true
	api.persistence.active.Rules[1] = r
	require.NoError(t, api.persistence.active.Compile())
	a.ManagedMember = alert.ManagedMembership{Episode: "owner", Generation: 1}
	receipt, err := api.persistence.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, receipt.Complete(a))
	*now = now.Add(2 * time.Minute)
	a.Labels["severity"] = "critical"
	a.ManagedMember.Generation++
	receipt, err = api.persistence.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, receipt.Complete(a))
	pending, unknown := api.persistenceControls(a, *now)
	require.False(t, unknown)
	require.Len(t, pending, 1)
	require.Equal(t, "ticket", pending[0].Action)
	require.Equal(t, now.Add(28*time.Minute), pending[0].EligibleAt)
}

func TestPersistenceCutoverAC1(t *testing.T) {
	t.Parallel()
	api, a, _, calls := persistenceFixture(t)
	p := api.persistence
	dir := p.dir
	set := p.active
	p.active = &config.PersistenceSet{Rules: []config.PersistenceRule{}}
	require.NoError(t, p.active.Compile())
	receipt, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, receipt.Complete(a))
	c := config.NewCoordinator("", prometheus.NewRegistry(), promslog.NewNopLogger())
	require.NoError(t, c.EnableManagedInhibition(filepath.Join(dir, "inhibition.json"), "test"))
	c.Subscribe(func(*config.Config) error { return nil })
	base, err := config.Load("route:\n  receiver: good\nreceivers:\n- name: good\n")
	require.NoError(t, err)
	require.NoError(t, c.ApplyConfig(base))
	etag := p.etag()
	refresh, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, p.publish(c, etag, set))
	require.NoError(t, refresh.Complete(a))
	require.ErrorIs(t, p.publish(c, etag, set), errStale)
	restored := newPersistence(dir)
	restored.now = func() time.Time { return a.EndsAt.Add(time.Minute) }
	require.NoError(t, restored.load())
	require.False(t, restored.verified)
	require.Contains(t, restored.records, identity(a))
	require.Equal(t, int64(1), restored.active.Revision)
	restored.recovered = true
	receipt, err = restored.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, receipt.Complete(a))
	require.Empty(t, *calls)
	require.Empty(t, restored.records[identity(a)].ReceiptID)
	a.EndsAt = p.now()
	receipt, err = p.begin(t.Context(), a)
	require.NoError(t, err)
	require.NotNil(t, receipt.Accept)
	require.NoError(t, receipt.Accept(a))
	require.NoError(t, receipt.Complete(a))
	afterClear := newPersistence(dir)
	require.NoError(t, afterClear.load())
	require.NotContains(t, afterClear.records, identity(a))
}

func TestPersistenceWireAC3(t *testing.T) {
	t.Parallel()
	api, a, now, calls := persistenceFixture(t)
	*now = time.Date(2026, 12, 12, 10, 0, 0, 100, time.UTC)
	a.StartsAt = now.Add(-time.Hour)
	a.EndsAt = now.Add(2 * time.Hour)
	p := api.persistence
	p.current = func(model.Fingerprint) (*alert.Alert, error) { return a, nil }
	p.restrictions = func(context.Context, *alert.Alert) (bool, bool, error) { return false, false, nil }
	receipt, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, receipt.Accept(a))
	require.NoError(t, receipt.Complete(a))
	e := p.records[identity(a)]
	check := persistenceCheck{Fingerprint: e.Fingerprint, StartsAt: e.StartsAt, Source: e.Source, Generation: e.Generation, Incarnation: e.Incarnation, Term: e.Term, Revision: e.Persistence.Revision, Digest: e.Persistence.Digest}
	*now = now.Add(15 * time.Minute)
	result, err := api.checkPersistence(t.Context(), check)
	require.NoError(t, err)
	for i := range *calls {
		(*calls)[i].ReceiptID = "00000000-0000-4000-8000-000000000011"
		(*calls)[i].Incarnation = "00000000-0000-4000-8000-000000000012"
	}
	check.Incarnation = (*calls)[0].Incarnation
	actual, err := json.MarshalIndent(map[string]any{"events": *calls, "check": check, "result": result}, "", "  ")
	require.NoError(t, err)
	const path = "testdata/oscar-persistence.json"
	expected, err := os.ReadFile(path)
	require.NoError(t, err)
	require.JSONEq(t, string(expected), string(actual))
}

func TestPersistenceOwnerCrashAC2AC4(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"reserve", "commit", "cancel"} {
		t.Run(phase, func(t *testing.T) {
			api, a, _, calls := persistenceFixture(t)
			p := api.persistence
			receipt, err := p.begin(t.Context(), a)
			require.NoError(t, err)
			if phase == "commit" {
				require.NoError(t, receipt.Accept(a))
			}
			if phase == "cancel" {
				p.send = func(context.Context, persistenceEvent) error { return errUnverified }
				require.Error(t, receipt.Complete(nil))
			}
			reserved := (*calls)[0]
			reserved.Term = 2
			restored := newPersistence(p.dir)
			var sent []string
			restored.send = func(ctx context.Context, event persistenceEvent) error {
				require.Equal(t, int64(2), event.Term)
				require.Equal(t, reserved.ReceiptID, event.ReceiptID)
				sent = append(sent, event.Operation)
				return nil
			}
			store, err := mem.NewAlerts(t.Context(), time.Minute, 0, nil, promslog.NewNopLogger(), eventrecorder.NopRecorder(), prometheus.NewRegistry(), nil)
			require.NoError(t, err)
			t.Cleanup(store.Close)
			restored.current = store.Get
			client := managedTestClient(t, "http", "")
			client.http.Transport = ownerTransport(func(r *http.Request) (*http.Response, error) {
				require.Equal(t, "Bearer "+client.token, r.Header.Get("Authorization"))
				data, err := json.Marshal(map[string]any{"accepted": true, "term": 2, "reservations": []persistenceEvent{reserved}})
				require.NoError(t, err)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}, nil
			})
			replacement := &API{alerts: store, persistence: restored, managedOwner: &managedOwner{client: client}}
			require.NoError(t, replacement.syncPersistence(t.Context(), 1, 1))
			_, err = store.Get(a.Fingerprint())
			if phase == "commit" {
				require.NoError(t, err)
				require.Equal(t, []string{"reserve", "commit"}, sent)
			} else {
				require.Error(t, err)
				require.Equal(t, []string{"cancel"}, sent)
			}
			require.ErrorIs(t, replacement.syncPersistence(t.Context(), 1, 3), errUnverified)
			require.Zero(t, restored.term)
		})
	}
}

func TestPersistenceLiveHTTPAC1(t *testing.T) {
	t.Parallel()
	api, a, _, _ := persistenceFixture(t)
	p := api.persistence
	target := p.active
	p.active = &config.PersistenceSet{Rules: []config.PersistenceRule{}}
	require.NoError(t, p.active.Compile())
	key := strings.Repeat("p", 48)
	callback := []byte(strings.Repeat("c", 48))
	file := filepath.Join(p.dir, "callback")
	require.NoError(t, os.WriteFile(file, callback, 0o600))
	client := managedTestClient(t, "http", "")
	api.managedOwner = &managedOwner{client: client}
	api.managedOwner.ready.Store(true)
	api.conversionCallbackKey = callback
	cfg, err := config.Load("route:\n  receiver: good\nreceivers:\n- name: good\n  webhook_configs:\n  - url: http://alertmanager-middleware:9400/api/v1/internal/fingerprint-conversion/alerts\n    send_resolved: true\n    http_config:\n      follow_redirects: false\n      authorization:\n        type: Bearer\n        credentials_file: " + file + "\n")
	require.NoError(t, err)
	api.alertmanagerConfig = cfg
	c := config.NewCoordinator("", prometheus.NewRegistry(), promslog.NewNopLogger())
	require.NoError(t, c.EnableManagedInhibition(filepath.Join(p.dir, "inhibition.json"), "test"))
	c.Subscribe(func(*config.Config) error { return nil })
	require.NoError(t, c.ApplyConfig(cfg))
	handler := api.persistenceRoutes(http.NotFoundHandler(), c, []byte(key))
	var retryAfter string
	request := func(method, op, k, etag string, body any) int {
		data, err := json.Marshal(body)
		require.NoError(t, err)
		r := httptest.NewRequest(method, persistencePrefix+op, bytes.NewReader(data))
		r.Header.Set(oscarInhibitionHeader, k)
		r.Header.Set("If-Match", etag)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		retryAfter = w.Header().Get("Retry-After")
		return w.Code
	}
	require.Equal(t, 403, request("GET", "status", "", "", nil))
	w := httptest.NewRecorder()
	statusRequest := httptest.NewRequest("GET", persistencePrefix+"status", nil)
	statusRequest.Header.Set(oscarInhibitionHeader, key)
	handler.ServeHTTP(w, statusRequest)
	require.Equal(t, 200, w.Code)
	var status struct {
		Term int64 `json:"term"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &status))
	require.Equal(t, p.term, status.Term)
	require.Equal(t, 200, request("POST", "validate", key, "", target))
	require.Empty(t, p.active.Match(a.Labels))
	prev := p.etag()
	p.compatible = func() bool { return false }
	require.Equal(t, 503, request("PUT", "rules", key, prev, target))
	require.Empty(t, p.active.Rules)
	p.compatible = api.conversionCallbackReady

	// Each stage takes its timestamp under the snapshot read lock. Queue
	// a real recovery writer there so both staging attempts are invalidated
	// before the publisher can recheck membership.
	clock := p.now
	restored := make(chan error, 2)
	attempts := 0
	p.now = func() time.Time {
		at := clock()
		if attempts >= 2 {
			return at
		}
		attempts++
		member := alert.New(model.Alert{Labels: model.LabelSet{"alertname": model.LabelValue(fmt.Sprintf("restored-%d", attempts))}, StartsAt: a.StartsAt, EndsAt: a.EndsAt}, at, false)
		event := persistenceEvent{
			Operation: "commit", Term: 1, Source: "direct", Generation: 1,
			Incarnation: fmt.Sprintf("%08d-0000-4000-8000-000000000001", attempts),
			ReceiptID:   fmt.Sprintf("%08d-0000-4000-8000-000000000002", attempts),
			Fingerprint: member.Fingerprint().String(), StartsAt: member.StartsAt, Alert: member.Alert,
			Persistence: persistenceDecision{AdmittedAt: at, Unknown: true},
		}
		go func() { restored <- api.restorePersistence(t.Context(), event) }()
		require.Eventually(t, func() bool {
			if !p.mu.TryRLock() {
				return true
			}
			p.mu.RUnlock()
			return false
		}, 5*time.Second, time.Millisecond)
		return at
	}
	require.Equal(t, http.StatusServiceUnavailable, request("PUT", "rules", key, prev, target))
	require.Equal(t, "1", retryAfter)
	require.Equal(t, 2, attempts)
	for range attempts {
		require.NoError(t, <-restored)
	}
	p.now = clock
	require.Equal(t, prev, p.etag())
	require.Empty(t, p.active.Rules)
	require.NoFileExists(t, filepath.Join(p.dir, "oscar-persistence.json"))
	require.Equal(t, 200, request("PUT", "rules", key, prev, target))
	require.Equal(t, 412, request("PUT", "rules", key, prev, target))
	require.Len(t, p.active.Match(a.Labels), 2)
	require.Error(t, api.ValidatePersistenceConfig(&config.Config{}))
}

func TestPersistenceRefireAndStaleClearAC2(t *testing.T) {
	t.Parallel()
	api, a, now, _ := persistenceFixture(t)
	p := api.persistence
	admit := func(a *alert.Alert) {
		receipt, err := p.begin(t.Context(), a)
		require.NoError(t, err)
		require.NoError(t, receipt.Accept(a))
		require.NoError(t, receipt.Complete(a))
	}
	admit(a)
	first := p.records[identity(a)]
	stale := *a
	*now = now.Add(time.Minute)
	stale.EndsAt = *now
	admit(&stale)
	*now = now.Add(time.Nanosecond)
	refire := *a
	refire.StartsAt = *now
	admit(&refire)
	second := p.records[identity(a)]
	require.NotEqual(t, first.Incarnation, second.Incarnation)
	require.Equal(t, *now, second.Persistence.AdmittedAt)
	_, err := p.begin(t.Context(), &stale)
	require.ErrorIs(t, err, errStale)
	require.Equal(t, second.Incarnation, p.records[identity(a)].Incarnation)
}

func TestPersistenceOutageAC4(t *testing.T) {
	t.Parallel()
	api, a, now, _ := persistenceFixture(t)
	p := api.persistence
	p.send = func(context.Context, persistenceEvent) error { return errUnverified }
	receipt, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	require.False(t, receipt.Ready())
	require.NoError(t, receipt.Accept(a))
	require.ErrorIs(t, receipt.Complete(a), errUnverified)
	require.False(t, receipt.Ready())
	_, unknown := api.persistenceControls(a, *now)
	require.True(t, unknown)
	require.Equal(t, 1, p.status(true).(map[string]any)["unknown_count"])
	unrelated := alert.New(model.Alert{Labels: model.LabelSet{"alertname": "Other"}, StartsAt: a.StartsAt, EndsAt: a.EndsAt}, *now, false)
	receipt, err = p.begin(t.Context(), unrelated)
	require.NoError(t, err)
	require.Nil(t, receipt.Ready)
	require.NoError(t, receipt.Complete(unrelated))
	_, unknown = api.persistenceControls(unrelated, *now)
	require.False(t, unknown)
}

func TestPersistenceUnverifiedEmptyStartupAC4(t *testing.T) {
	t.Parallel()
	_, a, _, _ := persistenceFixture(t)
	p := newPersistence(t.TempDir())
	require.NoError(t, p.load())
	e, held, err := p.prepareTransition(a, "")
	if held {
		p.cutoverGate.RUnlock()
	}
	require.NoError(t, err)
	require.True(t, e.Persistence.Unknown)
	require.NotEmpty(t, e.ReceiptID)
}

func TestPersistencePreCutoverOverlapAC1(t *testing.T) {
	t.Parallel()
	api, a, _, _ := persistenceFixture(t)
	p := api.persistence
	set := p.active
	p.active = &config.PersistenceSet{}
	receipt, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, receipt.Complete(a))
	p.active = set
	a.StartsAt = a.StartsAt.Add(time.Nanosecond)
	e, held, err := p.prepareTransition(a, "")
	if held {
		p.cutoverGate.RUnlock()
	}
	require.NoError(t, err)
	require.Empty(t, e.ReceiptID)
}

func TestPersistenceNewerJournalWinsAC4(t *testing.T) {
	t.Parallel()
	api, a, _, calls := persistenceFixture(t)
	p := api.persistence
	receipt, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, receipt.Accept(a))
	require.NoError(t, receipt.Complete(a))
	older := (*calls)[1]
	p.send = func(context.Context, persistenceEvent) error { return errUnverified }
	receipt, err = p.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, receipt.Accept(a))
	require.Error(t, receipt.Complete(a))
	require.NoError(t, api.restorePersistence(t.Context(), older))
	require.Equal(t, int64(2), p.records[identity(a)].Generation)
}

func TestPersistenceMaintenanceIsTransientAC3(t *testing.T) {
	t.Parallel()
	api, a, now, _ := persistenceFixture(t)
	p := api.persistence
	p.current = func(model.Fingerprint) (*alert.Alert, error) { return a, nil }
	muted := true
	p.restrictions = func(context.Context, *alert.Alert) (bool, bool, error) {
		if muted {
			return false, false, errUnverified
		}
		return false, false, nil
	}
	receipt, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, receipt.Accept(a))
	require.NoError(t, receipt.Complete(a))
	e := p.records[identity(a)]
	require.False(t, e.Persistence.Unknown)
	q := persistenceCheck{Fingerprint: e.Fingerprint, StartsAt: e.StartsAt, Source: e.Source, Generation: e.Generation, Incarnation: e.Incarnation, Term: e.Term, Revision: e.Persistence.Revision, Digest: e.Persistence.Digest}
	*now = now.Add(time.Hour)
	_, err = api.checkPersistence(t.Context(), q)
	require.ErrorIs(t, err, errUnverified)
	muted = false
	result, err := api.checkPersistence(t.Context(), q)
	require.NoError(t, err)
	require.Equal(t, []string{"email", "ticket"}, result.Eligible)
}

func TestPersistenceManagedExpiryAC2(t *testing.T) {
	t.Parallel()
	api, a, _, calls := persistenceFixture(t)
	api.logger = promslog.NewNopLogger()
	a.ManagedMember = alert.ManagedMembership{Episode: "source", Generation: 5}
	receipt, err := api.persistence.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, receipt.Accept(a))
	require.NoError(t, receipt.Complete(a))
	api.persistenceExpired(a)
	require.Len(t, *calls, 4)
	require.True(t, (*calls)[3].Resolved)
	require.Empty(t, api.persistence.records)
}

func TestPersistenceExpiryDoesNotClearRefreshAC2(t *testing.T) {
	t.Parallel()
	api, a, _, calls := persistenceFixture(t)
	old := *a
	old.EndsAt = a.EndsAt.Add(-time.Minute)
	for _, source := range []*alert.Alert{&old, a} {
		receipt, err := api.persistence.begin(t.Context(), source)
		require.NoError(t, err)
		require.NoError(t, receipt.Accept(source))
		require.NoError(t, receipt.Complete(source))
	}
	api.persistenceExpired(&old)
	require.Len(t, *calls, 4)
	require.False(t, api.persistence.records[identity(a)].Resolved)
}

func TestPersistenceStaleStartAC3(t *testing.T) {
	t.Parallel()
	api, a, _, _ := persistenceFixture(t)
	api.persistence.current = func(model.Fingerprint) (*alert.Alert, error) { return a, nil }
	_, err := api.checkPersistence(t.Context(), persistenceCheck{Term: 1, Incarnation: "old", Fingerprint: a.Fingerprint().String(), StartsAt: a.StartsAt.Add(-time.Nanosecond)})
	require.ErrorIs(t, err, errStale)
}

func TestPersistenceReplayKeepsLatestProjectionAC4(t *testing.T) {
	t.Parallel()
	api, a, _, calls := persistenceFixture(t)
	src := api.persistence
	store, err := mem.NewAlerts(t.Context(), time.Hour, 0, nil, promslog.NewNopLogger(), eventrecorder.NopRecorder(), prometheus.NewRegistry(), nil)
	require.NoError(t, err)
	t.Cleanup(store.Close)
	restored := newPersistence(t.TempDir())
	restored.current = store.Get
	api.alerts = store
	api.persistence = restored
	for range 2 {
		a.EndsAt = a.EndsAt.Add(time.Minute)
		receipt, err := src.begin(t.Context(), a)
		require.NoError(t, err)
		require.NoError(t, receipt.Accept(a))
		require.NoError(t, receipt.Complete(a))
		require.NoError(t, api.restorePersistence(t.Context(), (*calls)[len(*calls)-1]))
	}
	current, err := store.Get(a.Fingerprint())
	require.NoError(t, err)
	require.Equal(t, a.EndsAt, current.EndsAt)
	clear := (*calls)[len(*calls)-1]
	clear.Generation++
	clear.Resolved = true
	clear.Alert.EndsAt = src.now()
	require.NoError(t, api.restorePersistence(t.Context(), clear))
	current, err = store.Get(a.Fingerprint())
	require.NoError(t, err)
	require.True(t, current.Resolved())
}

func TestPersistenceReconcilesVerifiedStartupAC4(t *testing.T) {
	t.Parallel()
	api, a, _, _ := persistenceFixture(t)
	p := api.persistence
	p.verified = false
	receipt, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, receipt.Accept(a))
	require.NoError(t, receipt.Complete(a))
	require.False(t, receipt.Ready())
	start := p.records[identity(a)].Persistence.AdmittedAt
	c := config.NewCoordinator("", prometheus.NewRegistry(), promslog.NewNopLogger())
	c.Subscribe(func(*config.Config) error { return nil })
	cfg, err := config.Load("route:\n  receiver: good\nreceivers:\n- name: good\n")
	require.NoError(t, err)
	require.NoError(t, c.ApplyConfig(cfg))
	require.NoError(t, p.publish(c, p.etag(), p.active))
	p.verifyBindings(t.Context())
	require.True(t, receipt.Ready())
	require.Equal(t, start, p.records[identity(a)].Persistence.AdmittedAt)
}

func TestPersistenceOutageRefreshAndClearAC4(t *testing.T) {
	t.Parallel()
	api, a, now, _ := persistenceFixture(t)
	p := api.persistence
	p.send = func(context.Context, persistenceEvent) error { return errUnverified }
	for i := range 3 {
		if i == 1 {
			a.EndsAt = a.EndsAt.Add(time.Hour)
		}
		if i == 2 {
			a.EndsAt = *now
		}
		receipt, err := p.begin(t.Context(), a)
		require.NoError(t, err)
		require.NoError(t, receipt.Accept(a))
		_ = receipt.Complete(a)
		require.False(t, receipt.Ready())
	}
	require.True(t, p.records[identity(a)].Resolved)
	p.claimed = 1
	p.ownerRestored = true
	select {
	case <-p.wake:
	default:
		t.Fatal("expected coalesced clear wake")
	}
	var accepted []bool
	p.send = func(_ context.Context, e persistenceEvent) error {
		if e.Operation == "commit" {
			accepted = append(accepted, e.Resolved)
		}
		return nil
	}
	require.NoError(t, api.syncPersistence(t.Context(), 1, 1))
	require.Equal(t, []bool{false, true}, accepted, "the firing, then its queued clear")
	require.Equal(t, "commit", p.records[identity(a)].Operation)
}

func TestPersistenceReplayRetriesSkippedBatchAC4(t *testing.T) {
	t.Parallel()
	api, _, _, _ := persistenceFixture(t)
	p := api.persistence
	p.claimed = 1
	pages := 0
	client := managedTestClient(t, "http", "")
	client.http.Transport = ownerTransport(func(*http.Request) (*http.Response, error) {
		pages++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"term":1,"accepted":true,"records":[],"reservations":[]}`))}, nil
	})
	api.managedOwner = &managedOwner{client: client}
	for i := range 110 {
		e := persistenceEvent{Operation: "reserve", ReceiptID: fmt.Sprintf("00000000-0000-4000-8000-%012d", i)}
		require.NoError(t, p.journal(e))
	}
	recovered := map[string]bool{}
	fail := true
	p.send = func(_ context.Context, e persistenceEvent) error {
		if fail {
			fail = false
			return errUnverified
		}
		require.Equal(t, "cancel", e.Operation)
		recovered[e.ReceiptID] = true
		return nil
	}
	p.debt.Store(true)
	require.ErrorIs(t, api.syncPersistence(t.Context(), 1, 1), errUnverified)
	require.Zero(t, p.term)
	require.ErrorIs(t, api.syncPersistence(t.Context(), 1, 1), errReplayPending)
	require.Zero(t, p.term)
	require.NoError(t, api.syncPersistence(t.Context(), 1, 1))
	require.Len(t, recovered, 110)
	require.Equal(t, 1, pages)
	require.Equal(t, int64(1), p.term)
}

func TestPersistenceSeverityMissNoHandoffAC1(t *testing.T) {
	api, a, _, calls := persistenceFixture(t)
	p := api.persistence
	for i := range p.active.Rules {
		r := &p.active.Rules[i]
		r.Matchers = append(r.Matchers, config.ManagedInhibitionMatcher{Label: "severity", Operator: "=", Value: "warning"})
	}
	require.NoError(t, p.active.Compile())
	for range 2 {
		receipt, err := p.begin(t.Context(), a)
		require.NoError(t, err)
		require.NoError(t, receipt.Complete(a))
	}
	require.Empty(t, *calls)
}

func TestPersistenceExpiryDuringAdmissionAC2(t *testing.T) {
	api, a, now, calls := persistenceFixture(t)
	p := api.persistence
	receipt, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, receipt.Accept(a))
	*now = a.EndsAt.Add(time.Minute)
	api.persistenceExpired(a)
	require.NoError(t, receipt.Complete(a))
	select {
	case expired := <-p.expiry:
		api.persistenceExpired(expired)
	default:
		t.Fatal("lost expiry")
	}
	require.Len(t, *calls, 4)
	require.True(t, (*calls)[3].Resolved)
}

func TestPersistenceRestoreManagedMissAC1(t *testing.T) {
	api, a, _, calls := persistenceFixture(t)
	p := api.persistence
	p.active = &config.PersistenceSet{}
	a.ManagedMember = alert.ManagedMembership{Episode: "managed", Generation: 1}
	receipt, err := p.admit(context.WithValue(t.Context(), persistenceRestore{}, true), a)
	require.NoError(t, err)
	if receipt.Complete != nil {
		require.NoError(t, receipt.Complete(a))
	}
	require.Contains(t, p.records, "managed")
	require.True(t, receipt.Ready == nil || receipt.Ready())
	require.Empty(t, *calls)
}

func TestPersistenceVerifiedMissRepeatAC1(t *testing.T) {
	api, a, _, calls := persistenceFixture(t)
	p := api.persistence
	p.active = &config.PersistenceSet{}
	p.verified = false
	for i := range 3 {
		if i > 0 {
			p.verified = true
		}
		receipt, err := p.begin(t.Context(), a)
		require.NoError(t, err)
		if receipt.Accept != nil {
			require.NoError(t, receipt.Accept(a))
		}
		require.NoError(t, receipt.Complete(a))
	}
	require.Len(t, *calls, 4)
}

func TestPersistenceDurableBeforeActivationAC1(t *testing.T) {
	api, _, _, _ := persistenceFixture(t)
	p := api.persistence
	c := config.NewCoordinator("", prometheus.NewRegistry(), promslog.NewNopLogger())
	c.Subscribe(func(*config.Config) error { return nil })
	cfg, err := config.Load("route:\n  receiver: good\nreceivers:\n- name: good\n")
	require.NoError(t, err)
	require.NoError(t, c.ApplyConfig(cfg))
	require.NoError(t, os.Mkdir(filepath.Join(p.dir, "oscar-persistence.json"), 0o700))
	next := &config.PersistenceSet{Revision: 2, Rules: []config.PersistenceRule{}}
	require.NoError(t, next.Compile())
	require.Error(t, p.publish(c, p.etag(), next))
	require.Equal(t, int64(1), p.active.Revision)
	require.False(t, p.verified)
}

func persistenceCoordinator(t *testing.T) *config.Coordinator {
	t.Helper()
	c := config.NewCoordinator("", prometheus.NewRegistry(), promslog.NewNopLogger())
	c.Subscribe(func(*config.Config) error { return nil })
	cfg, err := config.Load("route:\n  receiver: good\nreceivers:\n- name: good\n")
	require.NoError(t, err)
	require.NoError(t, c.ApplyConfig(cfg))
	return c
}

func TestPersistencePublishDuringUnverifiedRefreshAC1(t *testing.T) {
	api, a, _, _ := persistenceFixture(t)
	p := api.persistence
	p.verified = false
	first, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, first.Accept(a))
	require.NoError(t, first.Complete(a))
	a.EndsAt = a.EndsAt.Add(time.Minute)
	refresh, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	c := persistenceCoordinator(t)
	done := make(chan error, 1)
	go func() { done <- p.publish(c, p.etag(), p.active) }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("owner blocked first publication")
	}
	p.verifyBindings(t.Context())
	require.NoError(t, refresh.Accept(a))
	require.NoError(t, refresh.Complete(a))
	p.verifyBindings(t.Context())
	require.True(t, refresh.Ready())
	require.Equal(t, a.EndsAt, p.records[identity(a)].Alert.EndsAt)
}

func TestPersistenceRenewPreviouslyUnknownMissAC1(t *testing.T) {
	api, a, now, calls := persistenceFixture(t)
	p := api.persistence
	p.active = &config.PersistenceSet{Rules: []config.PersistenceRule{}}
	require.NoError(t, p.active.Compile())
	p.verified = false
	apply := func() {
		r, err := p.begin(t.Context(), a)
		require.NoError(t, err)
		require.NoError(t, r.Accept(a))
		require.NoError(t, r.Complete(a))
	}
	apply()
	require.NoError(t, p.publish(persistenceCoordinator(t), p.etag(), p.active))
	p.verifyBindings(t.Context())
	verified := p.records[identity(a)]
	require.False(t, verified.Persistence.Unknown)
	require.Len(t, *calls, 4)
	for range 10 {
		a.EndsAt = a.EndsAt.Add(time.Minute)
		apply()
	}
	require.Len(t, *calls, 4)
	// A refused renewal may have staged a file. Its previous accepted end
	// must remain authoritative before and after an interrupted replacement.
	rejected := *a
	rejected.EndsAt = a.EndsAt.Add(time.Hour)
	reservation, err := p.begin(t.Context(), &rejected)
	require.NoError(t, err)
	latest := verified
	require.NoError(t, p.restoreExtension(&latest))
	require.Equal(t, a.EndsAt, latest.Alert.EndsAt)
	require.NoError(t, reservation.Complete(nil))
	key := identity(a)
	require.Equal(t, verified.ReceiptID, p.records[key].ReceiptID)
	require.Equal(t, a.EndsAt, p.records[key].Alert.EndsAt)
	recovered := newPersistence(p.dir)
	require.NoError(t, recovered.load())
	replacement := &API{persistence: recovered}
	verified.Term++
	require.NoError(t, replacement.restorePersistence(t.Context(), verified))
	require.Equal(t, a.EndsAt, recovered.records[key].Alert.EndsAt)
	verified.Resolved = true
	verified.Alert.EndsAt = *now
	verified.Generation++
	require.NoError(t, replacement.restorePersistence(t.Context(), verified))
	require.Equal(t, *now, recovered.records[key].Alert.EndsAt)
	a.EndsAt = *now
	apply()
	require.Len(t, *calls, 6)
	require.True(t, (*calls)[5].Resolved)
	require.NoFileExists(t, p.extensionPath(verified))
	orphan := p.extensionPath(verified)
	require.NoError(t, os.WriteFile(orphan, []byte("torn"), 0o600))
	verified.Resolved = false
	require.ErrorIs(t, p.restoreExtension(&verified), errUnverified)
	require.NoError(t, p.pruneExtension(filepath.Base(orphan)))
	require.NoFileExists(t, orphan)
}

func TestPersistenceSameStartOrdinaryReopenAC2(t *testing.T) {
	api, a, now, calls := persistenceFixture(t)
	p := api.persistence
	rules := p.active
	p.active = &config.PersistenceSet{}
	for range 2 {
		r, err := p.begin(t.Context(), a)
		require.NoError(t, err)
		require.NoError(t, r.Complete(a))
		a.EndsAt = *now
	}
	require.Empty(t, *calls)
	*now = now.Add(time.Minute)
	a.EndsAt = now.Add(time.Hour)
	p.active = rules
	r, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	require.Len(t, *calls, 1)
	require.NoError(t, r.Accept(a))
	require.NoError(t, r.Complete(a))
	require.Equal(t, *now, p.records[identity(a)].Persistence.AdmittedAt)
	a.EndsAt = *now
	r, err = p.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, r.Accept(a))
	require.NoError(t, r.Complete(a))
	a.EndsAt = now.Add(time.Hour)
	_, err = p.begin(t.Context(), a)
	require.ErrorIs(t, err, errStale)
}

func TestPersistenceHistoricalRevisionAC4(t *testing.T) {
	api, a, now, _ := persistenceFixture(t)
	p := api.persistence
	c := persistenceCoordinator(t)
	p.verified = false
	require.NoError(t, p.publish(c, p.etag(), p.active))
	first := p.active
	*now = now.Add(time.Minute)
	at := *now
	*now = now.Add(time.Minute)
	next := &config.PersistenceSet{Revision: 2, Rules: []config.PersistenceRule{}}
	require.NoError(t, next.Compile())
	require.NoError(t, p.publish(c, p.etag(), next))
	replacement := newPersistence(p.dir)
	require.NoError(t, replacement.load())
	replacement.term = 2
	replacement.now = p.now
	replacement.send = p.send
	stale := persistenceEvent{
		Source: "direct", Fingerprint: a.Fingerprint().String(), StartsAt: a.StartsAt, Alert: a.Alert, Generation: 1, Term: 2,
		Operation: "commit", Incarnation: "00000000-0000-4000-8000-000000000003", ReceiptID: "00000000-0000-4000-8000-000000000004",
		Persistence: persistenceDecision{Revision: 0, Unknown: true, AdmittedAt: at},
	}
	require.NoError(t, (&API{persistence: replacement}).restorePersistence(t.Context(), stale))
	require.NoError(t, replacement.publish(c, replacement.etag(), replacement.active))
	replacement.verifyBindings(t.Context())
	bound := replacement.records[identity(a)].Persistence
	require.False(t, bound.Unknown)
	require.Equal(t, first.Digest, bound.Digest)
	require.Equal(t, at, bound.AdmittedAt)
	require.Len(t, bound.Pending, 2)
	stale.Persistence.AdmittedAt = at.Add(-2 * time.Minute)
	require.Nil(t, replacement.evidence(stale))
	stale.Persistence.AdmittedAt = *now
	require.Nil(t, replacement.evidence(stale))
}

func TestPersistenceManagedMaintenanceRestoresMissAC4(t *testing.T) {
	api, _, _, calls := persistenceFixture(t)
	p := api.persistence
	store, err := mem.NewAlerts(t.Context(), time.Hour, 0, nil, promslog.NewNopLogger(), eventrecorder.NopRecorder(), prometheus.NewRegistry(), nil)
	require.NoError(t, err)
	defer store.Close()
	store.EnableManaged()
	store.SetPersistence(p.admit, func(*alert.Alert) {})
	raw, err := os.ReadFile("testdata/managed_operation_v1.json")
	require.NoError(t, err)
	var fixture struct{ Valid map[string]any }
	require.NoError(t, json.Unmarshal(raw, &fixture))
	fixture.Valid["kind"] = "raise"
	fixture.Valid["clear_at"] = ""
	signed, err := json.Marshal(fixture.Valid)
	require.NoError(t, err)
	key, err := boundKey(signed)
	require.NoError(t, err)
	now := p.now()
	a := alert.New(model.Alert{Labels: model.LabelSet{"alertname": "unmatched", "alert_type": "problem"}, StartsAt: now.Add(-time.Minute), EndsAt: now.Add(time.Hour)}, now, false)
	slot := &ownerSlot{Operation: signed, Projection: snapshot(a), Generation: 1, Execution: "11111111-1111-4111-8111-111111111111"}
	row := ownerState{State: "open", Phase: "ack", Key: key, Identity: signed, Generation: 1, Current: slot}
	client := managedTestClient(t, "http", "")
	client.http.Transport = ownerTransport(func(r *http.Request) (*http.Response, error) {
		data, err := json.Marshal(row)
		require.NoError(t, err)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}, nil
	})
	owner := &managedOwner{store: store, client: client, gates: map[string]*managedGate{}}
	p.term = 0
	require.ErrorIs(t, owner.maintainEpisode(t.Context(), key, true), errUnverified)
	_, err = store.Get(a.Fingerprint())
	require.Error(t, err)
	p.term = 1
	require.NoError(t, owner.maintainEpisode(t.Context(), key, true))
	current, err := store.Get(a.Fingerprint())
	require.NoError(t, err)
	require.True(t, current.PersistenceReady == nil || current.PersistenceReady())
	require.Contains(t, p.records, key)
	require.Empty(t, *calls)
}

func TestPersistenceStableRefreshDuringPublicationAC1(t *testing.T) {
	api, a, _, _ := persistenceFixture(t)
	p := api.persistence
	p.active = &config.PersistenceSet{}
	first, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, first.Complete(a))
	p.cutoverGate.Lock()
	defer p.cutoverGate.Unlock()
	done := make(chan error, 1)
	go func() {
		r, err := p.begin(t.Context(), a)
		if err == nil {
			err = r.Complete(a)
		}
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("stable refresh blocked on publication")
	}
}

func TestPersistenceManagedTerminalRetirementAC2(t *testing.T) {
	api, a, now, calls := persistenceFixture(t)
	p := api.persistence
	a.ManagedMember = alert.ManagedMembership{Episode: "source", Generation: 5}
	r, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, r.Accept(a))
	require.NoError(t, r.Complete(a))
	retired := *a
	retired.ManagedMember.Generation--
	retired.EndsAt = *now
	api.persistenceExpired(&retired)
	require.Len(t, *calls, 2)
	retired.ManagedMember.Generation++
	api.persistenceExpired(&retired)
	require.Len(t, *calls, 4)
	require.True(t, (*calls)[3].Resolved)
	require.Empty(t, p.records)
}

// OSC-1807 AC-1/2/4. The sender clock leads the receiver by two minutes.
func TestWebhookOrder(t *testing.T) {
	for _, mode := range []string{"ordinary", "held", "restored"} {
		held := mode != "ordinary"
		for _, pair := range []string{"fc", "fr", "uc", "ur"} {
			t.Run(mode+"/"+pair, func(t *testing.T) {
				api, a, now, calls := persistenceFixture(t)
				store, err := mem.NewAlerts(t.Context(), time.Hour, 0, nil, promslog.NewNopLogger(), eventrecorder.NopRecorder(), prometheus.NewRegistry(), nil)
				require.NoError(t, err)
				defer store.Close()
				if held {
					store.EnableManaged()
					store.SetPersistence(api.persistence.admit, func(*alert.Alert) {})
				}
				base := now.Add(-2 * time.Hour).Truncate(time.Second)
				event := func(kind byte, received, stamp int) *alert.Alert {
					x := *a
					x.StartsAt = base.Add(time.Duration(received) * time.Second)
					if kind == 'c' || kind == 'r' {
						x.EndsAt = x.StartsAt
					}
					x.Annotations = model.LabelSet{"__oscar_webhook_order_v1": model.LabelValue(fmt.Sprintf("v1:%064x:%c:%d", 1, kind, base.Add(time.Duration(stamp)*time.Second).UnixMicro()))}
					return &x
				}
				first := 0
				if pair[0] == 'f' {
					first = 120
				}
				firing := event(pair[0], 0, first)
				require.NoError(t, store.Put(t.Context(), firing))
				if pair[0] == 'f' {
					require.NoError(t, store.Put(t.Context(), event('f', 60, 180)))
				}
				if mode == "restored" {
					data, err := json.Marshal((*calls)[len(*calls)-1])
					require.NoError(t, err)
					var snapshot persistenceEvent
					require.NoError(t, json.Unmarshal(data, &snapshot))
					api, _, _, calls = persistenceFixture(t)
					store, err = mem.NewAlerts(t.Context(), time.Hour, 0, nil, promslog.NewNopLogger(), eventrecorder.NopRecorder(), prometheus.NewRegistry(), nil)
					require.NoError(t, err)
					defer store.Close()
					store.EnableManaged()
					store.SetPersistence(api.persistence.admit, func(*alert.Alert) {})
					api.alerts = store
					api.persistence.current = store.Get
					require.NoError(t, api.restorePersistence(t.Context(), snapshot))
				}
				if pair[0] == 'f' {
					count := len(*calls)
					require.NoError(t, store.Put(t.Context(), event('c', 90, 150)))
					// The same old OK after the receiver clock has caught up.
					require.NoError(t, store.Put(t.Context(), event('c', 150, 150)))
					require.Len(t, *calls, count)
					got, err := store.Get(a.Fingerprint())
					require.NoError(t, err)
					require.False(t, got.Resolved())
				}
				last := 90
				if pair[1] == 'c' {
					last = 210
				}
				clear := event(pair[1], 90, last)
				clear.UpdatedAt = now.Add(-time.Second)
				require.NoError(t, store.Put(t.Context(), clear))
				got, err := store.Get(a.Fingerprint())
				require.NoError(t, err)
				require.Equal(t, base, got.StartsAt)
				require.Equal(t, clear.EndsAt, got.EndsAt)
				require.NotEqual(t, base, clear.StartsAt)
				if held {
					require.True(t, (*calls)[len(*calls)-1].Resolved)
				}
				count := len(*calls)
				require.NoError(t, store.Put(t.Context(), clear))
				require.Len(t, *calls, count)
			})
		}
	}
}

func TestWebhookOrderReservedAnnotationAC3(t *testing.T) {
	store, err := mem.NewAlerts(t.Context(), time.Hour, 0, nil, promslog.NewNopLogger(), eventrecorder.NopRecorder(), prometheus.NewRegistry(), nil)
	require.NoError(t, err)
	defer store.Close()
	api, err := NewAPI(store, nil, nil, nil, promslog.NewNopLogger(), prometheus.NewRegistry())
	require.NoError(t, err)
	cfg, err := config.Load("route:\n  receiver: team\nreceivers:\n- name: team\n")
	require.NoError(t, err)
	api.Update(cfg, nil)
	key := bytes.Repeat([]byte("w"), 32)
	api.InstallConversionAdmission(map[string][]byte{"webhook-order/v1": key})
	body := []byte(`[{"labels":{"alertname":"example"},"annotations":{"__oscar_webhook_order_v1":"bad"}}]`)
	signed := httptest.NewRecorder()
	api.Handler.ServeHTTP(signed, conversionRequest(body, "webhook-order", key))
	require.Equal(t, http.StatusBadRequest, signed.Code)
	req := httptest.NewRequest(http.MethodPost, "/api/v2/alerts", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	plain := httptest.NewRecorder()
	api.Handler.ServeHTTP(plain, req)
	require.Equal(t, http.StatusOK, plain.Code)
	stored, err := store.Get(model.LabelSet{"alertname": "example"}.Fingerprint())
	require.NoError(t, err)
	require.NotContains(t, stored.Annotations, model.LabelName("__oscar_webhook_order_v1"))
}

// OSC-1807 AC-4. A request may acquire the provider lock after a later request.
func TestWebhookOrderRefire(t *testing.T) {
	for _, held := range []bool{false, true} {
		t.Run(fmt.Sprintf("held=%t", held), func(t *testing.T) {
			api, a, now, calls := persistenceFixture(t)
			store, err := mem.NewAlerts(t.Context(), time.Hour, 0, nil, promslog.NewNopLogger(), eventrecorder.NopRecorder(), prometheus.NewRegistry(), nil)
			require.NoError(t, err)
			defer store.Close()
			if held {
				store.EnableManaged()
				store.SetPersistence(api.persistence.admit, func(*alert.Alert) {})
			}
			base := now.Add(-time.Hour).Truncate(time.Second)
			event := func(kind byte, received, sent int) *alert.Alert {
				x := *a
				x.StartsAt = base.Add(time.Duration(received) * time.Second)
				x.UpdatedAt = x.StartsAt
				if kind == 'c' {
					x.EndsAt = x.StartsAt
				}
				x.Annotations = model.LabelSet{"__oscar_webhook_order_v1": model.LabelValue(fmt.Sprintf("v1:%064x:%c:%d", 1, kind, base.Add(time.Duration(sent)*time.Second).UnixMicro()))}
				return &x
			}
			require.NoError(t, store.Put(t.Context(), event('f', 0, 120)))
			ready, release := make(chan struct{}), make(chan struct{})
			result := make(chan error, 1)
			second := event('f', 60, 180)
			go func() {
				close(ready)
				<-release
				result <- store.Put(t.Context(), second)
			}()
			<-ready
			err = store.Put(t.Context(), event('c', 90, 150))
			close(release)
			require.NoError(t, <-result)
			require.NoError(t, err)
			got, err := store.Get(a.Fingerprint())
			require.NoError(t, err)
			require.False(t, got.Resolved())
			require.True(t, got.StartsAt.Equal(second.StartsAt))
			require.Equal(t, second.Annotations, got.Annotations)
			if held {
				last := (*calls)[len(*calls)-1]
				require.False(t, last.Resolved)
				require.True(t, last.Alert.StartsAt.Equal(second.StartsAt))
				require.Equal(t, got.Alert, last.Alert)
			}
			require.NoError(t, store.Put(t.Context(), event('c', 100, 210)))
			_, events := store.SlurpAndSubscribe("order")
			defer events.Close()
			count := len(*calls)
			require.NoError(t, store.Put(t.Context(), event('c', 110, 150), second))
			require.Empty(t, events.Next())
			require.Len(t, *calls, count)
			got, err = store.Get(a.Fingerprint())
			require.NoError(t, err)
			require.True(t, got.Resolved())
			require.Equal(t, event('c', 100, 210).Annotations, got.Annotations)
		})
	}
}
