// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package v2

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/model"
	"github.com/prometheus/common/promslog"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/api/v2/models"
	"github.com/prometheus/alertmanager/config"
	"github.com/prometheus/alertmanager/eventrecorder"
	q "github.com/prometheus/alertmanager/internal/qualification"
	"github.com/prometheus/alertmanager/labelset"
	"github.com/prometheus/alertmanager/marker"
	"github.com/prometheus/alertmanager/provider/mem"
)

func TestNativeQualificationPage(t *testing.T) {
	t.Parallel()
	provider, err := mem.NewAlerts(t.Context(), time.Hour, 0, nil, promslog.NewNopLogger(), eventrecorder.NopRecorder(), prometheus.NewRegistry(), nil)
	require.NoError(t, err)
	t.Cleanup(provider.Close)
	path := filepath.Join(t.TempDir(), "waits")
	s, err := q.Open(path, true, 10)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	api, err := NewAPI(provider, nil, nil, nil, promslog.NewNopLogger(), prometheus.NewRegistry())
	require.NoError(t, err)
	cfg, err := config.Load("route:\n  receiver: team\nreceivers:\n- name: team\n")
	require.NoError(t, err)
	api.Update(cfg, func(ctx context.Context, l labelset.LabelSet) {
		m, _ := marker.FromContext(ctx)
		m.SetSilenced(l.Fingerprint(), []string{"sil"})
		m.SetInhibited(l.Fingerprint(), []string{"hidden"})
	})
	key := filepath.Join(t.TempDir(), "operator")
	require.NoError(t, os.WriteFile(key, []byte(scopeTestKey), 0600))
	require.NoError(t, api.InstallActionOwner(ActionOwnerConfig{OperatorKeyFile: key}))
	require.NoError(t, api.InstallQualificationRead(s, "site"))
	now := time.Now().UTC().Add(-70 * time.Second)
	policy, err := (q.TypeSettings{Included: []string{"vmalert"}}).Compile()
	require.NoError(t, err)
	a := model.Alert{Labels: model.LabelSet{"alertname": "cpu", "type": "vmalert", "team": "blue"}, StartsAt: now, EndsAt: now.Add(time.Minute)}
	observe := func(at time.Time) {
		raw, err := json.Marshal(a)
		require.NoError(t, err)
		_, err = s.ObserveVMAlert(q.Key{Scope: "site", Producer: "producer", Resource: fmt.Sprintf("%064x", 1)}, q.Source{Type: "vmalert", VerifiedScrape: true}, q.VMAlert{StartsAt: a.StartsAt, EndsAt: a.EndsAt, Payload: raw}, q.Policy{Types: policy, Revision: 3, Rule: "private", Seconds: 60}, at)
		require.NoError(t, err)
	}
	observe(now)
	private := api.scopedPageReader(http.NotFoundHandler(), []byte(scopeTestKey), true)
	read := func(version int, team, query string) models.OscarAlertPage {
		body := fmt.Sprintf(`{"version":%d,"scope":{"unrestricted":false,"allow":[{"items":[{"field":"label:team","operator":"equals","value":"%s"}]}],"deny":[]},"query":%s}`, version, team, query)
		if team == "full" {
			body = fmt.Sprintf(`{"version":%d,"scope":{"unrestricted":true,"allow":[],"deny":[]},"query":%s}`, version, query)
		}
		w := newScopedRecorder()
		private.ServeHTTP(w, scopedRequest(body, "native-scoped-page-v1", time.Now()))
		require.Equal(t, 200, w.Code, w.Body.String())
		require.Equal(t, fmt.Sprint(version), w.Header().Get("X-Oscar-Scoped-Page-Version"))
		var result models.OscarAlertPage
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
		return result
	}
	require.Empty(t, read(1, "blue", "{}").Records)
	require.Empty(t, read(2, "red", "{}").Records)
	w := httptest.NewRecorder()
	api.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/api/v2/oscar/alerts/page", nil))
	require.Equal(t, 200, w.Code)
	require.NotContains(t, w.Body.String(), "cpu")
	check := func(state string) {
		page := read(2, "blue", `{"delivery_controls":["persistence,silenced,inhibited"]}`)
		require.EqualValues(t, 3, *page.ContractVersion)
		require.Len(t, page.Records, 1)
		require.Empty(t, page.Records[0].Status.InhibitedBy)
		controls := page.DeliveryControlsByFingerprint[a.Fingerprint().String()]
		require.True(t, *controls.Inhibited)
		require.True(t, *controls.Silenced)
		require.Len(t, controls.Pending, 1)
		wait := controls.Pending[0]
		require.Equal(t, state, *wait.Action)
		require.Empty(t, wait.RuleIds)
		require.Empty(t, wait.Episode)
		full := read(2, "full", `{"delivery_controls":["persistence"]}`)
		whole := full.DeliveryControlsByFingerprint[a.Fingerprint().String()]
		require.Len(t, whole.Pending, 1)
		require.Equal(t, fmt.Sprintf("%064x.%d.%d.3", 1, now.UnixNano(), now.UnixNano()), whole.Pending[0].Episode)
		require.Equal(t, now.Add(time.Minute).Format(time.RFC3339Nano), *wait.EligibleAt)
		require.Empty(t, page.TimingByFingerprint)
	}
	check("pending")
	require.NoError(t, s.Close())
	s, err = q.Open(path, false, 10)
	require.NoError(t, err)
	api.qualificationRead.store = s
	check("verifying")
	t.Run("paired backend", func(t *testing.T) {
		python, script := os.Getenv("OSCAR_SCOPE_PYTHON"), os.Getenv("OSCAR_QUALIFICATION_SCRIPT")
		if python == "" || script == "" {
			t.Skip("requires explicit paired Python interpreter and test script")
		}
		server := httptest.NewServer(private)
		defer server.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, python, script, server.URL, key).CombinedOutput()
		require.NoError(t, err, string(out))
	})
	a.EndsAt = time.Now().Add(time.Hour)
	observe(time.Now())
	check("qualified")
	require.NoError(t, provider.Put(t.Context(), alert.New(a, time.Now(), false)))
	check("qualified")
	other := a
	other.Labels = a.Labels.Clone()
	other.Labels["alertname"] = "disk"
	require.NoError(t, provider.Put(t.Context(), alert.New(other, time.Now(), false)))
	page := read(2, "blue", `{"column":["alertname"],"perPage":["1"],"order":["asc"]}`)
	require.EqualValues(t, 2, *page.TotalRecords)
	require.Len(t, page.Records, 1)
	require.Equal(t, "cpu", page.Records[0].Labels["alertname"])
	queue, err := s.Outbox(1)
	require.NoError(t, err)
	require.NoError(t, s.Ack(queue[0].ID))
	require.Empty(t, read(2, "blue", `{"delivery_controls":["persistence"]}`).Records)
	require.Len(t, read(2, "blue", "{}").Records, 2)
	// Two replicas report a new occurrence while the previous lease is live.
	a.StartsAt = time.Now().UTC()
	raw, err := json.Marshal(a)
	require.NoError(t, err)
	for i, producer := range []string{"replica1", "replica2"} {
		_, err = s.ObserveVMAlert(q.Key{Scope: "site", Producer: producer, Resource: "cpu"}, q.Source{Type: "vmalert", VerifiedScrape: true}, q.VMAlert{StartsAt: a.StartsAt, EndsAt: a.EndsAt, Payload: raw}, q.Policy{Types: policy, Revision: 4, Rule: "private", Seconds: 60 + i*30}, a.StartsAt)
		require.NoError(t, err)
	}
	require.Len(t, read(2, "blue", "{}").Records, 2)
	require.Len(t, read(2, "blue", `{"delivery_controls":["persistence"]}`).Records, 1)
	waitPage := read(2, "blue", `{"delivery_controls":["persistence"]}`)
	wait := waitPage.DeliveryControlsByFingerprint[a.Fingerprint().String()].Pending[0]
	require.Equal(t, a.StartsAt.Add(90*time.Second).Format(time.RFC3339Nano), *wait.EligibleAt)
	// Use a fresh provider as on a process restart. A later firing shadows both older waits.
	next, err := mem.NewAlerts(t.Context(), time.Hour, 0, nil, promslog.NewNopLogger(), eventrecorder.NopRecorder(), prometheus.NewRegistry(), nil)
	require.NoError(t, err)
	t.Cleanup(next.Close)
	api.alerts = next
	a.StartsAt = a.StartsAt.Add(time.Second)
	require.NoError(t, next.Put(t.Context(), alert.New(a, time.Now(), false)))
	require.Empty(t, read(2, "blue", `{"delivery_controls":["persistence"]}`).Records)
	require.Len(t, read(2, "blue", "{}").Records, 1)
}
