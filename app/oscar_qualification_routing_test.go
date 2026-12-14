// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/alertmanager/provider/mem"
	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"
)

// TestAppQualificationRouting uses the ordinary dispatcher and a loopback
// webhook. Each cluster is an independent group and inhibition domain.
func TestAppQualificationRouting(t *testing.T) {
	type member struct {
		Labels      map[string]string
		StartsAt    time.Time
		Status      string
		Fingerprint string
	}
	type packet struct {
		GroupLabels      map[string]string
		Alerts           []member
		Status, GroupKey string
		raw              []byte
		at               time.Time
	}
	var mu sync.Mutex
	var deliveries []packet
	capture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := packet{at: time.Now()}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil || json.Unmarshal(raw, &p) != nil || len(p.Alerts) == 0 {
			t.Error("invalid webhook")
			w.WriteHeader(400)
			return
		}
		p.raw = raw
		mu.Lock()
		deliveries = append(deliveries, p)
		mu.Unlock()
		w.WriteHeader(200)
	}))
	t.Cleanup(capture.Close)
	snapshot := func() []packet { mu.Lock(); defer mu.Unlock(); return append([]packet(nil), deliveries...) }
	opts := testOptions(t)
	var provider *mem.Alerts
	opts.ProbeHandler = func(p *mem.Alerts) http.Handler { provider = p; return http.NotFoundHandler() }
	opts.ExternalURL = "http://127.0.0.1"
	opts.Qualification = qualificationFixture(t)
	opts.SilenceMutationKey = bytes.Repeat([]byte("s"), 32)
	require.NoError(t, os.WriteFile(opts.ConfigFile, []byte(fmt.Sprintf(`route:
  receiver: capture
  group_by: [cluster]
  group_wait: 2s
  group_interval: 300ms
  repeat_interval: 1h
inhibit_rules:
  - source_matchers: ['role="source"']
    target_matchers: ['role="target"']
    equal: [cluster]
receivers:
  - name: capture
    webhook_configs:
      - url: %s
        send_resolved: true
`, capture.URL)), 0600))
	app, err := New(opts)
	require.NoError(t, err)
	require.NoError(t, app.Start())
	t.Cleanup(func() { require.NoError(t, app.Stop(context.Background())) })
	waitHealthy(t, app.Addr())
	h, ok := app.QualificationHandlers()
	require.True(t, ok)
	client := &http.Client{Timeout: 3 * time.Second}
	request := func(method, path string, body any) []byte {
		t.Helper()
		data, err := json.Marshal(body)
		require.NoError(t, err)
		req, err := http.NewRequest(method, "http://"+app.Addr()+"/api/v2/"+path, bytes.NewReader(data))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		if path == "silences" || method == "DELETE" {
			req.Header.Set("X-Oscar-Silence-Mutation-Key", string(opts.SilenceMutationKey))
		}
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		require.Equal(t, 200, res.StatusCode, string(raw))
		return raw
	}
	type status struct{ SilencedBy, InhibitedBy []string }
	statuses := func() map[string]status {
		var items []struct {
			Fingerprint string
			Status      status
		}
		require.NoError(t, json.Unmarshal(request("GET", "alerts", nil), &items))
		out := map[string]status{}
		for _, m := range items {
			out[m.Fingerprint] = m.Status
		}
		return out
	}
	now := time.Now().UTC()
	var silence struct{ SilenceID string }
	require.NoError(t, json.Unmarshal(request("POST", "silences", map[string]any{
		"matchers": []map[string]any{{"name": "role", "value": "silent", "isRegex": false, "isEqual": true}},
		"startsAt": now.Add(-time.Minute), "endsAt": now.Add(time.Hour), "createdBy": "test", "comment": "routing proof",
	}), &silence))
	require.NotEmpty(t, silence.SilenceID)
	// Use identical original timestamps for ordinary and released inputs.
	start := time.Now().UTC().Truncate(time.Millisecond)
	sample := func(cluster, role string) model.Alert {
		return model.Alert{Labels: model.LabelSet{"alertname": "cpu", "type": "vmalert", "alertgroup": "infra", "cluster": model.LabelValue(cluster), "role": model.LabelValue(role), "instance": model.LabelValue(role), "severity": "warning"}, StartsAt: start, EndsAt: start.Add(5 * time.Minute)}
	}
	fp := func(a model.Alert) string { return a.Fingerprint().String() }
	post := func(a model.Alert) {
		t.Helper()
		require.Equal(t, 200, qualificationPost(h.Intake, opts.Qualification.Token, a))
	}
	public := func(alerts ...model.Alert) { t.Helper(); request("POST", "alerts", alerts) }
	held := []model.Alert{sample("held", "parent"), sample("held", "silent"), sample("inhibit", "source"), sample("join", "member"), sample("reverse", "target")}
	for _, a := range held {
		post(a)
	}
	readyAfter := time.Now().Add(3100 * time.Millisecond)
	short := sample("short", "pulse")
	post(short)
	private := httptest.NewTLSServer(h.Scoped)
	t.Cleanup(private.Close)
	page := func() string {
		return qualificationPage(t, private.Client(), private.URL, opts.Qualification.ReadKey, 200)
	}
	require.Contains(t, page(), `"pulse"`)
	short.EndsAt = time.Now().UTC()
	post(short)
	require.NotContains(t, page(), `"pulse"`)
	_, err = provider.Get(short.Fingerprint())
	require.Error(t, err)
	target, seed := sample("inhibit", "target"), sample("join", "seed")
	ordinarySource := sample("control-inhibit", "source")
	reverseSource := sample("reverse", "source")
	public(target, seed, ordinarySource, reverseSource)
	find := func(cluster, role, state string) []packet {
		var matches []packet
		for _, p := range snapshot() {
			if p.GroupLabels["cluster"] == cluster {
				for _, a := range p.Alerts {
					if a.Labels["role"] == role && a.Status == state {
						matches = append(matches, p)
					}
				}
			}
		}
		return matches
	}
	require.Eventually(t, func() bool {
		return len(find("inhibit", "target", "firing")) == 1 && len(find("join", "seed", "firing")) == 1
	}, 5*time.Second, 20*time.Millisecond)
	time.Sleep(max(0, time.Until(readyAfter)))
	before := statuses()
	for _, a := range append(held, short) {
		require.NotContains(t, before, fp(a))
	}
	require.Contains(t, before, fp(target))
	require.Empty(t, before[fp(target)].InhibitedBy)
	for _, p := range snapshot() {
		for _, a := range p.Alerts {
			require.Contains(t, []string{fp(seed), fp(target), fp(ordinarySource), fp(reverseSource)}, a.Fingerprint)
		}
	}
	ordinary := sample("ordinary", "parent")
	muted := sample("ordinary", "silent")
	controlTarget := sample("control-inhibit", "target")
	admitted := map[string]time.Time{}
	release := time.Now()
	for _, a := range held {
		admitted[fp(a)] = time.Now()
		a.EndsAt = a.EndsAt.Add(time.Minute)
		post(a)
	}
	admitted[fp(ordinary)] = time.Now()
	admitted[fp(muted)] = admitted[fp(ordinary)]
	public(ordinary, muted, controlTarget)
	require.Eventually(t, func() bool {
		return len(find("held", "parent", "firing")) > 0 && len(find("ordinary", "parent", "firing")) > 0 && len(find("join", "member", "firing")) > 0
	}, 4*time.Second, 20*time.Millisecond)
	for _, cluster := range []string{"held", "ordinary"} {
		packets := find(cluster, "parent", "firing")
		require.Len(t, packets, 1)
		require.True(t, packets[0].Alerts[0].StartsAt.Equal(start))
		require.False(t, packets[0].at.Before(release))
		require.Less(t, packets[0].at.Sub(release), 2*time.Second)
	}
	joined := find("join", "member", "firing")[0]
	require.Len(t, joined.Alerts, 2)
	require.ElementsMatch(t, []string{fp(seed), fp(held[3])}, []string{joined.Alerts[0].Fingerprint, joined.Alerts[1].Fingerprint})
	require.Equal(t, find("join", "seed", "firing")[0].GroupKey, joined.GroupKey)
	// Poll in the test goroutine because HTTP failures use require.FailNow.
	waitStatus := func(check func(map[string]status) bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for !check(statuses()) {
			if time.Now().After(deadline) {
				t.Fatal("status did not converge")
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	waitStatus(func(s map[string]status) bool {
		return len(s[fp(target)].InhibitedBy) > 0 && len(s[fp(controlTarget)].InhibitedBy) > 0 && len(s[fp(held[4])].InhibitedBy) > 0
	})
	after := statuses()
	require.Equal(t, []string{fp(reverseSource)}, after[fp(held[4])].InhibitedBy)
	require.Equal(t, []string{fp(held[2])}, after[fp(target)].InhibitedBy)
	require.Equal(t, []string{fp(ordinarySource)}, after[fp(controlTarget)].InhibitedBy)
	for _, a := range []model.Alert{muted, held[1]} {
		require.Equal(t, []string{silence.SilenceID}, after[fp(a)].SilencedBy)
	}
	// Challenge suppression with a new target after both sources are active.
	late := sample("inhibit", "target")
	late.Labels["instance"] = "late"
	public(late)
	waitStatus(func(s map[string]status) bool { return len(s[fp(late)].InhibitedBy) == 1 })
	clearAt := map[string]time.Time{}
	for _, a := range []model.Alert{held[0], ordinary} {
		clearAt[fp(a)] = time.Now()
		a.EndsAt = time.Now().UTC()
		if a.Labels["cluster"] == "held" {
			post(a)
		} else {
			public(a)
		}
	}
	require.Eventually(t, func() bool {
		return len(find("held", "parent", "resolved")) > 0 && len(find("ordinary", "parent", "resolved")) > 0
	}, 4*time.Second, 20*time.Millisecond)
	time.Sleep(700 * time.Millisecond)
	for _, cluster := range []string{"held", "ordinary"} {
		for _, state := range []string{"firing", "resolved"} {
			packets := find(cluster, "parent", state)
			require.Len(t, packets, 1)
			require.Len(t, packets[0].Alerts, 1)
			require.Equal(t, state, packets[0].Status)
			require.True(t, packets[0].Alerts[0].StartsAt.Equal(start))
			t.Logf("qualification-webhook %s", packets[0].raw)
		}
	}
	for _, p := range snapshot() {
		for _, a := range p.Alerts {
			require.NotContains(t, []string{fp(short), fp(muted), fp(held[1]), fp(late), fp(controlTarget), fp(held[4])}, a.Fingerprint)
		}
	}
	require.Len(t, find("inhibit", "target", "firing"), 1)
	reverseSource.EndsAt = time.Now().UTC()
	reverseClear := time.Now()
	public(reverseSource)
	require.Eventually(t, func() bool { return len(find("reverse", "target", "firing")) == 1 }, 4*time.Second, 20*time.Millisecond)
	current := statuses()
	require.Contains(t, current, fp(held[4]))
	require.Empty(t, current[fp(held[4])].InhibitedBy)
	silenceDelete := time.Now()
	request("DELETE", "silence/"+silence.SilenceID, nil)
	require.Eventually(t, func() bool {
		return len(find("held", "silent", "firing")) == 1 && len(find("ordinary", "silent", "firing")) == 1
	}, 4*time.Second, 20*time.Millisecond)
	current = statuses()
	for _, a := range []model.Alert{muted, held[1]} {
		require.Contains(t, current, fp(a))
		require.Empty(t, current[fp(a)].SilencedBy)
	}

	// Continue checking the entire capture after both suppression transitions.
	time.Sleep(650 * time.Millisecond)
	clearAt[fp(reverseSource)] = reverseClear
	want := map[string]int{}
	for _, a := range []model.Alert{seed, seed, target, ordinarySource, reverseSource, ordinary, muted} {
		want[fp(a)+"/firing"]++
	}
	for _, a := range held {
		want[fp(a)+"/firing"]++
	}
	for id := range clearAt {
		want[id+"/resolved"]++
	}
	got := map[string]int{}
	for _, p := range snapshot() {
		for _, a := range p.Alerts {
			got[a.Fingerprint+"/"+a.Status]++
			require.True(t, a.StartsAt.Equal(start), "changed source time for %s", a.Fingerprint)
			if earliest, ok := admitted[a.Fingerprint]; ok {
				require.False(t, p.at.Before(earliest), "early delivery for %s", a.Fingerprint)
			}
			if a.Status == "resolved" {
				require.Contains(t, clearAt, a.Fingerprint)
				require.False(t, p.at.Before(clearAt[a.Fingerprint]))
			}
			switch a.Fingerprint {
			case fp(held[4]):
				require.False(t, p.at.Before(reverseClear))
			case fp(held[1]), fp(muted):
				require.False(t, p.at.Before(silenceDelete))
			}
		}
	}
	require.Equal(t, want, got)
}
