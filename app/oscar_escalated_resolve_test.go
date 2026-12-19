// Copyright The Prometheus Authors
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/alert"
	v2 "github.com/prometheus/alertmanager/api/v2"
	"github.com/prometheus/alertmanager/config"
)

// escalatedJournal answers as OSCAR does after an escalation: the explicit contact covers the ordinary one.
type escalatedJournal struct{ terminalFixtureJournal }

func escalated(p v2.EpisodeProjection) bool { return p.State == "firing" && p.SeverityRevision > 0 }

func (*escalatedJournal) InspectContact(_ context.Context, _ *alert.Alert, p v2.EpisodeProjection, _ v2.DispatchTarget) (string, error) {
	if escalated(p) {
		return "covered", nil
	}
	return "due", nil // the fixture's own answer takes a confirmed firing contact for a completed resolve
}

func (j *escalatedJournal) ReserveOrdinary(ctx context.Context, id string, m *alert.Alert, p v2.EpisodeProjection, t v2.DispatchTarget) (v2.ActionResultV1, error) {
	if escalated(p) {
		return v2.ActionResultV1{}, errors.New("NATIVE_SUPPRESSED")
	}
	return j.terminalFixtureJournal.ReserveOrdinary(ctx, id, m, p, t)
}

type escalatedCohort struct{ escalatedJournal }

func (*escalatedCohort) CohortReady() bool                                        { return true }
func (*escalatedCohort) CohortSupported() bool                                    { return true }
func (*escalatedCohort) SettleCohort(context.Context, []v2.OrdinaryReceipt) error { return nil }

func (*escalatedCohort) InspectCohort(_ context.Context, members []v2.OrdinaryCandidate) []string {
	states := make([]string, len(members))
	for i, m := range members {
		states[i] = "due"
		if escalated(m.Projection) {
			states[i] = "covered"
		}
	}
	return states
}

func (*escalatedCohort) AdmitCohort(_ context.Context, members []v2.OrdinaryCandidate) []v2.OrdinaryAdmission {
	rows := make([]v2.OrdinaryAdmission, len(members))
	for i, m := range members {
		if escalated(m.Projection) {
			rows[i] = v2.OrdinaryAdmission{Covered: true, CoveredUntil: time.Now().Add(time.Hour)}
		} else {
			rows[i] = v2.OrdinaryAdmission{Entry: &fixturePermit{m.Member.ProviderSource()}, TargetKey: m.Projection.EpisodeRef.EpisodeID}
		}
	}
	return rows
}

// OSC-1403: an escalation moves an alert to the group of its new severity without an ordinary notification there.
// Its resolve must reach the receiver all the same, also when a sibling cleared first.
func TestOscarEscalatedAlertResolves(t *testing.T) {
	for name, tc := range map[string]struct {
		receiver string
		cohort   bool
		settle   time.Duration // between the escalation and the clears; the group interval is 300ms
	}{
		"single reservation": {"incidentio_configs:\n  - alert_source_token: test", false, time.Second},
		"cohort admission":   {"incidentio_configs:\n  - alert_source_token: test", true, time.Second},
		"prepared receiver":  {"webhook_configs:\n  - max_alerts: 0", true, time.Second},
		"cleared at once":    {"webhook_configs:\n  - max_alerts: 0", true, 0},
	} {
		t.Run(name, func(t *testing.T) {
			seen := make(chan string, 256)
			sink := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				var data struct {
					Alerts []struct {
						Status string
						Labels map[string]string
					}
				}
				if json.NewDecoder(r.Body).Decode(&data) != nil {
					return
				}
				for _, a := range data.Alerts {
					select {
					case seen <- a.Status + ":" + a.Labels["host"] + ":" + a.Labels["severity"]:
					default: // repeats beyond the buffer are not needed
					}
				}
			}))
			defer sink.Close()
			cfg, err := config.Load(fmt.Sprintf("route:\n  receiver: team\n  group_by: [alertname, severity]\n  group_wait: 100ms\n  group_interval: 300ms\n  repeat_interval: 1h\nreceivers:\n- name: team\n  %s\n    url: %s\n    send_resolved: true\n", tc.receiver, sink.URL))
			require.NoError(t, err)
			r := newTestReloader(t)
			t.Cleanup(func() { _ = r.stop() })
			a := newNativeActions(func(_, fp string, f func(*alert.Alert)) {
				x, err := model.ParseFingerprint(fp)
				require.NoError(t, err)
				s, _ := r.alerts.Get(x)
				f(s)
			}, nil, r.logger)
			a.version = 1
			r.actions = a
			c := &escalatedCohort{escalatedJournal{terminalFixtureJournal{state: "pending", projections: map[*alert.Alert]v2.EpisodeProjection{}}}}
			j := &c.terminalFixtureJournal
			if tc.cohort {
				require.NoError(t, a.Bind(c))
			} else {
				require.NoError(t, a.Bind(&c.escalatedJournal))
			}
			require.NoError(t, r.reload(cfg))
			wait := func(want ...string) {
				t.Helper()
				left := map[string]bool{}
				for _, w := range want {
					left[w] = true
				}
				for len(left) > 0 {
					select {
					case got := <-seen:
						delete(left, got)
					case <-time.After(5 * time.Second):
						t.Fatalf("not delivered: %v", left)
					}
				}
			}
			now := time.Now()
			put := func(host string, end time.Time) *alert.Alert {
				t.Helper()
				x := alert.New(model.Alert{Labels: model.LabelSet{"alertname": "Alarm", "host": model.LabelValue(host), "severity": "major"}, StartsAt: now, EndsAt: end}, time.Now(), false)
				require.NoError(t, r.alerts.Put(t.Context(), x))
				stored, err := r.alerts.Get(x.Fingerprint())
				require.NoError(t, err)
				return stored
			}
			set := func(s *alert.Alert, p v2.EpisodeProjection) {
				for old, q := range j.projections { // Claim finds the source by its episode: keep one per episode
					if q.EpisodeRef.EpisodeID == p.EpisodeRef.EpisodeID {
						delete(j.projections, old)
					}
				}
				j.projections[s] = p
			}
			project := func(s *alert.Alert, p v2.EpisodeProjection) {
				j.mu.Lock()
				defer j.mu.Unlock()
				set(s, p)
			}

			put("sibling", now.Add(time.Hour))
			raised, source := map[string]v2.EpisodeProjection{}, map[string]*alert.Alert{}
			for n, host := range []string{"A", "B"} {
				s := put(host, now.Add(time.Hour))
				p := transportProjection(t, s, fmt.Sprintf("33333333-3333-4333-8333-00000000000%d", n), "firing")
				project(s, p)
				p.Floor, p.SeverityRevision = "critical", 1
				raised[host], source[host] = p, s
			}
			wait("firing:sibling:major", "firing:A:major", "firing:B:major")
			for host, p := range raised {
				project(source[host], p)
				require.NoError(t, a.PublishSource(t.Context(), p, source[host]))
			}
			time.Sleep(tc.settle)
			put("sibling", time.Now())
			wait("resolved:sibling:major")

			j.mu.Lock()
			j.inspectSource = func(s *alert.Alert) error { // the clear is projected the moment it is inspected
				if p, ok := raised[string(s.Labels["host"])]; ok && s.Resolved() {
					p.State, p.LifecycleSeq = "resolved", p.LifecycleSeq+1
					set(s, p)
				}
				return nil
			}
			j.mu.Unlock()
			for host, p := range raised {
				s := put(host, time.Now())
				p.State, p.LifecycleSeq = "resolved", p.LifecycleSeq+1
				project(s, p)
				require.NoError(t, a.PublishSource(t.Context(), p, s))
			}
			wait("resolved:A:critical", "resolved:B:critical")
		})
	}
}
