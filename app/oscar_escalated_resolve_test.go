// Copyright The Prometheus Authors
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/alert"
	v2 "github.com/prometheus/alertmanager/api/v2"
)

// OSC-1403: OSCAR clears the floor on resolve and keeps the severity revision.
func TestOscarEscalatedEpisodeResolves(t *testing.T) {
	for name, floor := range map[string]string{"not escalated": "", "escalated": "critical"} {
		t.Run(name, func(t *testing.T) {
			r := newTestReloader(t)
			t.Cleanup(func() { _ = r.stop() })
			now := time.Now()
			s := alert.New(model.Alert{Labels: model.LabelSet{"severity": "major"}, StartsAt: now.Add(-time.Minute), EndsAt: now.Add(-time.Second)}, now, false)
			firing := restoredFixture(t, s)
			firing.Floor = floor
			terminal := firing
			terminal.State, terminal.Floor = "resolved", ""
			terminal.LifecycleSeq++
			j := &recoveryFixture{classify: func(context.Context, uint64, *alert.Alert) (*v2.EpisodeProjection, error) { return nil, nil }}
			j.epoch.Store(1)
			a := newNativeActions(nil, nil, r.logger)
			r.actions = a
			require.NoError(t, a.Bind(j))
			a.ObserveSource("", s, false, false)
			require.NoError(t, r.reload(mustConfig(t)))
			require.Eventually(t, func() bool { return a.ReadView(s) != nil }, time.Second, time.Millisecond)
			g := a.snapshot()
			a.mu.Lock()
			defer a.mu.Unlock()
			res := a.residents[residentKey("", s)]
			require.True(t, a.installMemberLocked(g, res, &firing, s))
			lowered := firing
			lowered.Floor = "warning"
			require.False(t, a.installMemberLocked(g, res, &lowered, s), "a firing floor change without a new revision must hold")
			require.True(t, a.installMemberLocked(g, res, &terminal, s), "the resolve was held")
		})
	}
}
