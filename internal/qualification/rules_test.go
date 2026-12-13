// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"testing"

	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/config"
)

func TestWholeRules(t *testing.T) {
	t.Parallel()
	var rules Rules
	source := Source{"vmalert", true}
	labels := model.LabelSet{"type": "vmalert", "alertname": "cpu", "severity": "warning"}
	settings := TypeSettings{Included: []string{"vmalert"}, Excluded: []string{"snmp", "smtp", "webhook"}}
	first := config.PersistenceRule{ID: "1777bf37-9333-4d2b-96fc-731c346470b5", Name: "short", DurationSeconds: 60, Matchers: []config.ManagedInhibitionMatcher{{Label: "alertname", Operator: "=", Value: "cpu"}}}
	long := first
	long.DurationSeconds = 300
	long.ID = "2777bf37-9333-4d2b-96fc-731c346470b5"
	require.NoError(t, rules.Publish(1, settings, []config.PersistenceRule{first, long}))
	require.Zero(t, rules.Select(source, labels, false).Seconds)
	require.Equal(t, 300, rules.Select(source, labels, true).Seconds)
	labels["severity"] = "critical"
	require.Zero(t, rules.Select(source, labels, true).Seconds)
	first.Matchers = append(first.Matchers, config.ManagedInhibitionMatcher{Label: "severity", Operator: "=", Value: "critical"})
	first.CriticalConfirmed = true
	require.NoError(t, rules.Publish(2, settings, []config.PersistenceRule{first, long}))
	require.Equal(t, 60, rules.Select(source, labels, true).Seconds)
	require.Zero(t, rules.Select(Source{"webhook", true}, labels, true).Seconds)
	require.ErrorIs(t, rules.Publish(1, settings, []config.PersistenceRule{}), ErrConflict)
	long.Actions = []string{"ticket"}
	require.Error(t, rules.Publish(3, settings, []config.PersistenceRule{long}))
	require.Equal(t, int64(2), rules.Select(source, labels, true).Revision)
	require.NoError(t, rules.Publish(3, TypeSettings{}, []config.PersistenceRule{}))
	require.Zero(t, rules.Select(source, labels, true).Seconds)
}

func TestSourceAloneCannotSelectEveryAlert(t *testing.T) {
	t.Parallel()
	var rules Rules
	settings := TypeSettings{Included: []string{"vmalert"}}
	rule := config.PersistenceRule{ID: "1777bf37-9333-4d2b-96fc-731c346470b5", Name: "scope", DurationSeconds: 60, Matchers: []config.ManagedInhibitionMatcher{{Label: "type", Operator: "=", Value: "vmalert"}}}
	require.Error(t, rules.Publish(1, settings, []config.PersistenceRule{rule}))
	rule.Matchers = append(rule.Matchers, config.ManagedInhibitionMatcher{Label: "alertname", Operator: "=", Value: "cpu"})
	require.NoError(t, rules.Publish(1, settings, []config.PersistenceRule{rule}))
}
