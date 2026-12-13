// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package v2

import (
	"errors"
	"slices"
	"time"

	"github.com/prometheus/alertmanager/config"
)

type persistenceExample struct {
	Fingerprint string    `json:"fingerprint"`
	StartsAt    time.Time `json:"starts_at"`
}

type previewEffect struct {
	Action         string   `json:"action"`
	Duration       int      `json:"duration_seconds"`
	Critical       int      `json:"critical_duration_seconds"`
	RuleIDs        []string `json:"rule_ids"`
	RequiresTicket bool     `json:"requires_ticket"`
}

// Only privileged control-plane validation may inspect the complete population.
// Effects describe maximum observed overlap, never a change to a pinned episode.
func (api *API) persistencePreview(set *config.PersistenceSet, previewID string, example *persistenceExample) (any, error) {
	idx := slices.IndexFunc(set.Rules, func(r config.PersistenceRule) bool { return r.ID == previewID })
	if idx < 0 {
		return nil, errors.New("unknown preview rule")
	}
	candidate := set.Rules[idx]
	effects := make([]previewEffect, len(candidate.Actions))
	ticketBound := slices.Contains(candidate.Actions, "ticket")
	seen := map[string]bool{}
	overlaps := []string{}
	add := func(r config.PersistenceRule) {
		if seen[r.ID] {
			return
		}
		seen[r.ID] = true
		ticketBound = ticketBound || slices.Contains(r.Actions, "ticket")
		for i, action := range candidate.Actions {
			if !slices.Contains(r.Actions, action) {
				continue
			}
			e := &effects[i]
			e.Action = action
			e.RuleIDs = append(e.RuleIDs, r.ID)
			e.Duration = max(e.Duration, r.DurationSeconds)
			if r.CriticalConfirmed {
				e.Critical = max(e.Critical, r.DurationSeconds)
			}
		}
		if r.ID != candidate.ID {
			overlaps = append(overlaps, r.ID)
		}
	}
	add(candidate)
	now := time.Now()
	iter := api.alerts.GetPending()
	defer iter.Close()
	count := 0
	samples := []map[string]string{}
	var active map[string]any
	if example != nil {
		active = map[string]any{"resolved": nil, "admitted_at": nil, "missing_labels": []string{}, "actions_taken": nil}
		if p := api.persistence; p != nil {
			p.mu.RLock()
			for _, e := range p.records {
				if e.Fingerprint == example.Fingerprint && e.StartsAt.Equal(example.StartsAt) && e.Resolved {
					active["resolved"] = true
					break
				}
			}
			p.mu.RUnlock()
		}
	}
	for item := range iter.Next() {
		a := api.actionView(item.Data)
		if a == nil || (!a.EndsAt.IsZero() && !a.EndsAt.After(now)) {
			continue
		}
		if example != nil && a.ProviderSource().Fingerprint().String() == example.Fingerprint && a.StartsAt.Equal(example.StartsAt) {
			active["resolved"] = false
			pending, unknown := api.persistenceControls(a, now)
			if !unknown && len(pending) > 0 {
				active = map[string]any{"resolved": false, "admitted_at": pending[0].AdmittedAt, "actions_taken": nil, "missing_labels": []string{}}
			}
		}
		if !candidate.Applies(a.Labels, false) {
			continue
		}
		count++
		if len(samples) < 5 {
			samples = append(samples, map[string]string{"alertname": string(a.Labels["alertname"])})
		}
		for _, r := range set.Match(a.Labels) {
			add(r)
		}
	}
	if err := iter.Err(); err != nil {
		return nil, err
	}
	slices.Sort(overlaps)
	for i := range effects {
		effects[i].RequiresTicket = effects[i].Action == "callout" && ticketBound
		slices.Sort(effects[i].RuleIDs)
	}
	return map[string]any{"valid": true, "match_count": count, "samples": samples, "overlap_ids": overlaps, "effects": effects, "example": active}, nil
}
