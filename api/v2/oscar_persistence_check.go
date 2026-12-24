// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package v2

import (
	"context"
	"strconv"
	"time"

	"github.com/prometheus/common/model"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/notify"
)

type persistenceCheck struct {
	Source      string    `json:"source"`
	Incarnation string    `json:"incarnation"`
	Fingerprint string    `json:"fingerprint"`
	StartsAt    time.Time `json:"starts_at"`
	Term        int64     `json:"term"`
	Generation  int64     `json:"generation"`
	Revision    int64     `json:"revision"`
	Digest      string    `json:"digest"`
}
type persistenceResult struct {
	Silenced    bool                `json:"silenced"`
	Inhibited   bool                `json:"inhibited"`
	Resolved    bool                `json:"resolved"`
	Persistence persistenceDecision `json:"persistence"`
	Eligible    []string            `json:"eligible_actions"`
	Elapsed     int64               `json:"elapsed_seconds"`
}

func (api *API) restrictions(ctx context.Context, a *alert.Alert) (bool, bool, error) {
	api.mtx.RLock()
	root, status, timing := api.route, api.setAlertStatus, api.timing
	api.mtx.RUnlock()
	if root == nil || status == nil {
		return false, false, errUnverified
	}
	current := predictAlertStatus(ctx, status, a)
	for _, route := range root.Match(a.Labels) {
		opts := route.RouteOpts
		if len(opts.ActiveTimeIntervals)+len(opts.MuteTimeIntervals) != 0 {
			if timing == nil || timing.Muter == nil {
				return false, false, errUnverified
			}
			inactive, muted, err := notify.MutedByTimeIntervals(timing.Muter, opts.ActiveTimeIntervals, opts.MuteTimeIntervals, time.Now())
			if err != nil || len(inactive)+len(muted) > 0 {
				return false, false, errUnverified
			}
		}
	}
	return len(current.SilencedBy) > 0, len(current.InhibitedBy) > 0, nil
}

func (api *API) checkPersistence(ctx context.Context, q persistenceCheck) (persistenceResult, error) {
	p := api.persistence
	result := persistenceResult{Eligible: []string{}}
	n, err := strconv.ParseUint(q.Fingerprint, 16, 64)
	if err != nil || q.Term <= 0 || q.Incarnation == "" {
		return result, errStale
	}
	a, err := p.current(model.Fingerprint(n))
	if err != nil || a == nil {
		return result, errUnverified
	}
	if !a.StartsAt.Equal(q.StartsAt) {
		return result, errStale
	}
	key := identity(a)
	p.mu.RLock()
	e, ok := p.records[key]
	valid := ok && !p.inflight[key] && p.term == q.Term && e.Term == q.Term && e.Generation == q.Generation && e.Source == q.Source && e.Incarnation == q.Incarnation && e.Fingerprint == q.Fingerprint && e.StartsAt.Equal(q.StartsAt) && e.Persistence.Revision == q.Revision && e.Persistence.Digest == q.Digest
	held := p.held(key, e)
	p.mu.RUnlock()
	if !valid {
		return result, errStale
	}
	if e.Operation != "commit" || e.Persistence.Unknown || held {
		return result, errUnverified
	}
	effective := api.actionView(a)
	if effective == nil {
		return result, errUnverified
	}
	result.Silenced, result.Inhibited, err = p.restrictions(ctx, effective)
	if err != nil {
		return result, errUnverified
	}
	if a != effective {
		silenced, inhibited, err := p.restrictions(ctx, a)
		if err != nil {
			return result, errUnverified
		}
		result.Silenced = result.Silenced || silenced
		result.Inhibited = result.Inhibited || inhibited
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.inflight[key] || p.held(key, e) || p.records[key].ReceiptID != e.ReceiptID || p.term != q.Term {
		return result, errStale
	}
	now := p.now()
	result.Resolved = e.Resolved || a.ResolvedAt(now)
	result.Persistence = e.Persistence
	result.Persistence.evaluate(effective.Labels)
	result.Elapsed = max(0, int64(now.Sub(e.Persistence.AdmittedAt)/time.Second))
	if !result.Resolved && !result.Silenced && !result.Inhibited {
		for _, x := range result.Persistence.Pending {
			if !now.Before(x.EligibleAt) {
				result.Eligible = append(result.Eligible, x.Action)
			}
		}
	}
	return result, nil
}
