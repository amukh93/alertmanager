// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package v2

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/prometheus/common/model"

	"github.com/prometheus/alertmanager/alert"
	q "github.com/prometheus/alertmanager/internal/qualification"
	"github.com/prometheus/alertmanager/provider"
	"github.com/prometheus/alertmanager/provider/mem"
)

type qualificationRead struct {
	store *q.Store
	scope string
}

// InstallQualificationRead is startup-only. The memory provider snapshots
// synchronously and never calls the wait store while holding its lock.
func (api *API) InstallQualificationRead(store *q.Store, scope string) error {
	if _, ok := api.alerts.(*mem.Alerts); !ok || store == nil || strings.TrimSpace(scope) == "" || api.qualificationRead != nil || api.persistence != nil {
		return q.ErrInvalid
	}
	api.qualificationRead = &qualificationRead{store, scope}
	return nil
}

type waitProjection struct {
	a       *alert.Alert
	pending persistenceAction
	unknown bool
}

func (api *API) capturePage(ctx context.Context, scope *pageScope, fold *oscarCaseFolder) (provider.AlertIterator, map[model.Fingerprint]waitProjection, time.Time, error) {
	if scope == nil || !scope.qualification {
		return api.alerts.GetPending(), nil, time.Now(), nil
	}
	read := api.qualificationRead
	var iter provider.AlertIterator
	var now time.Time
	rows, err := read.store.CaptureActive(ctx, read.scope, func() {
		iter = api.alerts.GetPending()
		now = time.Now()
	})
	if err != nil {
		return nil, nil, now, err
	}
	projected := make(map[model.Fingerprint]waitProjection, len(rows))
	for _, row := range rows {
		var data model.Alert
		if ctx.Err() != nil || json.Unmarshal(row.Payload, &data) != nil || alert.Validate(&data) != nil || !data.StartsAt.Equal(row.StartsAt) {
			iter.Close()
			return nil, nil, now, q.ErrInvalid
		}
		a := alert.New(data, now, false)
		a.EndTimeSource = alert.EndTimeSourceSender
		if !scope.matches(a, fold) {
			continue
		}
		if row.Deadline.IsZero() {
			iter.Close()
			return nil, nil, now, q.ErrInvalid
		}
		fp := a.Fingerprint()
		if prior, exists := projected[fp]; exists {
			if !a.Labels.Equal(prior.a.Labels) {
				iter.Close()
				return nil, nil, now, q.ErrConflict
			}
			// Stable index order breaks exact ties between replicas. A later
			// deadline reports the longest outstanding wait for this start.
			if a.StartsAt.Before(prior.a.StartsAt) || a.StartsAt.Equal(prior.a.StartsAt) && !row.Deadline.After(prior.pending.EligibleAt) {
				continue
			}
		}
		projected[fp] = waitProjection{a: a, unknown: row.State == q.Unverified, pending: persistenceAction{
			Episode: row.Episode(), Action: string(row.State), Revision: row.Policy.Revision, RuleIDs: []string{row.Policy.Rule}, AdmittedAt: row.FirstSeen.UTC(), EligibleAt: row.Deadline.UTC(),
		}}
	}
	return iter, projected, now, nil
}
