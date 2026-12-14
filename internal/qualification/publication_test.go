// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/prometheus/alertmanager/config"
)

func scopeSelection() Selection {
	return Selection{[]string{"webhook", "snmp", "smtp"}, []string{"vmalert"}, []config.PersistenceRule{{
		ID: "1777bf37-9333-4d2b-96fc-731c346470b5", Name: "cpu", DurationSeconds: 60,
		Matchers: []config.ManagedInhibitionMatcher{{Label: "alertname", Operator: "=", Value: "cpu"}},
	}}}
}

func attachTest(t *testing.T, s *Store, expected Receipt, ceiling string) *ManagedReceiver {
	t.Helper()
	r, err := Attach(s, expected, ceiling, strings.Repeat("x", 32), func(context.Context, model.Alert) error { return nil }, rejectRenewal)
	require.NoError(t, err)
	return r
}

func TestPublicationRestartAndMask(t *testing.T) {
	t.Parallel()
	s, _, now := fixture(t)
	_, err := s.InspectPublication()
	require.Error(t, err)
	b := Binding{"site", "vm", "infra"}
	zero, err := s.InitializePublication(b)
	require.NoError(t, err)
	require.Equal(t, "337da9d3805093dccf1534ae8d444642b008e1ded15ea618e6549b8e6cba8254", zero.Digest)
	_, err = s.InitializePublication(b)
	require.Error(t, err)
	s = restart(t, s, now)
	r := attachTest(t, s, zero, "true")
	_, err = Attach(s, zero, "true", strings.Repeat("x", 32), r.receiver.submit, rejectRenewal)
	require.ErrorIs(t, err, ErrConflict)
	id := uuid.NewString()
	sel := scopeSelection()
	first, err := r.Apply(0, id, sel)
	require.NoError(t, err)
	prior := r.receiver.policy.Load()
	sel.Rules[0].Matchers[0].Value = "disk"
	_, err = r.Apply(0, id, sel)
	require.ErrorIs(t, err, ErrConflict)
	labels := model.LabelSet{"alertname": "cpu", "type": "vmalert"}
	require.Equal(t, 60, prior.rules.Select(Source{"vmalert", true}, labels).Seconds)
	same, err := r.Apply(0, id, scopeSelection())
	require.NoError(t, err)
	require.Equal(t, first, same)
	require.Same(t, prior, r.receiver.policy.Load())
	s = restart(t, s, now)
	observed, err := s.InspectPublication()
	require.NoError(t, err)
	require.Equal(t, first, observed)
	wrong := first
	wrong.Group = "other"
	for _, want := range []Receipt{zero, wrong} {
		_, err = Attach(s, want, "true", strings.Repeat("x", 32), r.receiver.submit, rejectRenewal)
		require.ErrorIs(t, err, ErrConflict)
	}
	r = attachTest(t, s, first, "TRUE")
	require.False(t, r.receiver.policy.Load().enabled)
	same, err = r.Apply(0, id, scopeSelection())
	require.NoError(t, err)
	require.Equal(t, first, same)
	_, err = r.Apply(1, uuid.NewString(), scopeSelection())
	require.ErrorIs(t, err, ErrDenied)
	_, err = r.Apply(1, uuid.NewString(), Selection{[]string{}, []string{}, []config.PersistenceRule{}})
	require.NoError(t, err)
}

func TestPublicationRaceAndFence(t *testing.T) {
	t.Parallel()
	s, _, _ := fixture(t)
	zero, err := s.InitializePublication(Binding{"s", "p", "g"})
	require.NoError(t, err)
	r := attachTest(t, s, zero, "true")
	var wg sync.WaitGroup
	outcomes := make(chan error, 16)
	for range 16 {
		wg.Go(func() {
			_, err := r.Apply(0, uuid.NewString(), scopeSelection())
			outcomes <- err
			_, _, _ = r.Status()
		})
	}
	wg.Wait()
	close(outcomes)
	won := 0
	for err := range outcomes {
		if err == nil {
			won++
		} else {
			require.ErrorIs(t, err, ErrConflict)
		}
	}
	require.Equal(t, 1, won)
	require.NoError(t, s.Close())
	_, err = r.Apply(1, uuid.NewString(), scopeSelection())
	require.Error(t, err)
	_, _, err = r.Status()
	require.ErrorIs(t, err, ErrConflict)
	require.ErrorIs(t, r.receiver.receive(context.Background(), sample{}, time.Now()), ErrConflict)
	now := time.Now().UTC().Truncate(time.Second)
	a := model.Alert{Labels: model.LabelSet{"type": "vmalert", "alertgroup": "g", "alertname": "cpu"}, StartsAt: now, EndsAt: now.Add(5 * time.Minute)}
	raw, err := json.Marshal([]model.Alert{a})
	require.NoError(t, err)
	batch, err := r.receiver.decode(bytes.NewReader(raw), now)
	require.NoError(t, err)
	for _, start := range []time.Time{now, now.Add(time.Second)} {
		r.receiver.ordinary[batch[0].key] = ordinaryStart{start, true}
		req := httptest.NewRequest("POST", "https://receiver/api/v2/alerts", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+strings.Repeat("x", 32))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		require.Equal(t, 503, w.Code)
	}
}

func TestPublicationInvalid(t *testing.T) {
	t.Parallel()
	s, _, _ := fixture(t)
	zero, err := s.InitializePublication(Binding{"s", "p", "g"})
	require.NoError(t, err)
	r := attachTest(t, s, zero, "true")
	for _, mutate := range []func(*Selection){
		func(x *Selection) { x.Excluded = nil },
		func(x *Selection) { x.Rules[0].Matchers[0].Value = "bad\xff" },
		func(x *Selection) { x.Rules[0].Matchers[0].Label = "bad\xff" },
		func(x *Selection) { x.Included = []string{"smtp"} },
		func(x *Selection) { x.Rules[0].Actions = []string{} },
		func(x *Selection) { x.Rules[0].Name = "\xff" },
		func(x *Selection) { x.Rules[0].Matchers[0].Value = strings.Repeat("x", 1025) },
	} {
		sel := scopeSelection()
		mutate(&sel)
		_, err = r.Apply(0, uuid.NewString(), sel)
		require.Error(t, err)
	}
	stored, err := s.InspectPublication()
	require.NoError(t, err)
	require.Equal(t, zero, stored)
	for _, bad := range [][]byte{{1}, make([]byte, maxContent+32769)} {
		require.NoError(t, s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(publicationBucket).Put(latest, bad) }))
		_, err = s.InspectPublication()
		require.Error(t, err)
	}
}

func TestPublicationRejectsChangedDiskState(t *testing.T) {
	t.Parallel()
	s, _, _ := fixture(t)
	zero, err := s.InitializePublication(Binding{"s", "p", "g"})
	require.NoError(t, err)
	r := attachTest(t, s, zero, "true")
	sel := scopeSelection()
	// Raw aggregate limit, independent of the length of any one field.
	rule := sel.Rules[0]
	rule.Matchers = nil
	for range 20 {
		rule.Matchers = append(rule.Matchers, config.ManagedInhibitionMatcher{Label: "alertname", Operator: "=", Value: strings.Repeat("x", 1024)})
	}
	for range 55 {
		rule.ID = uuid.NewString()
		sel.Rules = append(sel.Rules, rule)
	}
	_, err = r.Apply(0, uuid.NewString(), sel)
	require.ErrorIs(t, err, ErrCapacity)
	// A valid checksum cannot authorize a noncanonical stored exclusion order.
	_, rec, err := prepare(zero.Binding, 1, uuid.NewString(), scopeSelection())
	require.NoError(t, err)
	rec.Excluded[0], rec.Excluded[1] = rec.Excluded[1], rec.Excluded[0]
	require.NoError(t, s.db.Update(func(tx *bolt.Tx) error { return put(tx.Bucket(publicationBucket), latest, rec) }))
	_, err = s.InspectPublication()
	require.ErrorIs(t, err, ErrInvalid)
	// The transaction must fail on a changed predecessor, even with a writable database.
	_, err = r.Apply(0, uuid.NewString(), scopeSelection())
	require.ErrorIs(t, err, ErrConflict)
	_, _, err = r.Status()
	require.ErrorIs(t, err, ErrConflict)
}
