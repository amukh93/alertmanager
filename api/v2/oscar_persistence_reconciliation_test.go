// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package v2

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/model"
	"github.com/prometheus/common/promslog"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/config"
	"github.com/prometheus/alertmanager/eventrecorder"
	"github.com/prometheus/alertmanager/provider"
	"github.com/prometheus/alertmanager/provider/mem"
)

func TestPersistenceAuthenticatedSnapshotWinsAC4(t *testing.T) {
	t.Parallel()
	for _, rollback := range []bool{false, true} {
		t.Run(fmt.Sprintf("clockRollback=%t", rollback), func(t *testing.T) {
			t.Parallel()
			api, a, now, _ := persistenceFixture(t)
			p := api.persistence
			c := persistenceCoordinator(t)
			matching := p.active
			p.verified = false
			p.active = &config.PersistenceSet{Rules: []config.PersistenceRule{}}
			require.NoError(t, p.active.Compile())
			require.NoError(t, p.publish(c, p.etag(), p.active))
			*now = now.Add(time.Hour)
			require.NoError(t, p.publish(c, p.etag(), matching))
			restarted := newPersistence(p.dir)
			require.NoError(t, restarted.load())
			restarted.now = p.now
			restarted.term = 2
			restarted.send = p.send
			if rollback {
				*now = now.Add(-30 * time.Minute)
			}
			admission := *now
			r, err := restarted.begin(t.Context(), a)
			require.NoError(t, err)
			require.NoError(t, r.Accept(a))
			require.NoError(t, r.Complete(a))
			unknown := restarted.records[identity(a)]
			require.True(t, unknown.Persistence.Unknown)
			*now = now.Add(time.Minute)
			require.NoError(t, restarted.publish(c, restarted.etag(), matching))
			if !rollback {
				for revision := int64(2); revision <= 8; revision++ {
					*now = now.Add(time.Minute)
					next := &config.PersistenceSet{Revision: revision, Rules: []config.PersistenceRule{}}
					require.NoError(t, next.Compile())
					require.NoError(t, restarted.publish(c, restarted.etag(), next))
				}
				// Simulate interruption after successor publication and before the
				// verification worker reaches this admission.
				restarted = newPersistence(p.dir)
				require.NoError(t, restarted.load())
				restarted.now = p.now
				restarted.term = 3
				restarted.send = p.send
				unknown.Term = 3
				require.NoError(t, (&API{persistence: restarted}).restorePersistence(t.Context(), unknown))
				require.NoError(t, restarted.publish(c, restarted.etag(), restarted.active))
			}
			restarted.verifyBindings(t.Context())
			d := restarted.records[identity(a)].Persistence
			require.False(t, d.Unknown)
			require.Equal(t, matching.Digest, d.Digest)
			require.Equal(t, admission, d.AdmittedAt)
			require.Len(t, d.Pending, 2)
		})
	}
}

func TestPersistenceCapacityCountsDistinctKeysAC4(t *testing.T) {
	t.Parallel()
	api, a, _, _ := persistenceFixture(t)
	p := api.persistence
	for i := range 32768 {
		key := fmt.Sprint(i)
		p.records[key] = persistenceEvent{}
		p.inflight[key] = true
	}
	r, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	require.NoError(t, r.Complete(nil))
}

// The real memory provider must settle member A before acquiring member B.
// Force publication to start while A is pending, invalidating its staged set.
func TestPersistenceBatchCutoverAC1(t *testing.T) {
	t.Parallel()
	api, a, now, _ := persistenceFixture(t)
	p := api.persistence
	target := p.active
	p.active = &config.PersistenceSet{Rules: []config.PersistenceRule{}}
	require.NoError(t, p.active.Compile())
	store, err := mem.NewAlerts(t.Context(), time.Hour, 0, nil, promslog.NewNopLogger(), eventrecorder.NopRecorder(), prometheus.NewRegistry(), nil)
	require.NoError(t, err)
	defer store.Close()
	store.EnableManaged()
	c := persistenceCoordinator(t)
	b := alert.New(model.Alert{Labels: model.LabelSet{"alertname": "CPU", "instance": "b"}, StartsAt: a.StartsAt, EndsAt: a.EndsAt}, *now, false)
	var order []string
	staged := make(chan struct{})
	published := make(chan error, 1)
	store.SetPersistence(func(ctx context.Context, member *alert.Alert) (provider.PersistenceReceipt, error) {
		key := identity(member)
		order = append(order, "begin "+key)
		if key == identity(b) {
			select {
			case err := <-published:
				if err != nil {
					return provider.PersistenceReceipt{}, err
				}
			case <-time.After(2 * time.Second):
				return provider.PersistenceReceipt{}, errors.New("publication did not finish between provider members")
			}
		}
		r, err := p.admit(ctx, member)
		if err != nil {
			return r, err
		}
		if key == identity(a) {
			go func() {
				old := p.etag()
				err := p.stagePublication(old, target, func(_ []byte, activate func(func() error) error) error {
					close(staged)
					return activate(func() error { return errors.New("stale snapshot was persisted") })
				})
				if errors.Is(err, errSnapshotChanged) {
					err = p.publish(c, old, target)
				}
				published <- err
			}()
			select {
			case <-staged:
			case <-time.After(2 * time.Second):
				_ = r.Complete(nil)
				return provider.PersistenceReceipt{}, errors.New("staging waited for A")
			}
		}
		accept, complete := r.Accept, r.Complete
		r.Accept = func(stored *alert.Alert) error {
			order = append(order, "accept "+key)
			if accept != nil {
				return accept(stored)
			}
			return nil
		}
		r.Complete = func(stored *alert.Alert) error {
			order = append(order, "complete "+identity(stored))
			return complete(stored)
		}
		return r, nil
	}, nil)
	require.NoError(t, store.Put(t.Context(), a, b))
	require.Equal(t, []string{"begin " + identity(a), "accept " + identity(a), "complete " + identity(a), "begin " + identity(b), "accept " + identity(b), "complete " + identity(b)}, order)
	require.Empty(t, p.records[identity(a)].ReceiptID)
	require.NotEmpty(t, p.records[identity(b)].ReceiptID)
	recovered := newPersistence(p.dir)
	require.NoError(t, recovered.load())
	require.Contains(t, recovered.records, identity(a))
}

func TestPersistencePreparingRefireSurvivesCutoverAC4(t *testing.T) {
	t.Parallel()
	api, a, now, _ := persistenceFixture(t)
	p := api.persistence
	p.verified = false
	c := persistenceCoordinator(t)
	admit := func() {
		r, err := p.begin(t.Context(), a)
		require.NoError(t, err)
		require.NoError(t, r.Accept(a))
		require.NoError(t, r.Complete(a))
	}
	admit()
	a.EndsAt = *now
	admit()
	previous := p.records[identity(a)]
	*now = now.Add(time.Minute)
	a.StartsAt = *now
	a.EndsAt = now.Add(time.Hour)
	refire, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	*now = now.Add(time.Minute)
	require.NoError(t, p.publish(c, p.etag(), p.active))
	next := &config.PersistenceSet{Revision: 2, Rules: []config.PersistenceRule{}}
	require.NoError(t, next.Compile())
	require.NoError(t, p.publish(c, p.etag(), next))
	require.NoError(t, refire.Accept(a))
	require.NoError(t, refire.Complete(a))
	pending := p.records[identity(a)]
	require.NotEqual(t, previous.Incarnation, pending.Incarnation)
	require.True(t, pending.Persistence.Unknown)
	replacement := newPersistence(p.dir)
	require.NoError(t, replacement.load())
	replacement.term = 2
	replacement.now = p.now
	replacement.send = p.send
	pending.Term = 2
	require.NoError(t, (&API{persistence: replacement}).restorePersistence(t.Context(), pending))
	require.NoError(t, replacement.publish(c, replacement.etag(), next))
	replacement.verifyBindings(t.Context())
	restored := replacement.records[identity(a)]
	require.False(t, restored.Persistence.Unknown)
	require.Equal(t, int64(1), restored.Persistence.Revision)
	require.Equal(t, a.StartsAt, restored.Persistence.AdmittedAt)
	require.Len(t, restored.Persistence.Pending, 2)
}

func TestPersistencePublicationRestagesOutsideGateAC1(t *testing.T) {
	t.Parallel()
	api, a, _, _ := persistenceFixture(t)
	p := api.persistence
	target := p.active
	p.active = &config.PersistenceSet{Rules: []config.PersistenceRule{}}
	require.NoError(t, p.active.Compile())
	r, err := p.begin(t.Context(), a)
	require.NoError(t, err)
	c := persistenceCoordinator(t)
	clock := p.now
	observations := make(chan bool, 16)
	p.now = func() time.Time {
		gated := !p.cutoverGate.TryRLock()
		if !gated {
			p.cutoverGate.RUnlock()
		}
		observations <- gated
		return clock()
	}
	done := make(chan error, 1)
	go func() { done <- p.publish(c, p.etag(), target) }()
	// Stage one while A is preparing and wait for activation to request its lock.
	require.Eventually(t, func() bool {
		if !p.cutoverGate.TryRLock() {
			return true
		}
		p.cutoverGate.RUnlock()
		return false
	}, 5*time.Second, time.Millisecond)
	require.NoError(t, r.Complete(a))
	require.NoError(t, <-done)
	close(observations)
	var seen []bool
	for gated := range observations {
		seen = append(seen, gated)
	}
	require.GreaterOrEqual(t, len(seen), 2)
	require.False(t, seen[0])
	require.False(t, seen[1], "the retry staged under the exclusive gate")
	recovered := newPersistence(p.dir)
	require.NoError(t, recovered.load())
	require.Contains(t, recovered.records, identity(a))
}

func TestPersistenceResolvedMissGCDoesNotInvalidateSnapshotAC1(t *testing.T) {
	t.Parallel()
	api, a, now, _ := persistenceFixture(t)
	p := api.persistence
	p.active = &config.PersistenceSet{Rules: []config.PersistenceRule{}}
	for range 2 {
		r, err := p.begin(t.Context(), a)
		require.NoError(t, err)
		require.NoError(t, r.Complete(a))
		a.EndsAt = *now
	}
	require.True(t, p.records[identity(a)].Resolved)
	version := p.version
	api.persistenceExpired(a)
	require.Empty(t, p.records)
	require.Equal(t, version, p.version)
}
