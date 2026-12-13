// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

func released(t *testing.T, s *Store, e Event, n time.Time) Release {
	t.Helper()
	a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Hour)}
	_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
	require.NoError(t, err)
	cmd := Release{Key: e.Key, Occurrence: uint64(n.UnixNano()), Revision: 5, Actor: "admin", Reason: "wrong rule", Request: "r1", Authorized: true}
	require.NoError(t, s.Release(cmd, n))
	return cmd
}

func TestWorkerGroup(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	cmd := released(t, s, e, n)
	first := s.deliveries(t)[0]
	require.Equal(t, &cmd, first.Audit)
	err := s.deliver(t.Context(), func(ctx context.Context, group []Delivery) ([]string, error) {
		require.Equal(t, first.ID, group[0].ID)
		_, err := s.ObserveVMAlert(e.Key, vmSource, VMAlert{StartsAt: n, EndsAt: n.Add(time.Minute)}, policy(), n.Add(time.Minute))
		require.NoError(t, err)
		return []string{first.ID}, errors.New("lost receipt")
	})
	require.ErrorIs(t, err, ErrDelivery)
	db := restart(t, s, n.Add(2*time.Minute))
	pair := db.deliveries(t)
	require.Len(t, pair, 2)
	require.Equal(t, first.ID, pair[0].ID)
	require.True(t, pair[1].Clear)
	for _, receipt := range [][]string{nil, {first.ID}, {pair[1].ID, first.ID}} {
		err = db.deliver(t.Context(), func(_ context.Context, group []Delivery) ([]string, error) {
			require.Equal(t, pair, group)
			return receipt, nil
		})
		require.ErrorIs(t, err, ErrDelivery)
		require.Equal(t, pair, db.deliveries(t))
	}
	err = db.deliver(t.Context(), func(_ context.Context, group []Delivery) ([]string, error) {
		require.Equal(t, pair, group)
		return []string{group[0].ID, group[1].ID}, nil
	})
	require.NoError(t, err)
	require.Empty(t, db.deliveries(t))
}

func TestWorkerIsolation(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	released(t, s, e, n)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{}, 1)
	done := make(chan error, 1)
	stalled := func(ctx context.Context, _ []Delivery) ([]string, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	go func() { done <- s.Run(ctx, stalled, nil) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("consumer never started")
	}
	require.ErrorIs(t, s.Run(ctx, stalled, nil), ErrConflict)
	e.Resource = "late"
	old := time.Now().Add(-20 * time.Minute)
	_, err := s.ObserveVMAlert(e.Key, vmSource, VMAlert{StartsAt: old, EndsAt: old.Add(time.Hour)}, policy(), old)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		rows, err := s.Active(e.Scope)
		return err == nil && len(rows) == 1 && rows[0].State == Qualified
	}, 4*time.Second, 20*time.Millisecond)
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not join")
	}
	require.Len(t, s.deliveries(t), 1)
}

func TestWorkerRestartRate(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	released(t, s, e, n)
	for range 2 {
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		err := s.Run(ctx, func(context.Context, []Delivery) ([]string, error) {
			t.Error("early delivery")
			return nil, ErrDelivery
		}, nil)
		cancel()
		require.ErrorIs(t, err, context.DeadlineExceeded)
	}
	require.Len(t, s.deliveries(t), 1)
}

func TestDamagedTimerBacklog(t *testing.T) {
	t.Parallel()
	s, _, _ := fixture(t)
	require.NoError(t, s.db.Update(func(tx *bolt.Tx) error {
		for i := range 129 {
			if err := tx.Bucket(due).Put([]byte{1, byte(i)}, []byte{1}); err != nil {
				return err
			}
		}
		return nil
	}))
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	diagnostics := make(chan error, 1)
	done := make(chan error, 1)
	go func() {
		done <- s.Run(ctx, func(context.Context, []Delivery) ([]string, error) { return nil, nil }, diagnostics)
	}()
	select {
	case err := <-diagnostics:
		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
		require.ErrorIs(t, err, ErrMoreDue)
		require.ErrorIs(t, err, ErrTimer)
		require.NotErrorIs(t, err, ErrInvalid)
	case <-ctx.Done():
		t.Fatal("missing timer diagnostic")
	}
}

func TestWorkerProgressPastRefusals(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	s.limit = 32
	for i := range 20 {
		e.Resource = string(rune('a' + i))
		a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Hour)}
		_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
		require.NoError(t, err)
		a.EndsAt = a.EndsAt.Add(time.Minute)
		_, err = s.ObserveVMAlert(e.Key, vmSource, a, policy(), n.Add(16*time.Minute))
		require.NoError(t, err)
	}
	refused := map[string]bool{}
	require.ErrorIs(t, s.deliver(t.Context(), func(ctx context.Context, group []Delivery) ([]string, error) {
		refused[group[0].ID] = true
		return nil, ErrDelivery
	}), ErrDelivery)
	require.Len(t, refused, 16)
	var successes int
	require.ErrorIs(t, s.deliver(t.Context(), func(ctx context.Context, group []Delivery) ([]string, error) {
		if refused[group[0].ID] {
			return nil, ErrDelivery
		}
		successes++
		return []string{group[0].ID}, nil
	}), ErrDelivery)
	require.Equal(t, 4, successes)
}
