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

// Standalone passes start with the same empty schedule as a restarted worker.
func (s *Store) deliver(ctx context.Context, accept Accept) error {
	return s.deliverBatch(ctx, accept, make(retrySchedule))
}

func released(t *testing.T, s *Store, e Event, n time.Time) Release {
	t.Helper()
	a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Hour)}
	_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
	require.NoError(t, err)
	cmd := Release{Key: e.Key, Occurrence: uint64(n.UnixNano()), Revision: 5, Actor: "admin", Reason: "wrong rule", Request: "r1-" + e.Resource, Authorized: true}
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

func TestInspectionCannotStarveWorker(t *testing.T) {
	t.Parallel()
	s, e, now := fixture(t)
	s.limit = 32
	for i := range 32 {
		e.Resource = string(rune('A' + i))
		released(t, s, e, now)
	}
	blocked := map[string]bool{}
	require.ErrorIs(t, s.deliver(t.Context(), func(_ context.Context, g []Delivery) ([]string, error) {
		blocked[g[0].ID] = true
		return nil, ErrDelivery
	}), ErrDelivery)
	require.Len(t, blocked, 16)
	healthy := map[string]bool{}
	for range 3 {
		inspected, err := s.Outbox(16)
		require.NoError(t, err)
		require.Len(t, inspected, 16)
		err = s.deliver(t.Context(), func(_ context.Context, g []Delivery) ([]string, error) {
			id := g[0].ID
			if blocked[id] {
				return nil, ErrDelivery
			}
			require.False(t, healthy[id])
			healthy[id] = true
			return []string{id}, nil
		})
		if err != nil {
			require.ErrorIs(t, err, ErrDelivery)
		}
	}
	require.Len(t, healthy, 16)
	left, err := restart(t, s, now.Add(time.Minute)).Outbox(32)
	require.NoError(t, err)
	require.Len(t, left, 16)
	for _, d := range left {
		require.True(t, blocked[d.ID])
	}
}

func TestWorkerTimeoutPreservesOnlyFailedCommand(t *testing.T) {
	t.Parallel()
	s, e, now := fixture(t)
	released(t, s, e, now)
	e.Resource = "other"
	released(t, s, e, now)
	var failed, confirmed string
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	retries := make(retrySchedule)
	err := s.deliverBatch(ctx, func(attempt context.Context, g []Delivery) ([]string, error) {
		if failed == "" {
			failed = g[0].ID
			<-attempt.Done()
			require.ErrorIs(t, attempt.Err(), context.DeadlineExceeded)
			return []string{failed}, nil // A late success is still ambiguous.
		}
		require.NoError(t, attempt.Err())
		confirmed = g[0].ID
		return []string{confirmed}, nil
	}, retries)
	require.Contains(t, retries, failed)
	require.ErrorIs(t, err, ErrDelivery)
	require.NotEmpty(t, confirmed)
	require.NotEqual(t, confirmed, failed)
	db := restart(t, s, now.Add(time.Minute))
	left, err := db.Outbox(2)
	require.NoError(t, err)
	require.Len(t, left, 1)
	require.Equal(t, failed, left[0].ID)
	fresh := make(retrySchedule)
	require.ErrorIs(t, db.deliverBatch(t.Context(), func(context.Context, []Delivery) ([]string, error) {
		return nil, ErrDelivery
	}, fresh), ErrDelivery)
	require.Empty(t, fresh)
	require.NoError(t, db.deliverBatch(t.Context(), func(_ context.Context, g []Delivery) ([]string, error) {
		require.Equal(t, failed, g[0].ID)
		return []string{failed}, nil
	}, fresh))
	require.Empty(t, db.deliveries(t))
}

func TestRetrySchedule(t *testing.T) {
	t.Parallel()
	now := time.Now()
	r := make(retrySchedule)
	for i := range 129 {
		r.deferRetry(string(rune(i)), now.Add(time.Duration(i)))
	}
	require.Len(t, r, 128)
	require.NotContains(t, r, string(rune(0)))
	require.True(t, r.waiting(string(rune(1)), now.Add(5*time.Second)))
	require.False(t, r.waiting(string(rune(1)), now.Add(5*time.Second+1)))
}

func TestDeadlineAndTerminalBypass(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	released(t, s, e, n)
	first := s.deliveries(t)[0].ID
	r := make(retrySchedule)
	require.ErrorIs(t, s.deliverBatch(t.Context(), func(ctx context.Context, g []Delivery) ([]string, error) {
		g[0].ID = "mutated"
		return nil, errors.Join(ErrDelivery, context.DeadlineExceeded)
	}, r), ErrDelivery)
	require.Contains(t, r, first)
	require.NoError(t, s.deliverBatch(t.Context(), func(context.Context, []Delivery) ([]string, error) {
		t.Fatal("retried before deadline")
		return nil, nil
	}, r))
	require.Len(t, s.deliveries(t), 1)
	_, err := s.ObserveVMAlert(e.Key, vmSource, VMAlert{StartsAt: n, EndsAt: n.Add(time.Minute)}, policy(), n.Add(time.Minute))
	require.NoError(t, err)
	require.NoError(t, s.deliverBatch(t.Context(), func(_ context.Context, g []Delivery) ([]string, error) {
		require.Len(t, g, 2)
		require.Equal(t, first, g[0].ID)
		require.True(t, g[1].Clear)
		return []string{first, g[1].ID}, nil
	}, r))
	require.Empty(t, s.deliveries(t))
	require.Empty(t, r)
}

func TestRotationPastCoolingWindow(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	s.limit = 33
	for i := range 33 {
		e.Resource = string(rune('A' + i))
		released(t, s, e, n)
	}
	all, err := s.Outbox(64)
	require.NoError(t, err)
	require.Len(t, all, 33)
	r := make(retrySchedule)
	for _, d := range all[:32] {
		r.deferRetry(d.ID, time.Now())
	}
	var sent []string
	accept := func(_ context.Context, g []Delivery) ([]string, error) {
		sent = append(sent, g[0].ID)
		return []string{g[0].ID}, nil
	}
	require.NoError(t, s.deliverBatch(t.Context(), accept, r))
	require.Empty(t, sent)
	require.NoError(t, s.deliverBatch(t.Context(), accept, r))
	require.Equal(t, []string{all[32].ID}, sent)
	left, err := s.Outbox(64)
	require.NoError(t, err)
	require.Len(t, left, 32)
}

// Model a deadline whose cancellation callback has not been scheduled yet.
type elapsedParent struct {
	context.Context
	at time.Time
}

func (p elapsedParent) Deadline() (time.Time, bool) { return p.at, true }

func TestLateReceiptBeforeCancellation(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	released(t, s, e, n)
	id := s.deliveries(t)[0].ID
	retries := make(retrySchedule)
	parent := elapsedParent{t.Context(), time.Now().Add(-time.Millisecond)}
	err := s.deliverBatch(parent, func(ctx context.Context, g []Delivery) ([]string, error) {
		require.NoError(t, ctx.Err())
		return []string{g[0].ID}, nil
	}, retries)
	require.ErrorIs(t, err, ErrDelivery)
	require.Contains(t, retries, id)
	left := s.deliveries(t)
	require.Len(t, left, 1)
	require.Equal(t, id, left[0].ID)
}

func TestRetryAfterSpacing(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	released(t, s, e, n)
	id := s.deliveries(t)[0].ID
	retries := make(retrySchedule)
	require.ErrorIs(t, s.deliverBatch(t.Context(), func(context.Context, []Delivery) ([]string, error) {
		return nil, context.DeadlineExceeded
	}, retries), ErrDelivery)
	require.Contains(t, retries, id)
	// Move only the retry hint into the past. The queue retains the original ID.
	retries[id] = time.Now().Add(-time.Millisecond)
	require.NoError(t, s.deliverBatch(t.Context(), func(_ context.Context, g []Delivery) ([]string, error) {
		require.Equal(t, id, g[0].ID)
		return []string{id}, nil
	}, retries))
	require.Empty(t, retries)
	require.Empty(t, s.deliveries(t))
}
