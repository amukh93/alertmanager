// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

func restart(t *testing.T, s *Store, now time.Time) *Store {
	t.Helper()
	require.NoError(t, s.Close())
	r, err := openAt(s.path, false, s.limit, now)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, r.Close()) })
	return r
}

func TestRecoveryExpiry(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	r := restart(t, s, n.Add(17*time.Minute))
	require.NoError(t, r.Advance(n.Add(17*time.Minute)))
	e.Sequence++
	e.Payload = []byte("unconfirmed")
	_, err = r.Observe(e, policy(), n.Add(18*time.Minute))
	require.NoError(t, err)
	require.Equal(t, uint64(1), r.rows(t)[0].Sequence)
	require.NoError(t, r.Advance(e.ValidUntil))
	require.Equal(t, Unverified, r.rows(t)[0].State)
	e.Continuous = true
	e.Sequence++
	now := e.ValidUntil
	e.ValidUntil = now.Add(time.Minute)
	e.ConfirmedAt = now
	state, err := r.Observe(e, policy(), now)
	require.NoError(t, err)
	require.Equal(t, Qualified, state)
	require.Equal(t, n, r.deliveries(t)[0].FirstSeen)
}

func TestRotationAndClock(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	for _, k := range []string{"a", "b"} {
		e.Resource = k
		_, err := s.Observe(e, policy(), n)
		require.NoError(t, err)
	}
	require.NoError(t, s.Advance(n.Add(time.Hour)))
	for _, k := range []string{"a", "b"} {
		e.Resource = k
		confirm(t, s, e, n.Add(time.Hour))
	}
	first, err := s.Outbox(1)
	require.NoError(t, err)
	second, err := s.Outbox(1)
	require.NoError(t, err)
	require.NotEqual(t, first[0].ID, second[0].ID)
	require.NoError(t, s.Ack(first[0].ID))
	e = first[0].Event
	e.ConfirmedAt = time.Time{}
	e.Continuous = false
	e.Clear = true
	e.Sequence++
	_, err = s.Observe(e, policy(), n.Add(-time.Minute))
	require.NoError(t, err)
}

func TestBadTimerIsolation(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	require.NoError(t, s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(due).Put([]byte{0}, []byte{1}) }))
	require.ErrorIs(t, s.Advance(n.Add(time.Hour)), ErrInvalid)
	confirm(t, s, e, n.Add(time.Hour))
	require.Len(t, s.deliveries(t), 1)
}

func TestRecoveryClearOrder(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	r := restart(t, s, n.Add(17*time.Minute))
	e.Sequence++
	e.Clear = true
	e.Continuous = true
	e.ResolvedAt = n.Add(16 * time.Minute)
	_, err = r.Observe(e, policy(), n.Add(18*time.Minute))
	require.NoError(t, err)
	one, err := r.Outbox(1)
	require.NoError(t, err)
	require.Len(t, one, 2)
	require.False(t, one[0].Clear)
	require.Equal(t, policy().Revision, one[0].Revision)
	pair := r.deliveries(t)
	require.Len(t, pair, 2)
	require.True(t, pair[1].Clear)
	require.ErrorIs(t, r.Ack(pair[1].ID), ErrConflict)
	require.ErrorIs(t, r.Retire(e.Key, e.Occurrence), ErrConflict)
	for _, d := range pair {
		require.NoError(t, r.Ack(d.ID))
	}
	require.NoError(t, r.Retire(e.Key, e.Occurrence))
}

func TestGenerationAndCapacity(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	s.limit = 1
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	r := restart(t, s, n)
	old := e
	old.Sequence++
	old.Clear = true
	_, err = r.Observe(old, Policy{Owner: Pending}, n.Add(30*time.Second))
	require.NoError(t, err)
	e.Occurrence++
	state, err := r.Observe(e, policy(), n.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, Pending, state)
	require.Equal(t, n.Add(time.Minute), r.rows(t)[0].FirstSeen)
	previous := e
	e.Resource = "b"
	_, err = r.Observe(e, policy(), n.Add(time.Minute))
	require.ErrorIs(t, err, ErrCapacity)
	require.NoError(t, r.Advance(n.Add(17*time.Minute)))
	confirm(t, r, previous, n.Add(17*time.Minute))
	require.NoError(t, r.Ack(r.deliveries(t)[0].ID))
	_, err = r.Observe(e, policy(), n.Add(18*time.Minute))
	require.NoError(t, err)
	other, err := r.Active("other")
	require.NoError(t, err)
	require.Empty(t, other)
}
