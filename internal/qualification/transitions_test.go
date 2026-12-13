// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

func TestProofIndependentOfScheduler(t *testing.T) {
	t.Parallel()
	for _, tick := range []bool{true, false} {
		s, e, n := fixture(t)
		e.ValidUntil = n.Add(time.Minute)
		_, err := s.Observe(e, policy(), n)
		require.NoError(t, err)
		at := n.Add(16 * time.Minute)
		if tick {
			require.NoError(t, s.Advance(at))
		}
		e.ValidUntil = at.Add(time.Minute)
		e.Sequence++
		e.Continuous = true
		e.ConfirmedAt = at
		state, err := s.Observe(e, Policy{Owner: Pending}, at)
		require.NoError(t, err)
		require.Equal(t, Qualified, state)
		require.Equal(t, n, s.deliveries(t)[0].FirstSeen)
	}
}

func TestLateClearEvidence(t *testing.T) {
	t.Parallel()
	for _, minutes := range []int{14, 15, 16, 18} {
		s, e, n := fixture(t)
		_, err := s.Observe(e, policy(), n)
		require.NoError(t, err)
		e.Sequence++
		e.Clear = true
		e.Continuous = true
		e.ResolvedAt = n.Add(time.Duration(minutes) * time.Minute)
		_, err = s.Observe(e, Policy{Owner: Pending}, n.Add(17*time.Minute))
		if minutes > 17 {
			require.ErrorIs(t, err, ErrInvalid)
		} else {
			require.NoError(t, err)
		}
		if minutes == 16 {
			require.Len(t, s.deliveries(t), 2)
		} else {
			require.Empty(t, s.deliveries(t))
		}
	}
}

func TestAllRenewalsInMemory(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	r := restart(t, s, n.Add(time.Minute))
	verify := func(want State, at time.Time) {
		t.Helper()
		before := r.db.Stats().TxStats.Write
		for range 5 {
			e.Sequence++
			state, err := r.Observe(e, Policy{Owner: Pending}, at)
			require.NoError(t, err)
			require.Equal(t, want, state)
		}
		require.Equal(t, before, r.db.Stats().TxStats.Write)
	}
	verify(Verifying, n.Add(90*time.Second))
	e.Sequence++
	e.Continuous = true
	e.ConfirmedAt = n.Add(100 * time.Second)
	_, err = r.Observe(e, Policy{Owner: Pending}, e.ConfirmedAt)
	require.NoError(t, err)
	require.NoError(t, r.Advance(n.Add(16*time.Minute)))
	e = confirm(t, r, e, n.Add(16*time.Minute))
	verify(Qualified, n.Add(17*time.Minute))
	require.NoError(t, r.Ack(r.deliveries(t)[0].ID))
	verify(Accepted, n.Add(18*time.Minute))
}

func TestAmbiguousClear(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	r := restart(t, s, n.Add(16*time.Minute))
	e.Clear = true
	e.Sequence++
	state, err := r.Observe(e, Policy{Owner: Pending}, n.Add(17*time.Minute))
	require.NoError(t, err)
	require.Equal(t, Unverified, state)
	require.Empty(t, r.deliveries(t))
	require.NoError(t, r.Retire(e.Key, e.Occurrence))
	require.Empty(t, r.rows(t))
}

func TestReconcileBeforeRefire(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	require.NoError(t, s.Advance(n.Add(16*time.Minute)))
	e = confirm(t, s, e, n.Add(16*time.Minute))
	require.NoError(t, s.Ack(s.deliveries(t)[0].ID))
	next := e
	next.Occurrence++
	at := n.Add(20 * time.Minute)
	_, err = s.Observe(next, policy(), at)
	var prior *PriorOccurrence
	require.ErrorAs(t, err, &prior)
	require.Equal(t, e.Occurrence, prior.Occurrence)
	e.Sequence++
	e.Clear = true
	e.Continuous = true
	e.ResolvedAt = n.Add(19 * time.Minute)
	_, err = s.Observe(e, Policy{Owner: Pending}, at)
	require.NoError(t, err)
	require.NoError(t, s.Ack(s.deliveries(t)[0].ID))
	state, err := s.Observe(next, policy(), at)
	require.NoError(t, err)
	require.Equal(t, Pending, state)
}

func TestRecoveryBatch(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	s.limit = 130
	for i := range 130 {
		e.Resource = strconv.Itoa(i)
		_, err := s.Observe(e, policy(), n)
		require.NoError(t, err)
	}
	r := restart(t, s, n.Add(time.Minute))
	rows := r.rows(t)
	require.Len(t, rows, 130)
	for _, row := range rows {
		require.Equal(t, Verifying, row.State)
	}
	require.ErrorIs(t, r.Advance(n.Add(4*time.Minute)), ErrMoreDue)
	require.NoError(t, r.Advance(n.Add(4*time.Minute)))
}

func TestDeadlineEquality(t *testing.T) {
	t.Parallel()
	for _, tick := range []bool{false, true} {
		s, e, n := fixture(t)
		_, err := s.Observe(e, policy(), n)
		require.NoError(t, err)
		at := n.Add(15 * time.Minute)
		if tick {
			require.NoError(t, s.Advance(at))
		}
		e.Sequence++
		e.Clear = true
		e.Continuous = true
		e.ResolvedAt = at
		state, err := s.Observe(e, Policy{Owner: Pending}, at)
		require.NoError(t, err)
		require.Equal(t, Discarded, state)
		require.Empty(t, s.deliveries(t))
	}
}

func TestClearReconciliation(t *testing.T) {
	t.Parallel()
	for _, tick := range []bool{false, true} {
		for _, reopen := range []bool{false, true} {
			s, e, n := fixture(t)
			e.ValidUntil = n.Add(time.Minute)
			_, err := s.Observe(e, policy(), n)
			require.NoError(t, err)
			at := n.Add(17 * time.Minute)
			if tick {
				require.NoError(t, s.Advance(at))
			}
			e.Sequence++
			e.Clear = true
			state, err := s.Observe(e, Policy{Owner: Pending}, at)
			require.NoError(t, err)
			require.Equal(t, Unverified, state)
			if reopen {
				s = restart(t, s, at)
			}
			e.Continuous = true
			e.ResolvedAt = n.Add(16 * time.Minute)
			e.Sequence++
			_, err = s.Observe(e, Policy{Owner: Pending}, at)
			require.NoError(t, err)
			out := s.deliveries(t)
			require.Len(t, out, 2)
			require.False(t, out[0].Clear)
			require.True(t, out[1].Clear)
		}
	}
}

func TestRenewalAfterGap(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	e.ValidUntil = n.Add(time.Minute)
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	e.ValidUntil = n.Add(4 * time.Minute)
	e.Sequence++
	state, err := s.Observe(e, Policy{Owner: Pending}, n.Add(2*time.Minute))
	require.NoError(t, err)
	require.Equal(t, Unverified, state)
}

func TestReopenCorruption(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	key := e.Key
	e.Resource = "healthy"
	_, err = s.Observe(e, policy(), n)
	require.NoError(t, err)
	require.NoError(t, s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(rows).Put(key.bytes(), []byte("corrupt")) }))
	r := restart(t, s, n)
	require.ErrorIs(t, r.Diagnostics(), ErrInvalid)
	require.Len(t, r.rows(t), 1)
	require.Equal(t, e.Key, r.rows(t)[0].Key)
}

func confirm(t *testing.T, s *Store, e Event, at time.Time) Event {
	t.Helper()
	e.Sequence++
	e.ConfirmedAt = at
	e.ValidUntil = at.Add(time.Hour)
	e.Continuous = true
	state, err := s.Observe(e, Policy{Owner: Pending}, at)
	require.NoError(t, err)
	require.Equal(t, Qualified, state)
	return e
}

func TestDelayedClearAfterTick(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	at := n.Add(16 * time.Minute)
	require.NoError(t, s.Advance(at))
	require.Empty(t, s.deliveries(t))
	e.Clear = true
	e.Sequence++
	e.Continuous = true
	e.ResolvedAt = n.Add(15 * time.Minute)
	state, err := s.Observe(e, Policy{Owner: Pending}, at)
	require.NoError(t, err)
	require.Equal(t, Discarded, state)
	require.Empty(t, s.deliveries(t))
}

func TestMissingRowQuarantine(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	require.NoError(t, s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(rows).Delete(e.Key.bytes()) }))
	r := restart(t, s, n)
	r = restart(t, r, n.Add(time.Minute))
	_, err = r.Observe(e, policy(), n.Add(time.Minute))
	require.ErrorIs(t, err, ErrInvalid)
	e.Resource = "healthy"
	_, err = r.Observe(e, policy(), n.Add(time.Minute))
	require.NoError(t, err)
}

func TestExpiredLeaseShortPulse(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	e.ValidUntil = n.Add(time.Minute)
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	e.Clear = true
	e.Sequence++
	state, err := s.Observe(e, Policy{Owner: Pending}, n.Add(2*time.Minute))
	require.NoError(t, err)
	require.Equal(t, Discarded, state)
	require.Empty(t, s.rows(t))
	require.Empty(t, s.deliveries(t))
}

func TestLiveQuarantine(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	s.limit = 2
	for _, name := range []string{"good", "bad"} {
		e.Resource = name
		_, err := s.Observe(e, policy(), n)
		require.NoError(t, err)
	}
	require.NoError(t, s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(rows).Put(e.Key.bytes(), []byte("bad")) }))
	visible, err := s.Active(e.Scope)
	require.ErrorIs(t, err, ErrInvalid)
	require.Len(t, visible, 1)
	require.ErrorIs(t, s.Advance(n.Add(16*time.Minute)), ErrInvalid)
	_, err = s.Observe(e, policy(), n.Add(16*time.Minute))
	require.ErrorIs(t, err, ErrInvalid)
	require.Len(t, s.rows(t), 1)
	e.Resource = "other"
	_, err = s.Observe(e, policy(), n.Add(17*time.Minute))
	require.NoError(t, err)
}

func TestContradictoryClear(t *testing.T) {
	t.Parallel()
	for _, ack := range []bool{true, false} {
		s, e, n := fixture(t)
		_, err := s.Observe(e, policy(), n)
		require.NoError(t, err)
		e = confirm(t, s, e, n.Add(16*time.Minute))
		if ack {
			require.NoError(t, s.Ack(s.deliveries(t)[0].ID))
		}
		e.Clear = true
		e.ResolvedAt = n.Add(15 * time.Minute)
		e.Sequence++
		_, err = s.Observe(e, Policy{Owner: Pending}, n.Add(17*time.Minute))
		require.ErrorIs(t, err, ErrConflict)
	}
}

func TestRefireCannotOverwrite(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"backlog", "advanced", "restart"} {
		s, e, n := fixture(t)
		_, err := s.Observe(e, policy(), n)
		require.NoError(t, err)
		at := n.Add(17 * time.Minute)
		if mode == "advanced" {
			require.NoError(t, s.Advance(at))
		}
		if mode == "restart" {
			s = restart(t, s, at)
		}
		next := e
		next.Occurrence++
		_, err = s.Observe(next, policy(), at)
		var prior *PriorOccurrence
		require.ErrorAs(t, err, &prior)
		e.Sequence++
		e.Clear = true
		e.Continuous = true
		e.ResolvedAt = n.Add(16 * time.Minute)
		_, err = s.Observe(e, Policy{Owner: Pending}, at)
		require.NoError(t, err)
		require.Len(t, s.deliveries(t), 2)
	}
}

func TestLatestProofAtClear(t *testing.T) {
	t.Parallel()
	for _, ack := range []bool{true, false} {
		s, e, n := fixture(t)
		_, err := s.Observe(e, policy(), n)
		require.NoError(t, err)
		e = confirm(t, s, e, n.Add(16*time.Minute))
		if ack {
			require.NoError(t, s.Ack(s.deliveries(t)[0].ID))
		}
		e.Sequence++
		e.ConfirmedAt = n.Add(18 * time.Minute)
		_, err = s.Observe(e, Policy{Owner: Pending}, e.ConfirmedAt)
		require.NoError(t, err)
		e.Sequence++
		e.Clear = true
		e.ConfirmedAt = time.Time{}
		e.ResolvedAt = n.Add(17 * time.Minute)
		_, err = s.Observe(e, Policy{Owner: Pending}, n.Add(19*time.Minute))
		require.ErrorIs(t, err, ErrConflict)
	}
}

func TestMalformedTimerCannotFence(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	malformed := append(make([]byte, 8), []byte(`{"Scope":1,"Scope":"site","Producer":"producer","Resource":"cpu"}`)...)
	require.NoError(t, s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(due).Put(malformed, []byte{1}) }))
	require.ErrorIs(t, s.Advance(n), ErrInvalid)
	require.Len(t, s.rows(t), 1)
}

func TestEvidenceTimeValidation(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	e.Continuous = true
	e.Sequence++
	_, err = s.Observe(e, policy(), n)
	require.ErrorIs(t, err, ErrInvalid)
	e.ConfirmedAt = n.Add(time.Minute)
	_, err = s.Observe(e, policy(), e.ConfirmedAt)
	require.NoError(t, err)
	e.Sequence++
	e.ConfirmedAt = n
	_, err = s.Observe(e, policy(), n.Add(2*time.Minute))
	require.ErrorIs(t, err, ErrStale)
	e.Clear = true
	e.ResolvedAt = n
	state, err := s.Observe(e, policy(), n.Add(2*time.Minute))
	require.ErrorIs(t, err, ErrConflict)
	require.Equal(t, Unverified, state)
	require.Equal(t, Unverified, s.rows(t)[0].State)
}

func TestResolutionBeforeFirstReceipt(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	e.Clear = true
	e.Sequence++
	e.Continuous = true
	e.ResolvedAt = n.Add(-time.Minute)
	state, err := s.Observe(e, policy(), n.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, Discarded, state)
}

func TestStrayTimer(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	before := s.rows(t)[0]
	stray := append(make([]byte, 8), e.Key.bytes()...)
	require.NoError(t, s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(due).Put(stray, []byte{1}) }))
	require.ErrorIs(t, s.Advance(n), ErrConflict)
	after := s.rows(t)[0]
	require.Equal(t, Pending, after.State)
	require.Equal(t, before.Deadline, after.Deadline)
	require.NoError(t, s.db.View(func(tx *bolt.Tx) error { require.NotNil(t, tx.Bucket(due).Get(before.timer())); return nil }))
}
