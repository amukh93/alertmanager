// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestCriticalEditDoesNotExtendBoundWait(t *testing.T) {
	for _, seconds := range []int{0, 60, 1800} {
		s, e, n := fixture(t)
		p := policy()
		p.CriticalSeconds = seconds
		a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Hour)}
		state, err := s.ObserveVMAlert(e.Key, vmSource, a, p, n)
		require.NoError(t, err)
		require.Equal(t, Pending, state)
		a.Critical = true
		a.EndsAt = a.EndsAt.Add(time.Minute)
		// A later edit cannot increase an existing deadline or delay a bypass.
		edit := policy()
		edit.CriticalSeconds = 3600
		state, err = s.ObserveVMAlert(e.Key, vmSource, a, edit, n.Add(time.Second))
		require.NoError(t, err)
		if seconds == 0 {
			require.Equal(t, Qualified, state)
			require.Len(t, s.deliveries(t), 1)
		} else {
			require.Equal(t, Pending, state)
			rows, err := s.Active(e.Scope)
			require.NoError(t, err)
			require.Len(t, rows, 1)
			require.Equal(t, n.Add(time.Duration(min(seconds, p.Seconds))*time.Second), rows[0].Deadline)
			require.Empty(t, s.deliveries(t))
		}
	}
}

func TestReplayAfterClearAndScopeIsolation(t *testing.T) {
	s, e, n := fixture(t)
	e.Occurrence = 2
	state, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	require.Equal(t, Pending, state)
	rows, err := s.Active("another-site")
	require.NoError(t, err)
	require.Empty(t, rows)
	stale := e
	stale.Occurrence--
	_, err = s.Observe(stale, policy(), n)
	require.ErrorIs(t, err, ErrStale)
	e.Sequence++
	e.Clear = true
	for range 2 {
		state, err = s.Observe(e, policy(), n.Add(time.Second))
		require.NoError(t, err)
		require.Equal(t, Discarded, state)
	}
	e.Sequence++
	e.Clear = false
	_, err = s.Observe(e, policy(), n.Add(time.Minute))
	require.ErrorIs(t, err, ErrStale)
	require.Empty(t, s.deliveries(t))
}

func TestInvalidInputsNeverAdmit(t *testing.T) {
	s, e, n := fixture(t)
	require.ErrorIs(t, s.Run(t.Context(), nil, nil), ErrInvalid)
	require.ErrorIs(t, s.Advance(time.Time{}), ErrInvalid)
	_, err := s.ObserveVMAlert(e.Key, vmSource, VMAlert{StartsAt: n.Add(time.Second), EndsAt: n.Add(time.Hour)}, policy(), n)
	require.ErrorIs(t, err, ErrInvalid)
	for _, seconds := range []int{-1, 7201} {
		p := policy()
		p.CriticalSeconds = seconds
		_, err = s.Observe(e, p, n)
		require.ErrorIs(t, err, ErrInvalid)
	}
	require.Empty(t, s.rows(t))
	require.NoError(t, s.Close())
	_, err = s.Observe(e, policy(), n)
	require.Error(t, err)
}

func TestConflictingRefreshAndClockRegression(t *testing.T) {
	s, e, n := fixture(t)
	e.Sequence = 5
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	bad := e
	bad.Sequence--
	_, err = s.Observe(bad, policy(), n)
	require.ErrorIs(t, err, ErrStale)
	bad = e
	bad.Payload = []byte("changed")
	_, err = s.Observe(bad, policy(), n)
	require.ErrorIs(t, err, ErrConflict)
	bad = e
	bad.StartsAt = n
	_, err = s.Observe(bad, policy(), n)
	require.ErrorIs(t, err, ErrConflict)
	bad = e
	bad.Sequence++
	_, err = s.Observe(bad, policy(), n.Add(-time.Second))
	require.ErrorIs(t, err, ErrInvalid)
	bad.Occurrence++
	_, err = s.Observe(bad, policy(), n)
	require.EqualError(t, err, "prior occurrence requires reconciliation")
	_, err = s.Observe(bad, Policy{Owner: Pending}, n)
	require.ErrorIs(t, err, ErrStale)
	require.NoError(t, s.Diagnostics())
	require.Empty(t, s.deliveries(t))
}

func TestCriticalRefreshOnBoundOccurrence(t *testing.T) {
	for _, seconds := range []int{0, 60} {
		s, e, n := fixture(t)
		p := policy()
		p.CriticalSeconds = seconds
		_, err := s.Observe(e, p, n)
		require.NoError(t, err)
		e.Critical = true
		e.Sequence++
		state, err := s.Observe(e, Policy{Owner: Pending}, n.Add(time.Second))
		require.NoError(t, err)
		if seconds == 0 {
			require.Equal(t, Qualified, state)
			require.Len(t, s.deliveries(t), 1)
		} else {
			require.Equal(t, Pending, state)
			rows, err := s.Active(e.Scope)
			require.NoError(t, err)
			require.Len(t, rows, 1)
			require.Equal(t, n.Add(time.Minute), rows[0].Deadline)
		}
	}
}

func TestUnexpectedClearAndInvalidOutbox(t *testing.T) {
	s, e, n := fixture(t)
	e.Clear = true
	_, err := s.Observe(e, policy(), n)
	require.ErrorIs(t, err, ErrStale)
	_, err = s.Outbox(0)
	require.ErrorIs(t, err, ErrInvalid)
	require.Empty(t, s.rows(t))
	require.Empty(t, s.deliveries(t))
}

func TestRejectedRulesCannotSupersedeCurrentRevision(t *testing.T) {
	var rules Rules
	sel := scopeSelection()
	good := TypeSettings{Included: sel.Included, Excluded: sel.Excluded}
	require.NoError(t, rules.Publish(1, good, sel.Rules))
	require.ErrorIs(t, rules.Publish(2, TypeSettings{Included: []string{"vmalert", "smtp"}}, sel.Rules), ErrInvalid)
	require.ErrorIs(t, rules.Publish(2, good, nil), ErrInvalid)
	sel.Rules[0].Matchers[0].Label = "type"
	require.ErrorIs(t, rules.Publish(2, good, sel.Rules), ErrInvalid)
	require.Equal(t, int64(1), rules.current.Load().set.Revision)
}
