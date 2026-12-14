// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func fixture(t *testing.T) (*Store, Event, time.Time) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "waits.db")
	s, err := Open(path, true, 10)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	return s, Event{Source: Source{"vmalert", true}, Key: Key{"site", "producer", "cpu"}, Occurrence: 1, Sequence: 1, Payload: []byte("cpu high"), ValidUntil: now.Add(time.Hour)}, now
}

func policy() Policy {
	return Policy{Types: TypeFilter{true}, Revision: 5, Seconds: 900, Rule: "high-cpu"}
}

func TestShortPulseAC2(t *testing.T) {
	t.Parallel()
	s, e, now := fixture(t)
	decision, err := s.Observe(e, Policy{Seconds: 900}, now)
	require.NoError(t, err)
	require.Equal(t, Immediate, decision)
	require.Empty(t, s.rows(t))
	require.Empty(t, s.deliveries(t))
	decision, err = s.Observe(e, Policy{Owner: Immediate}, now)
	require.NoError(t, err)
	require.Equal(t, Immediate, decision)
	e.Occurrence++
	decision, err = s.Observe(e, policy(), now)
	require.NoError(t, err)
	require.Equal(t, Pending, decision)
	require.Equal(t, 10*time.Minute, s.rows(t)[0].Remaining(now.Add(5*time.Minute)))
	e.Sequence++
	_, err = s.Observe(e, Policy{Owner: Pending}, now.Add(6*time.Minute))
	require.NoError(t, err)
	e.Sequence++
	e.Clear = true
	decision, err = s.Observe(e, Policy{Owner: Pending}, now.Add(15*time.Minute))
	require.NoError(t, err)
	require.Equal(t, Discarded, decision)
	require.Empty(t, s.rows(t))
	require.Empty(t, s.deliveries(t))
	e.Clear = false
	e.Sequence--
	_, err = s.Observe(e, policy(), now.Add(16*time.Minute))
	require.ErrorIs(t, err, ErrStale)
}

func TestRestartAC4(t *testing.T) {
	t.Parallel()
	s, e, now := fixture(t)
	_, err := s.Observe(e, policy(), now)
	require.NoError(t, err)
	require.NoError(t, s.Close())
	r, err := openAt(s.path, false, 10, now.Add(16*time.Minute))
	require.NoError(t, err)
	defer r.Close()
	require.NoError(t, r.Advance(now.Add(16*time.Minute)))
	require.Equal(t, Verifying, r.rows(t)[0].State)
	require.Empty(t, r.deliveries(t))
	e.Sequence++
	state, err := r.Observe(e, policy(), now.Add(16*time.Minute))
	require.NoError(t, err)
	require.Equal(t, Verifying, state)
	e.Sequence++
	e.Continuous = true
	e.ConfirmedAt = now.Add(17 * time.Minute)
	state, err = r.Observe(e, policy(), now.Add(17*time.Minute))
	require.NoError(t, err)
	require.Equal(t, Qualified, state)
	out := r.deliveries(t)
	require.Len(t, out, 1)
	require.Equal(t, now, out[0].FirstSeen)
	require.NoError(t, r.Ack(out[0].ID))
	require.Empty(t, r.deliveries(t))
	require.NoError(t, r.Close())
	r2, err := openAt(s.path, false, 10, now.Add(16*time.Minute))
	require.NoError(t, err)
	defer r2.Close()
	e.Sequence++
	e.Clear = true
	e.ResolvedAt = now.Add(18 * time.Minute)
	_, err = r2.Observe(e, Policy{Owner: Pending}, now.Add(18*time.Minute))
	require.NoError(t, err)
	clear := r2.deliveries(t)
	require.Len(t, clear, 1)
	require.True(t, clear[0].Clear)
	require.NoError(t, r2.Ack(clear[0].ID))
	require.Empty(t, r2.deliveries(t))
}

func TestReleaseAC3(t *testing.T) {
	t.Parallel()
	s, e, now := fixture(t)
	_, err := s.Observe(e, policy(), now)
	require.NoError(t, err)
	cmd := Release{Key: e.Key, Occurrence: 1, Revision: 5, Actor: "operator", Reason: "incident", Request: "abc"}
	require.ErrorIs(t, s.Release(cmd, now), ErrDenied)
	cmd.Authorized = true
	require.NoError(t, s.Release(cmd, now))
	require.NoError(t, s.Release(cmd, now))
	cmd.Reason = "other"
	require.ErrorIs(t, s.Release(cmd, now), ErrConflict)
	out := s.deliveries(t)
	require.Len(t, out, 1)
	require.Equal(t, "incident", out[0].Audit.Reason)
}
func (s *Store) rows(t *testing.T) []Row {
	t.Helper()
	r, err := s.Active("site")
	require.NoError(t, err)
	return r
}
func (s *Store) deliveries(t *testing.T) []Delivery {
	t.Helper()
	d, err := s.Outbox(10)
	require.NoError(t, err)
	return d
}

func TestFailedCreationPreservesVolume(t *testing.T) {
	path := filepath.Join(t.TempDir(), "waits.db")
	// Force verification failure after bucket creation, before installing a publication.
	_, err := openVerified(path, true, 10, time.Now(), &Receipt{})
	require.Error(t, err)
	require.FileExists(t, path)
	_, err = Open(path, true, 10)
	require.ErrorIs(t, err, os.ErrExist)
}
