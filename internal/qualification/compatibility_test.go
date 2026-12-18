// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/prometheus/alertmanager/config"
)

func TestObsoleteCounterRejected(t *testing.T) {
	t.Parallel()
	s, _, _ := fixture(t)
	require.NoError(t, s.db.Update(func(tx *bolt.Tx) error {
		if err := tx.DeleteBucket([]byte("wait-count-v3")); err != nil {
			return err
		}
		_, err := tx.CreateBucket([]byte("wait-count-v2"))
		return err
	}))
	require.NoError(t, s.Close())
	old, err := Open(s.path, false, 10)
	require.ErrorIs(t, err, ErrInvalid)
	require.Nil(t, old)
}

func TestRecoveredTimerIntegrity(t *testing.T) {
	t.Parallel()
	for _, missing := range []bool{true, false} {
		s, e, n := fixture(t)
		_, err := s.Observe(e, policy(), n)
		require.NoError(t, err)
		old := s.rows(t)[0]
		r := restart(t, s, n.Add(time.Minute))
		restored := r.rows(t)[0]
		require.Equal(t, Verifying, restored.State)
		require.NoError(t, r.db.Update(func(tx *bolt.Tx) error {
			index := tx.Bucket(due)
			require.Nil(t, index.Get(old.timer()))
			require.NotNil(t, index.Get(restored.timer()))
			if missing {
				if err := index.Delete(restored.timer()); err != nil {
					return err
				}
			}
			return index.Put(append(make([]byte, 8), e.Key.bytes()...), []byte{1})
		}))
		require.ErrorIs(t, r.Advance(n.Add(time.Minute)), ErrConflict)
		if missing {
			require.Equal(t, Unverified, r.rows(t)[0].State)
		} else {
			require.Equal(t, Verifying, r.rows(t)[0].State)
			require.NoError(t, r.Advance(n.Add(4*time.Minute)))
			require.Equal(t, Unverified, r.rows(t)[0].State)
		}
	}
}

func TestLegacyTypeSelectionUnaffected(t *testing.T) {
	t.Parallel()
	set := config.PersistenceSet{Revision: 1, Rules: []config.PersistenceRule{{
		ID: "1777bf37-9333-4d2b-96fc-731c346470b5", Name: "legacy", DurationSeconds: 60,
		Actions: []string{"ticket"}, Matchers: []config.ManagedInhibitionMatcher{{Label: "type", Operator: "=", Value: "webhook"}},
	}}}
	require.NoError(t, set.Compile())
	require.Error(t, set.CompileWhole())
	set.Rules[0].Actions = nil
	require.Error(t, set.Compile())
	require.Error(t, set.CompileWhole())
}
