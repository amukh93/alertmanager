// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package mem

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/provider"
)

type selectiveRefusal struct{ noopCallback }

func (selectiveRefusal) PreStore(a *alert.Alert, _ bool) error {
	if a.Labels["variant"] == "2" {
		return errors.New("refused")
	}
	return nil
}

func TestPersistenceRefusedMemberAC2(t *testing.T) {
	t.Parallel()
	p := clearProvider(t, &clearCallback{})
	p.EnableManaged()
	p.callback = selectiveRefusal{}
	var accepted, committed []string
	p.SetPersistence(func(_ context.Context, a *alert.Alert) (provider.PersistenceReceipt, error) {
		require.True(t, p.mtx.TryLock())
		p.mtx.Unlock()
		return provider.PersistenceReceipt{
			Accept: func(a *alert.Alert) error { accepted = append(accepted, string(a.Labels["variant"])); return nil },
			Complete: func(stored *alert.Alert) error {
				require.True(t, p.mtx.TryLock())
				p.mtx.Unlock()
				if stored != nil {
					committed = append(committed, string(stored.Labels["variant"]))
				} else {
					committed = append(committed, "cancel")
				}
				return nil
			},
		}, nil
	}, nil)
	require.NoError(t, p.Put(t.Context(), managedFixture(1, "problem"), managedFixture(2, "problem")))
	require.Equal(t, []string{"1"}, accepted)
	require.Equal(t, []string{"1", "cancel"}, committed)
}

func TestPersistenceExpiryOutsideLockAC2(t *testing.T) {
	t.Parallel()
	p := clearProvider(t, &clearCallback{})
	expired := managedFixture(1, "problem")
	expired.EndsAt = expired.StartsAt
	called := false
	p.SetPersistence(nil, func(*alert.Alert) {
		require.True(t, p.mtx.TryLock())
		p.mtx.Unlock()
		called = true
	})
	require.NoError(t, p.Put(t.Context(), expired))
	p.gc()
	require.True(t, called)
}

func TestPersistenceAdmissionFailureDoesNotAbortBatchAC4(t *testing.T) {
	t.Parallel()
	p := clearProvider(t, &clearCallback{})
	p.EnableManaged()
	p.SetPersistence(func(_ context.Context, a *alert.Alert) (provider.PersistenceReceipt, error) {
		if a.Labels["variant"] == "1" {
			return provider.PersistenceReceipt{}, errors.New("refused")
		}
		return provider.PersistenceReceipt{}, nil
	}, nil)
	other := managedFixture(2, "problem")
	require.Error(t, p.Put(t.Context(), managedFixture(1, "problem"), other))
	got, err := p.Get(other.Fingerprint())
	require.NoError(t, err)
	require.Same(t, other, got)
}
