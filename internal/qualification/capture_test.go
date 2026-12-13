// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCaptureAtCapacity(t *testing.T) {
	t.Parallel()
	s, e, now := fixture(t)
	for i := range s.limit {
		e.Resource = strconv.Itoa(i)
		_, err := s.Observe(e, policy(), now)
		require.NoError(t, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := s.CaptureActive(ctx, "site", func() { t.Error("canceled snapshot") })
	require.ErrorIs(t, err, context.Canceled)
	e.Resource = "0"
	for i := range 8 {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			for range 12 {
				captured := false
				rows, err := s.CaptureActive(t.Context(), "site", func() { captured = true })
				require.NoError(t, err)
				require.True(t, captured)
				require.Len(t, rows, s.limit)
			}
		})
	}
	t.Run("renew", func(t *testing.T) {
		t.Parallel()
		for range 64 {
			e.Sequence++
			e.ValidUntil = e.ValidUntil.Add(time.Second)
			_, err := s.Observe(e, policy(), now)
			require.NoError(t, err)
		}
	})
}
