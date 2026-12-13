// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package notify

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/alert"
)

func TestPersistenceMixedAdmissionAC4(t *testing.T) {
	t.Parallel()
	ready := false
	held := &alert.Alert{PersistenceReady: func() bool { return ready }}
	other := &alert.Alert{}
	_, members, err := persistenceStage(t.Context(), nil, held, other)
	require.NoError(t, err)
	require.Equal(t, []*alert.Alert{other}, members)
	ready = true
	_, members, err = persistenceStage(t.Context(), nil, held, other)
	require.NoError(t, err)
	require.Equal(t, []*alert.Alert{held, other}, members)
}
