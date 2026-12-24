// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

//go:build unix

package v2

import (
	"encoding/json"
	"errors"
	"os"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// A named pipe holds the first of the two reads of one replay open while the file is replaced.
func TestPersistenceReplacedFileKeepsAdmissionAC2(t *testing.T) {
	t.Parallel()
	r := newRefusalRig(t)
	require.NoError(t, r.sync())
	require.True(t, r.open())
	p := r.api.persistence
	first := refusalEvent(1, "CPU", 1, false)
	name := p.receiptPath(first)
	require.NoError(t, syscall.Mkfifo(name, 0o600))
	replaced := make(chan error, 1)
	go func() {
		// Opening succeeds when the replay has opened its end.
		pipe, err := os.OpenFile(name, os.O_WRONLY, 0)
		if err == nil {
			second := first
			second.Generation = 2
			err = errors.Join(json.NewEncoder(pipe).Encode(first), p.journal(second), pipe.Close())
		}
		replaced <- err
	}()
	p.debt.Store(true)
	require.NoError(t, r.sync())
	require.NoError(t, <-replaced)
	require.True(t, r.open(), "a replaced file is not a lost owner")
	require.FileExists(t, name)
	require.False(t, r.idle(), "the file is read again")
	r.settle(2)
	require.Empty(t, r.active())
}
