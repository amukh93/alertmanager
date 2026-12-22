// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

//go:build unix

package v2

import (
	"encoding/json"
	"os"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// A named pipe gives each of the two reads of one replay its own content.
func TestPersistenceReplacedFileKeepsAdmissionAC2(t *testing.T) {
	t.Parallel()
	r := newRefusalRig(t)
	require.NoError(t, r.sync())
	require.True(t, r.open())
	e := refusalEvent(1, "CPU", 1, false)
	name := r.api.persistence.receiptPath(e)
	require.NoError(t, syscall.Mkfifo(name, 0o600))
	written := make(chan error, 1)
	go func() {
		for _, generation := range []int64{1, 2} {
			e.Generation = generation
			data, err := json.Marshal(e)
			if err == nil {
				err = os.WriteFile(name, data, 0o600)
			}
			if err != nil {
				written <- err
				return
			}
		}
		written <- nil
	}()
	r.api.persistence.debt.Store(true)
	require.NoError(t, r.sync())
	require.NoError(t, <-written)
	require.True(t, r.open(), "a replaced file is not a lost owner")
	require.FileExists(t, name)
	require.False(t, r.idle(), "the file is read again")
}
