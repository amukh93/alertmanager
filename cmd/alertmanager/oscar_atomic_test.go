// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

//go:build linux || darwin

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	q "github.com/prometheus/alertmanager/internal/qualification"
)

func TestEnrollmentInterrupt(t *testing.T) {
	if point := os.Getenv("OSCAR_TEST_INIT_INTERRUPT"); point != "" {
		err := stageWaits(os.Getenv("OSCAR_TEST_DIR"), os.Getenv("OSCAR_TEST_DATA"), "false", func(from, to string) error {
			if point == "before" {
				os.Exit(72)
			}
			if err := renameExclusive(from, to); err != nil {
				return err
			}
			os.Exit(73)
			return nil
		}, syncWaitPath)
		t.Fatal(err)
	}
	for _, point := range []string{"before", "after"} {
		t.Run(point, func(t *testing.T) {
			dir, data, pins := enrollmentFixture(t)
			db := filepath.Join(data, "qualification", "waits.db")
			for _, name := range []string{"silences", "nflog"} {
				require.NoError(t, os.WriteFile(filepath.Join(data, name), []byte(name), 0600))
			}
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestEnrollmentInterrupt$")
			cmd.Env = append(os.Environ(), "OSCAR_TEST_DIR="+dir, "OSCAR_TEST_DATA="+data, "OSCAR_TEST_INIT_INTERRUPT="+point)
			var exit *exec.ExitError
			require.ErrorAs(t, cmd.Run(), &exit)
			scratch, err := filepath.Glob(filepath.Join(data, ".oscar-qualification-init-*"))
			require.NoError(t, err)
			require.Len(t, scratch, 1)
			if point == "before" {
				require.Equal(t, 72, exit.ExitCode())
				require.NoFileExists(t, db)
				require.NoError(t, initializeWaits(dir, data, "false"))
				require.FileExists(t, filepath.Join(scratch[0], "waits.db"))
			} else {
				require.Equal(t, 73, exit.ExitCode())
				require.Error(t, initializeWaits(dir, data, "false"))
			}
			require.DirExists(t, scratch[0])
			store, err := q.OpenPinned(db, waitLimit, pins.Confirmed)
			require.NoError(t, err)
			require.NoError(t, store.Close())
			for _, name := range []string{"silences", "nflog"} {
				raw, err := os.ReadFile(filepath.Join(data, name))
				require.NoError(t, err)
				require.Equal(t, name, string(raw))
			}
		})
	}
}

func TestEnrollmentPublishFailures(t *testing.T) {
	for _, step := range []string{"file", "occupied", "unsupported", "target", "source", "root"} {
		t.Run(step, func(t *testing.T) {
			dir, data, pins := enrollmentFixture(t)
			target := filepath.Join(data, "qualification")
			db := filepath.Join(target, "waits.db")
			fault := errors.New("sync failure")
			err := stageWaits(dir, data, "false", func(from, to string) error {
				switch step {
				case "occupied":
					require.NoError(t, os.WriteFile(to, []byte("existing"), 0600))
				case "unsupported":
					return errors.ErrUnsupported
				}
				return renameExclusive(from, to)
			}, func(path string) error {
				if (step == "file" && filepath.Base(path) == "waits.db") ||
					(step == "target" && path == target) || (step == "source" && strings.HasPrefix(filepath.Base(path), ".oscar-qualification-init-")) || (step == "root" && path == data) {
					return fault
				}
				return syncWaitPath(path)
			})
			require.Error(t, err)
			var message strings.Builder
			code := initializationFailure(&message, err)
			switch step {
			case "occupied":
				require.Equal(t, 1, code)
				raw, e := os.ReadFile(db)
				require.NoError(t, e)
				require.Equal(t, "existing", string(raw))
			case "unsupported", "file":
				require.Equal(t, 1, code)
				require.NoFileExists(t, db)
				require.NoError(t, initializeWaits(dir, data, "false"))
			default:
				require.Equal(t, 3, code)
				require.ErrorIs(t, err, fault)
				require.Contains(t, message.String(), "keep services stopped")
				got, e := startupReceipt(dir, data)
				require.NoError(t, e)
				require.Equal(t, pins.Confirmed, got)
				require.Error(t, initializeWaits(dir, data, "false"))
			}
			scratch, e := filepath.Glob(filepath.Join(data, ".oscar-qualification-init-*"))
			require.NoError(t, e)
			require.Empty(t, scratch)
		})
	}
}
