// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/app"
	"github.com/prometheus/alertmanager/config"
	q "github.com/prometheus/alertmanager/internal/qualification"
)

func enrollmentFixture(t *testing.T) (string, string, startupPins) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	dir, data := filepath.Join(root, "config"), filepath.Join(root, "data")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "pins"), 0700))
	require.NoError(t, os.MkdirAll(filepath.Join(data, "qualification"), 0700))
	pins := startupPins{Confirmed: q.Receipt{Binding: q.Binding{Scope: "site", Producer: "vm", Group: "infra"}, Digest: "337da9d3805093dccf1534ae8d444642b008e1ded15ea618e6549b8e6cba8254"}}
	writePins(t, dir, pins)
	return dir, data, pins
}

func writePins(t *testing.T, dir string, pins startupPins) {
	t.Helper()
	raw, err := json.Marshal(pins)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pins", "expected.json"), raw, 0600))
}

func TestEnrollmentRecovery(t *testing.T) {
	dir, data, pins := enrollmentFixture(t)
	db := filepath.Join(data, "qualification", "waits.db")
	require.Error(t, initializeWaits(dir, data, "true"))
	require.NoFileExists(t, db)
	require.NoError(t, initializeWaits(dir, data, "false"))
	require.Error(t, initializeWaits(dir, data, "false"))
	current := pins.Confirmed
	next := current
	next.Revision++
	next.RequestID = uuid.NewString()
	selection := q.Selection{Included: []string{"vmalert"}, Excluded: []string{"smtp"}, Rules: []config.PersistenceRule{}}
	raw, err := json.Marshal(selection)
	require.NoError(t, err)
	next.Digest = fmt.Sprintf("%x", sha256.Sum256(raw))
	pins.Pending = &next
	writePins(t, dir, pins)
	got, err := startupReceipt(dir, data)
	require.NoError(t, err)
	require.Equal(t, current, got)
	store, err := q.OpenPinned(db, 100, current)
	require.NoError(t, err)
	defer func() { _ = store.Close() }()
	receiver, err := q.Attach(store, current, "true", strings.Repeat("x", 32), func(context.Context, model.Alert) error { return nil })
	require.NoError(t, err)
	committed, err := receiver.Apply(0, next.RequestID, selection)
	require.NoError(t, err)
	require.Equal(t, next, committed)
	require.NoError(t, store.Close())
	got, err = startupReceipt(dir, data)
	require.NoError(t, err)
	require.Equal(t, next, got)
	other := next
	other.RequestID = uuid.NewString()
	writePins(t, dir, startupPins{Confirmed: current, Pending: &other, Alternatives: []q.Receipt{next}})
	got, err = startupReceipt(dir, data)
	require.NoError(t, err)
	require.Equal(t, next, got)
	for _, bad := range []startupPins{
		{Confirmed: current, Alternatives: []q.Receipt{next}},
		{Confirmed: current, Pending: &next, Alternatives: []q.Receipt{next}},
		{Confirmed: current, Pending: &next, Alternatives: make([]q.Receipt, 8)},
	} {
		writePins(t, dir, bad)
		_, err = startupReceipt(dir, data)
		require.Error(t, err)
	}
	for _, change := range []func(*q.Receipt){
		func(r *q.Receipt) { r.Digest = current.Digest },
		func(r *q.Receipt) { r.Group = "other" },
		func(r *q.Receipt) { r.RequestID = "invalid" },
		func(r *q.Receipt) { r.Revision++ },
		func(r *q.Receipt) { r.RequestID = uuid.NewString() },
	} {
		bad := next
		change(&bad)
		writePins(t, dir, startupPins{Confirmed: current, Pending: &bad})
		_, err = startupReceipt(dir, data)
		require.Error(t, err)
	}
	pins.Pending = nil
	writePins(t, dir, pins)
	_, err = startupReceipt(dir, data)
	require.Error(t, err)
	pins.Confirmed = next
	writePins(t, dir, pins)
	got, err = startupReceipt(dir, data)
	require.NoError(t, err)
	require.Equal(t, next, got)
}

func TestEnrollmentCLI(t *testing.T) {
	dir, data, _ := enrollmentFixture(t)
	binary := filepath.Join(t.TempDir(), "alertmanager")
	output, err := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".").CombinedOutput()
	require.NoError(t, err, "%s", output)
	run := func(want string, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, append([]string{"--storage.path=" + data, "--cluster.listen-address=", "--oscar.initialize-qualification"}, args...)...)
		cmd.Env = append(os.Environ(), "NATIVE_QUALIFICATION_ALLOWED=false")
		out, err := cmd.CombinedOutput()
		require.NoError(t, ctx.Err())
		if want == "" {
			require.NoError(t, err)
			require.Empty(t, out)
			return
		}
		var exit *exec.ExitError
		require.ErrorAs(t, err, &exit)
		require.Equal(t, 1, exit.ExitCode())
		require.Equal(t, want+"\n", string(out))
	}
	out, runErr := exec.CommandContext(t.Context(), binary, "--oscar.dynamic-qualification-address").CombinedOutput()
	require.Error(t, runErr)
	require.Equal(t, "dynamic qualification requires an enrolled runtime\n", string(out))
	const refused = "qualification requires an explicit directory, single owner and no legacy persistence"
	flag := "--oscar.qualification-dir=" + dir
	run(refused, flag, "--oscar.persistence-key-file=legacy")
	run(refused, "--oscar.qualification-dir=")
	run(refused)
	run("dynamic qualification requires an enrolled runtime", flag, "--oscar.dynamic-qualification-address")
	run("", flag)
	run("qualification initialization refused: preserve storage and verify enrollment settings", flag)
}

func TestEnrollmentAncestor(t *testing.T) {
	dir, data, _ := enrollmentFixture(t)
	alias := filepath.Join(t.TempDir(), "alias")
	require.NoError(t, os.Symlink(filepath.Dir(dir), alias))
	altDir, altData := filepath.Join(alias, "config"), filepath.Join(alias, "data")
	require.Error(t, initializeWaits(altDir, data, "false"))
	require.Error(t, initializeWaits(dir, altData, "false"))
	require.NoFileExists(t, filepath.Join(data, "qualification", "waits.db"))
	require.NoError(t, initializeWaits(dir, data, "false"))
	_, err := startupReceipt(altDir, data)
	require.Error(t, err)
	_, err = startupReceipt(dir, altData)
	require.Error(t, err)
}

func TestEnrollmentRefusals(t *testing.T) {
	dir, data, pins := enrollmentFixture(t)
	db := filepath.Join(data, "qualification", "waits.db")
	_, err := startupReceipt(dir, data)
	require.Error(t, err)
	require.NoFileExists(t, db)
	path := filepath.Join(dir, "pins", "expected.json")
	for _, raw := range []string{"{", strings.Repeat(" ", 193<<10), `{"Unknown":1}`} {
		require.NoError(t, os.WriteFile(path, []byte(raw), 0600))
		require.Error(t, initializeWaits(dir, data, "false"))
		require.NoFileExists(t, db)
	}
	wrong := pins
	wrong.Confirmed.Digest = strings.Repeat("a", 64)
	writePins(t, dir, wrong)
	require.Error(t, initializeWaits(dir, data, "false"))
	require.NoFileExists(t, db)
	writePins(t, dir, pins)
	require.NoError(t, os.Rename(path, path+".bak"))
	require.NoError(t, os.Symlink(path+".bak", path))
	require.Error(t, initializeWaits(dir, data, "false"))
	require.NoFileExists(t, db)
	require.NoError(t, os.Remove(path))
	writePins(t, dir, pins)
	require.NoError(t, os.WriteFile(db, nil, 0600))
	require.Error(t, initializeWaits(dir, data, "false"))
	_, err = startupReceipt(dir, data)
	require.Error(t, err)
	info, err := os.Stat(db)
	require.NoError(t, err)
	require.Zero(t, info.Size())
}

func TestEnrollmentOptions(t *testing.T) {
	dir, data, pins := enrollmentFixture(t)
	require.NoError(t, initializeWaits(dir, data, "false"))
	opts := app.Options{DataDir: data}
	require.Error(t, configureWaits(&opts, dir, "false", false))
	for name, value := range map[string]string{"address": "127.0.0.1:1234", "publisher.key": strings.Repeat("a", 32), "reader.key": strings.Repeat("b", 32), "token": strings.Repeat("c", 32), "tls.crt": "fixture", "tls.key": "fixture"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(value+"\n"), 0600))
	}
	require.Error(t, configureWaits(&opts, dir, "TRUE", false))
	require.Nil(t, opts.Qualification)
	require.Error(t, configureWaits(&opts, dir, "true", true))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "address"), []byte("dynamic-v1:9443"), 0600))
	require.Error(t, configureWaits(&opts, dir, "true", false))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "address"), []byte("127.0.0.1:1234\n"), 0600))
	require.NoError(t, configureWaits(&opts, dir, "true", false))
	require.Equal(t, pins.Confirmed, opts.Qualification.Expected)
	require.True(t, opts.Qualification.SharedNotifier)
	require.Equal(t, "127.0.0.1:1234", opts.QualificationListener.Address)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "token"), []byte(strings.Repeat("x", 258)), 0600))
	require.Error(t, configureWaits(&opts, dir, "false", false))
}

func TestEnrollmentSharedPins(t *testing.T) {
	dir, data, _ := enrollmentFixture(t)
	pins := filepath.Join(dir, "pins")
	path := filepath.Join(pins, "expected.json")
	require.NoError(t, os.Chmod(pins, 0750))
	require.NoError(t, os.Chmod(path, 0640))
	require.NoError(t, initializeWaits(dir, data, "false"))
	_, err := startupReceipt(dir, data)
	require.NoError(t, err)
	for _, tc := range []struct {
		path string
		bad  os.FileMode
	}{
		{path, 0600}, {path, 0644}, {path, 0660}, {path, 0640 | os.ModeSetgid},
		{pins, 0750 | os.ModeSetgid}, {pins, 0750 | os.ModeSticky},
		{dir, 0770}, {pins, 0770}, {filepath.Join(data, "qualification"), 0770},
	} {
		before, err := os.Stat(tc.path)
		require.NoError(t, err)
		require.NoError(t, os.Chmod(tc.path, tc.bad))
		_, err = startupReceipt(dir, data)
		require.Error(t, err)
		require.NoError(t, os.Chmod(tc.path, before.Mode().Perm()))
		_, err = startupReceipt(dir, data)
		require.NoError(t, err)
	}
}

// A live directory may be writable even though its parent cannot hold staging.
func TestEnrollmentReadOnlyRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	dir, data, _ := enrollmentFixture(t)
	require.NoError(t, os.Chmod(data, 0500))
	defer os.Chmod(data, 0700)
	require.Error(t, initializeWaits(dir, data, "false"))
	require.NoFileExists(t, filepath.Join(data, "qualification", "waits.db"))
}
