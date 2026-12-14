// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/prometheus/alertmanager/api"
	"github.com/prometheus/alertmanager/app"
	q "github.com/prometheus/alertmanager/internal/qualification"
)

const waitLimit = 65536

type startupPins struct {
	Confirmed    q.Receipt
	Pending      *q.Receipt
	Alternatives []q.Receipt `json:",omitempty"`
}

func enrollmentFile(dir, name string, limit int64) ([]byte, error) {
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, q.ErrInvalid
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit || info.Size() == 0 {
		return nil, q.ErrInvalid
	}
	if name == "expected.json" {
		parent, err := os.Lstat(dir)
		if err != nil || !parent.IsDir() || !((parent.Mode() == os.ModeDir|0700 && info.Mode() == 0600) || (parent.Mode() == os.ModeDir|0750 && info.Mode() == 0640)) {
			return nil, q.ErrInvalid
		}
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, q.ErrInvalid
	}
	if name == "address" {
		return data, nil
	}
	return bytes.TrimSuffix(data, []byte("\n")), nil
}

func readPins(dir, data string) (startupPins, error) {
	var pins startupPins
	if !filepath.IsAbs(dir) || !filepath.IsAbs(data) || filepath.Clean(dir) != dir || filepath.Clean(data) != data || dir == "/" || data == "/" {
		return pins, q.ErrInvalid
	}
	for _, path := range []string{dir, filepath.Join(dir, "pins"), data, filepath.Join(data, "qualification")} {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || (path != data && path != filepath.Join(dir, "pins") && info.Mode().Perm()&0077 != 0) {
			return pins, q.ErrInvalid
		}
	}
	cfg, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return pins, err
	}
	storage, err := filepath.EvalSymlinks(data)
	if err != nil {
		return pins, err
	}
	if cfg != dir || storage != data || cfg == storage || strings.HasPrefix(cfg, storage+"/") || strings.HasPrefix(storage, cfg+"/") {
		return pins, q.ErrInvalid
	}
	raw, err := enrollmentFile(filepath.Join(dir, "pins"), "expected.json", 192<<10)
	if err != nil || json.Unmarshal(raw, &pins) != nil {
		return pins, q.ErrInvalid
	}
	canonical, err := json.Marshal(pins)
	if err != nil || !bytes.Equal(canonical, raw) || q.ValidatePin(pins.Confirmed) != nil || (pins.Pending == nil && len(pins.Alternatives) > 0) {
		return pins, q.ErrInvalid
	}
	return pins, nil
}

var errWaitsPublished = errors.New("wait database published but finalization failed")

func initializationFailure(w io.Writer, err error) int {
	if errors.Is(err, errWaitsPublished) {
		fmt.Fprintln(w, "qualification database published but finalization failed: keep services stopped and verify retained state")
		return 3
	}
	fmt.Fprintln(w, "qualification initialization refused: preserve storage and verify enrollment settings")
	return 1
}

func initializeWaits(dir, data, ceiling string) error {
	return stageWaits(dir, data, ceiling, renameExclusive, syncWaitPath)
}

func syncWaitPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// The offline installer owns both directories until it records completion.
// Never adopt or delete scratch left by an earlier process.
func stageWaits(dir, data, ceiling string, publish func(string, string) error, syncPath func(string) error) (result error) {
	pins, err := readPins(dir, data)
	if err != nil || ceiling != "false" || pins.Confirmed.Revision != 0 || pins.Pending != nil {
		return q.ErrInvalid
	}
	path := filepath.Join(data, "qualification")
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) != 0 {
		return q.ErrConflict
	}

	if !sameWaitDevice(data, path) {
		return q.ErrInvalid
	}
	scratch, err := os.MkdirTemp(data, ".oscar-qualification-init-")
	if err != nil {
		return err
	}
	staged := filepath.Join(scratch, "waits.db")
	published := false
	defer func() {
		if !published {
			if e := os.Remove(staged); e != nil && !os.IsNotExist(e) {
				result = errors.Join(result, e)
			}
		}
		result = errors.Join(result, os.Remove(scratch), syncPath(data))
		if published && result != nil {
			result = errors.Join(errWaitsPublished, result)
		}
	}()
	store, err := q.Open(staged, true, waitLimit)
	if err != nil {
		return err
	}
	receipt, err := store.InitializePublication(pins.Confirmed.Binding)
	if receipt != pins.Confirmed {
		err = errors.Join(err, q.ErrConflict)
	}
	if err = errors.Join(err, store.Close()); err != nil {
		return err
	}
	if err = syncPath(staged); err != nil {
		return err
	}
	if _, err = q.SelectPin(staged, pins.Confirmed, nil); err != nil {
		return err
	}
	if err = publish(staged, filepath.Join(path, "waits.db")); err != nil {
		return err
	}
	published = true
	return errors.Join(syncPath(path), syncPath(scratch))
}

func startupReceipt(dir, data string) (q.Receipt, error) {
	pins, err := readPins(dir, data)
	if err != nil {
		return q.Receipt{}, err
	}
	path := filepath.Join(data, "qualification", "waits.db")
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 || st.Mode().Perm()&0077 != 0 {
		return q.Receipt{}, q.ErrInvalid
	}
	var candidates []q.Receipt
	if pins.Pending != nil {
		candidates = append([]q.Receipt{*pins.Pending}, pins.Alternatives...)
	}
	return q.SelectPin(path, pins.Confirmed, candidates)
}

func configureWaits(opts *app.Options, dir, ceiling string, dynamic bool) error {
	if ceiling != "true" && ceiling != "false" {
		return q.ErrInvalid
	}
	receipt, err := startupReceipt(dir, opts.DataDir)
	if err != nil {
		return err
	}
	raw, err := enrollmentFile(dir, "address", 256)
	if err != nil {
		return err
	}
	address, err := qualificationAddress(raw, dynamic, net.Interfaces, (*net.Interface).Addrs)
	if err != nil {
		return err
	}
	var keys [3][]byte
	for i, name := range []string{"token", "publisher.key", "reader.key"} {
		keys[i], err = enrollmentFile(dir, name, 257)
		if err != nil || len(keys[i]) < 32 || len(keys[i]) > 256 || bytes.IndexFunc(keys[i], func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
			return q.ErrInvalid
		}
	}
	for _, name := range []string{"tls.crt", "tls.key"} {
		if _, err = enrollmentFile(dir, name, 128<<10); err != nil {
			return err
		}
	}
	opts.Qualification = &api.QualificationConfig{Path: filepath.Join(opts.DataDir, "qualification", "waits.db"), Limit: waitLimit, Expected: receipt, Ceiling: ceiling, SharedNotifier: true, Token: string(keys[0]), PublisherKey: keys[1], ReadKey: keys[2]}
	opts.QualificationListener = &app.QualificationListener{Address: address, CertFile: filepath.Join(dir, "tls.crt"), KeyFile: filepath.Join(dir, "tls.key")}
	return nil
}
