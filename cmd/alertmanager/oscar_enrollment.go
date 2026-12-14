// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package main

import (
	"bytes"
	"encoding/json"
	"errors"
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

func initializeWaits(dir, data, ceiling string) error {
	pins, err := readPins(dir, data)
	if err != nil || ceiling != "false" || pins.Confirmed.Revision != 0 || pins.Pending != nil {
		return q.ErrInvalid
	}
	path := filepath.Join(data, "qualification")
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) != 0 {
		return q.ErrConflict
	}
	parent, err := os.Open(path)
	if err != nil {
		return err
	}
	defer parent.Close()
	store, err := q.Open(filepath.Join(path, "waits.db"), true, waitLimit)
	if err != nil {
		return errors.Join(err, parent.Sync())
	}
	receipt, err := store.InitializePublication(pins.Confirmed.Binding)
	if receipt != pins.Confirmed {
		err = errors.Join(err, q.ErrConflict)
	}
	return errors.Join(err, store.Close(), parent.Sync())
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
