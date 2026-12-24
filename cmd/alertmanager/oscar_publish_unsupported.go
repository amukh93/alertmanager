// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

//go:build !linux && !darwin

package main

import "errors"

func sameWaitDevice(string, string) bool    { return false }
func renameExclusive(from, to string) error { return errors.ErrUnsupported }
