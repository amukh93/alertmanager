// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

//go:build linux || darwin

package main

import "golang.org/x/sys/unix"

func sameWaitDevice(root, target string) bool {
	var a, b unix.Stat_t
	return unix.Stat(root, &a) == nil && unix.Stat(target, &b) == nil && a.Dev == b.Dev
}
