// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package main

import "golang.org/x/sys/unix"

func renameExclusive(from, to string) error { return unix.RenamexNp(from, to, unix.RENAME_EXCL) }
