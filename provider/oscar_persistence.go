// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package provider

import (
	"context"

	"github.com/prometheus/alertmanager/alert"
)

// PersistenceReceipt records the exact outcome of one provider transaction.
// Accept writes only local evidence after quota validation. Complete runs unlocked.
type PersistenceReceipt struct {
	// Ignored needs no stream slot or completion. Ordered carries the episode-bound copy.
	Ignored  bool
	Ordered  *alert.Alert
	Ready    func() bool
	Accept   func(*alert.Alert) error
	Complete func(*alert.Alert) error
	// Replace stores the alert as it is, also when it overlaps an earlier occurrence.
	Replace bool
}

// PersistenceAdmission reserves an authenticated episode before provider mutation.
type PersistenceAdmission func(context.Context, *alert.Alert) (PersistenceReceipt, error)
