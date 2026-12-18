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
	Ready    func() bool
	Accept   func(*alert.Alert) error
	Complete func(*alert.Alert) error
}

// PersistenceAdmission reserves an authenticated episode before provider mutation.
type PersistenceAdmission func(context.Context, *alert.Alert) (PersistenceReceipt, error)
