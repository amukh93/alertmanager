// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"encoding/hex"
	"errors"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/prometheus/alertmanager/config"
)

// ValidatePin checks external publication evidence without touching a volume.
func ValidatePin(pin Receipt) error {
	if pin.Revision == 0 {
		_, baseline, err := prepare(pin.Binding, 0, "", Selection{[]string{}, []string{}, []config.PersistenceRule{}})
		if err != nil || pin != baseline.Receipt {
			return ErrInvalid
		}
		return nil
	}
	if !(Key{pin.Scope, pin.Producer, pin.Group}).valid() || pin.Revision < 0 || !validRequest(pin.RequestID) || len(pin.Digest) != 64 || strings.ToLower(pin.Digest) != pin.Digest {
		return ErrInvalid
	}
	if _, err := hex.DecodeString(pin.Digest); err != nil {
		return ErrInvalid
	}
	return nil
}

// SelectPin handles a lost publication reply. The owner permits only the
// confirmed state and its exact in-flight successor. OpenPinned checks again
// under the exclusive writer lock before restoring timers.
func SelectPin(path string, confirmed Receipt, pending *Receipt) (Receipt, error) {
	if ValidatePin(confirmed) != nil || pending != nil && (ValidatePin(*pending) != nil || pending.Binding != confirmed.Binding || pending.Revision != confirmed.Revision+1 || pending.RequestID == confirmed.RequestID) {
		return Receipt{}, ErrInvalid
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{ReadOnly: true, Timeout: time.Second})
	if err != nil {
		return Receipt{}, err
	}
	actual, err := (&Store{db: db}).InspectPublication()
	if err = errors.Join(err, db.Close()); err != nil {
		return Receipt{}, err
	}
	if actual == confirmed {
		return confirmed, nil
	}
	if pending != nil && actual == *pending {
		return *pending, nil
	}
	return Receipt{}, ErrConflict
}
