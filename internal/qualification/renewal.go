// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"time"

	bolt "go.etcd.io/bbolt"
)

// PriorOccurrence requests authoritative reconciliation before a refire.
// Drain the VMAlert supersession marker, or reconcile an explicit source
// clear for other adapters. Retry the new firing only after acknowledgment.
type PriorOccurrence struct {
	Occurrence uint64
	State      State
}

func (p *PriorOccurrence) Error() string { return "prior occurrence requires reconciliation" }
func (p *PriorOccurrence) Unwrap() error { return ErrConflict }

type mark struct {
	confirmed            time.Time
	occurrence, sequence uint64
	hash                 [32]byte
}

// renew runs under the store lock. Only durable transitions use the writer.
func (s *Store) renew(e Event, hash [32]byte, now time.Time) (State, error) {
	if e.Clear {
		return "", nil
	}
	r, ok := s.hot[e.Key]
	if !ok {
		err := s.db.View(func(tx *bolt.Tx) error {
			var err error
			r, err = s.load(tx, e.Key)
			return err
		})
		if err != nil {
			return "", err
		}
	}
	if r.State != "" && r.StartsAt.IsZero() != e.StartsAt.IsZero() {
		return "", ErrConflict
	}
	if r.Occurrence != e.Occurrence || r.Clear {
		return "", nil
	}
	if e.Sequence < max(r.Sequence, r.Watermark) {
		return "", ErrStale
	}
	if e.Sequence == r.Sequence && r.Hash != hash || e.Sequence == r.Watermark && r.WatermarkHash != hash {
		return "", ErrConflict
	}
	if e.Continuous && e.ConfirmedAt.Before(r.LastConfirmed) {
		return "", ErrStale
	}
	if e.Continuous && e.ConfirmedAt.After(r.LastConfirmed) {
		r.LastConfirmed = e.ConfirmedAt
	}
	switch r.State {
	case Pending:
		if r.Permit {
			return "", nil
		}
		if now.Before(r.FirstSeen) || !now.Before(r.Deadline) || !now.Before(r.ValidUntil) || e.Critical && r.FirstSeen.Add(time.Duration(r.Policy.CriticalSeconds)*time.Second).Before(r.Deadline) {
			return "", nil
		}
		r.Event = e
		r.Hash = hash
		s.hot[r.Key] = r
	case Verifying, Unverified:
		if !e.StartsAt.IsZero() {
			return "", nil
		}
		if e.Continuous {
			return "", nil
		}
		s.marks[r.Key] = mark{r.LastConfirmed, e.Occurrence, e.Sequence, hash}
	case Qualified, Accepted:
		s.marks[r.Key] = mark{r.LastConfirmed, e.Occurrence, e.Sequence, hash}
	default:
		return "", nil
	}
	return r.State, nil
}
