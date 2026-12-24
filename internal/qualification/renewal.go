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
func (s *Store) renew(e Event, hash [32]byte, now time.Time, ordinaryRelease bool) (State, error) {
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
		// Only a refresh still valid after the deadline can replay as
		// a release following restart. Flush these before acknowledging.
		if ordinaryRelease && e.ValidUntil.After(r.Deadline) && e.Sequence > r.Sequence {
			r.checkpoint = true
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

// checkpointRefreshes commits overlapping VMAlert renewals once per HTTP batch.
// A renewal changes only the row payload. Ownership, counters and timers stay
// unchanged. Failed commits leave the flags set for the sender's retry.
func (s *Store) checkpointRefreshes(batch []sample) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var dirty []Key
	for _, item := range batch {
		if s.hot[item.key].checkpoint {
			dirty = append(dirty, item.key)
		}
	}
	if len(dirty) == 0 {
		return nil
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		for _, key := range dirty {
			if err := put(tx.Bucket(rows), key.bytes(), s.hot[key]); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	for _, key := range dirty {
		row := s.hot[key]
		row.checkpoint = false
		s.hot[key] = row
	}
	return nil
}
