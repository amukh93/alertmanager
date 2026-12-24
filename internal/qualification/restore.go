// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"bytes"
	"time"

	bolt "go.etcd.io/bbolt"
)

// restore marks pending waits in bounded batches before exposing the store.
// A verification window can only shrink across repeated crashes.
func (s *Store) restore(now time.Time) error {
	var after []byte
	for {
		var batch [][]byte
		err := s.db.Update(func(tx *bolt.Tx) error {
			c := tx.Bucket(activeIndex).Cursor()
			k, _ := c.Seek(after)
			if after != nil && bytes.Equal(k, after) {
				k, _ = c.Next()
			}
			for ; k != nil && len(batch) < 64; k, _ = c.Next() {
				batch = append(batch, bytes.Clone(k))
			}
			for _, key := range batch {
				var r Row
				if err := read(tx.Bucket(rows).Get(key), &r); err != nil || !bytes.Equal(key, r.Key.bytes()) {
					if err := quarantineActive(tx, key); err != nil {
						return err
					}
					continue
				}
				if r.vmBound() && r.State == Discarded && r.Head == "" && r.Tail == "" {
					if r.RetireAfter.IsZero() {
						// Legacy rows have no trustworthy local discard timestamp.
						r.RetireAfter = now.Add(vmRetention)
						if err := put(tx.Bucket(rows), key, r); err != nil {
							return err
						}
					} else if !now.Before(r.RetireAfter) {
						if err := s.retireVM(tx, r); err != nil {
							return err
						}
						continue
					}
				}
				if r.vmBound() {
					s.vmBound.Store(r.Key, r.vmHint())
				}
				if r.State != Pending && (r.State != Verifying || r.StartsAt.IsZero()) {
					continue
				}
				next := r
				next.State = Verifying
				next.VerifyBy = now.Add(refreshWindow)
				if r.State == Verifying && r.VerifyBy.Before(next.VerifyBy) {
					next.VerifyBy = r.VerifyBy
				}
				if !r.StartsAt.IsZero() {
					// Recovery must not revive a wait that would already have expired
					// had the timer worker run before shutdown.
					if cutoff := r.Deadline.Add(refreshWindow); cutoff.Before(next.VerifyBy) {
						next.VerifyBy = cutoff
					}
				}
				if r.State == Verifying && !next.VerifyBy.Before(r.VerifyBy) {
					continue
				}
				if err := s.save(tx, r, next); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil || len(batch) < 64 {
			return err
		}
		after = batch[len(batch)-1]
	}
}

// quarantineActive preserves the original record and fences the resource.
// Its timer is independently quarantined by Advance if encountered.
func quarantineActive(tx *bolt.Tx, key []byte) error {
	index := tx.Bucket(activeIndex)
	if held(State(index.Get(key))) {
		b := tx.Bucket(counts)
		if b.Sequence() > 0 {
			if err := b.SetSequence(b.Sequence() - 1); err != nil {
				return err
			}
		}
	}
	if err := tx.Bucket(quarantine).Put(key, []byte("invalid active record")); err != nil {
		return err
	}
	return index.Delete(key)
}

// Diagnostics exposes persistent recovery faults independently of healthy work.
func (s *Store) Diagnostics() error {
	return s.db.View(func(tx *bolt.Tx) error {
		if k, _ := tx.Bucket(quarantine).Cursor().First(); k != nil {
			return ErrInvalid
		}
		return nil
	})
}

// CheckOrdinaryRelease refuses journals owned by the experimental delivery
// worker. Never drain or discard their obligations at ordinary startup.
func (s *Store) CheckOrdinaryRelease() error {
	return s.db.View(func(tx *bolt.Tx) error {
		if k, _ := tx.Bucket(queue).Cursor().First(); k != nil {
			return ErrConflict
		}
		return tx.Bucket(rows).ForEach(func(k, v []byte) error {
			var row Row
			if err := read(v, &row); err != nil || !bytes.Equal(k, row.Key.bytes()) {
				return ErrInvalid
			}
			if row.Head != "" || row.Tail != "" {
				return ErrConflict
			}
			switch row.State {
			case Pending, Verifying, Discarded:
				return nil
			}
			return ErrConflict
		})
	})
}
