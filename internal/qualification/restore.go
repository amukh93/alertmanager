// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"time"

	bolt "go.etcd.io/bbolt"
)

// restore starts a verification window independently of the original lease.
// Repeated crashes must not extend a verification window already in progress.
func (s *Store) restore(tx *bolt.Tx, now time.Time) error {
	var pending []Row
	err := tx.Bucket(activeIndex).ForEach(func(k, _ []byte) error {
		var r Row
		if err := read(tx.Bucket(rows).Get(k), &r); err != nil {
			return err
		}
		if r.State != Pending {
			return nil
		}
		pending = append(pending, r)
		return nil
	})
	if err != nil {
		return err
	}
	for _, r := range pending {
		next := r
		next.State = Verifying
		next.VerifyBy = now.Add(2 * time.Minute)
		if err := s.save(tx, r, next); err != nil {
			return err
		}
	}
	return nil
}
