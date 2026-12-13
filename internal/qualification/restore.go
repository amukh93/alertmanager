// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"bytes"
	"time"

	bolt "go.etcd.io/bbolt"
)

// restore marks pending waits in bounded batches before exposing the store.
// Already verifying rows keep their original window across repeated crashes.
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
				if err := read(tx.Bucket(rows).Get(key), &r); err != nil {
					return err
				}
				if !bytes.Equal(key, r.Key.bytes()) {
					return ErrConflict
				}
				if r.State != Pending {
					continue
				}
				next := r
				next.State = Verifying
				next.VerifyBy = now.Add(2 * time.Minute)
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
