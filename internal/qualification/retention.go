// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"bytes"
	"encoding/json"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Retire removes a terminal fence only after the trusted adapter has durably
// rejected all future replays through this occurrence. Never infer this from age.
func (s *Store) Retire(key Key, through uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.db.Update(func(tx *bolt.Tx) error {
		r, err := s.load(tx, key)
		if err != nil {
			return err
		}
		if r.State == "" {
			return nil
		}
		if r.Occurrence != through || r.State != Discarded && r.State != Unverified {
			return ErrConflict
		}
		if r.State == Unverified {
			b := tx.Bucket(counts)
			if b.Sequence() == 0 {
				return ErrConflict
			}
			if err := b.SetSequence(b.Sequence() - 1); err != nil {
				return err
			}
		}
		if err := tx.Bucket(activeIndex).Delete(key.bytes()); err != nil {
			return err
		}
		tx.OnCommit(func() { delete(s.marks, key); s.vmBound.Delete(key) })
		return removeRecord(tx.Bucket(rows), key.bytes())
	})
}

// RetireAudit requires an archived record and an expired command retry horizon.
// Only a trusted retention worker can supply that acknowledgment.
func (s *Store) RetireAudit(cmd Release) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.db.Update(func(tx *bolt.Tx) error {
		id, _ := json.Marshal([]string{cmd.Scope, cmd.Actor, cmd.Request})
		b := tx.Bucket(audits)
		raw := b.Get(id)
		if raw == nil {
			return nil
		}
		var stored Release
		if err := read(raw, &stored); err != nil {
			return err
		}
		if cmd != stored {
			return ErrConflict
		}
		return removeRecord(b, id)
	})
}

func removeRecord(b *bolt.Bucket, key []byte) error {
	if b.Sequence() == 0 {
		return ErrConflict
	}
	if err := b.Delete(key); err != nil {
		return err
	}
	return b.SetSequence(b.Sequence() - 1)
}

// reserveRecord limits retained records independently of pending timers.
// Each row can have at most two outbound commands and one active index key.
func (s *Store) reserveRecord(b *bolt.Bucket) error {
	if b.Sequence() >= uint64(s.limit)*4 {
		return ErrCapacity
	}
	_, err := b.NextSequence()
	return err
}

// The direct receiver caps live leases at 24h. No queued replay sources
// are admitted. Extra time covers the complete verification window.
const vmRetention = 24*time.Hour + refreshWindow

func (s *Store) retireVM(tx *bolt.Tx, r Row) error {
	if err := tx.Bucket(activeIndex).Delete(r.Key.bytes()); err != nil {
		return err
	}
	tx.OnCommit(func() { s.vmBound.Delete(r.Key); delete(s.marks, r.Key) })
	return removeRecord(tx.Bucket(rows), r.Key.bytes())
}

// Called under mu. Neither the timer nor admission can replace a row
// between selection and deletion. Avoid a write transaction on idle ticks.
func (s *Store) sweepVM(now time.Time) error {
	var expired []Row
	var last []byte
	if err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(activeIndex).Cursor()
		k, v := c.Seek(s.retentionCursor)
		if k != nil && bytes.Equal(k, s.retentionCursor) {
			k, v = c.Next()
		}
		for i := 0; k != nil && i < 128; i++ {
			last = k
			if State(v) == Discarded {
				var r Row
				if err := read(tx.Bucket(rows).Get(k), &r); err == nil && r.vmBound() && bytes.Equal(r.Key.bytes(), k) && r.State == Discarded && r.Head == "" && r.Tail == "" && !r.RetireAfter.IsZero() && !now.Before(r.RetireAfter) {
					expired = append(expired, r)
				}
			}
			k, v = c.Next()
		}
		if k == nil {
			last = nil
		} else {
			last = bytes.Clone(last)
		}
		return nil
	}); err != nil {
		return err
	}
	s.retentionCursor = last
	if len(expired) == 0 {
		return nil
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		for _, r := range expired {
			if err := s.retireVM(tx, r); err != nil {
				return err
			}
		}
		return nil
	})
}
