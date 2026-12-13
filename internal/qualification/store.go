// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

// Package qualification owns local alert waits independently of the OSCAR owner.
package qualification

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"
)

// State identifies the next owner of a source operation.
type State string

const (
	Immediate State = "immediate"
	Pending   State = "pending"
	Verifying State = "verifying"
	Qualified State = "qualified"
	Accepted  State = "accepted"
	Discarded State = "discarded"
)

var (
	ErrDenied   = errors.New("qualification release denied")
	ErrStale    = errors.New("stale occurrence or sequence")
	ErrConflict = errors.New("qualification conflict")
	ErrCapacity = errors.New("qualification capacity reached")
	ErrInvalid  = errors.New("invalid qualification input")
	rows        = []byte("episodes-v1")
	due         = []byte("deadlines-v1")
	queue       = []byte("delivery-v1")
	audits      = []byte("release-v1")
)

// Key contains authenticated routing identity, never a severity fingerprint.
type Key struct{ Scope, Producer, Resource string }

func (k Key) bytes() []byte { data, _ := json.Marshal(k); return data }
func (k Key) valid() bool {
	for _, s := range []string{k.Scope, k.Producer, k.Resource} {
		if strings.TrimSpace(s) == "" || len(s) > 1024 || !utf8.ValidString(s) {
			return false
		}
	}
	return true
}

// Event contains a validated, ordered projection. Only an adapter can attest continuity.
type Event struct {
	Source Source
	Key
	Occurrence, Sequence        uint64
	Clear, Continuous, Critical bool
	ValidUntil                  time.Time
	Payload                     []byte
}

// Policy is selected by the trusted adapter for the first event of an occurrence.
type Policy struct {
	Types           TypeFilter `json:"-"`
	CanConfirm      bool
	Revision        int64
	Seconds         int
	Rule            string
	CriticalSeconds int
}

// Row is the native projection for a single logical resource.
type Row struct {
	Event
	Policy              Policy
	State               State
	FirstSeen, Deadline time.Time
	Epoch               string
	Head, Tail          string
	Hash                [32]byte
}

// Remaining returns the bounded countdown at the supplied server time.
func (r Row) Remaining(now time.Time) time.Duration {
	return max(0, min(r.Deadline.Sub(now), r.Deadline.Sub(r.FirstSeen)))
}

// Release describes a permission-checked operator command.
type Release struct {
	Key
	Occurrence             uint64
	Revision               int64
	Actor, Reason, Request string
	Authorized             bool
}

// Delivery is an immutable command retained until durable downstream acceptance.
type Delivery struct {
	Event
	ID                     string
	FirstSeen, QualifiedAt time.Time
	Audit                  *Release
}

// Store serializes transitions and keeps outbound commands in the same transaction.
type Store struct {
	db          *bolt.DB
	epoch, path string
	limit       int
}

// Open requires explicit first-use initialization. Reopen never recreates lost state.
func Open(path string, create bool, limit int) (*Store, error) {
	if limit <= 0 {
		return nil, ErrInvalid
	}
	if create {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err != nil {
			return nil, err
		}
		if err = f.Close(); err != nil {
			return nil, err
		}
	} else if st, err := os.Stat(path); err != nil || st.Size() == 0 {
		return nil, ErrInvalid
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{rows, due, queue, audits} {
			if create {
				if _, e := tx.CreateBucket(name); e != nil {
					return e
				}
			} else if tx.Bucket(name) == nil {
				return ErrInvalid
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, epoch: uuid.NewString(), path: path, limit: limit}, nil
}

// Close releases the exclusive volume lock.
func (s *Store) Close() error { return s.db.Close() }

func put(b *bolt.Bucket, k []byte, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	return b.Put(k, append(sum[:], data...))
}
func read(raw []byte, v any) error {
	if len(raw) < 32 {
		return ErrInvalid
	}
	sum := sha256.Sum256(raw[32:])
	if !bytes.Equal(raw[:32], sum[:]) {
		return ErrInvalid
	}
	return json.Unmarshal(raw[32:], v)
}
func (r Row) timer() []byte {
	when := r.Deadline
	if r.ValidUntil.Before(when) {
		when = r.ValidUntil
	}
	return append(binary.BigEndian.AppendUint64(nil, uint64(when.UnixNano())), r.Key.bytes()...)
}
func (s *Store) load(tx *bolt.Tx, k Key) (Row, error) {
	var r Row
	if raw := tx.Bucket(rows).Get(k.bytes()); raw != nil {
		if err := read(raw, &r); err != nil {
			return r, err
		}
		if r.Key != k {
			return r, ErrConflict
		}
		if r.State == Pending && r.Epoch != s.epoch {
			r.State = Verifying
		}
	}
	return r, nil
}
func (s *Store) save(tx *bolt.Tx, old, r Row) error {
	bucket := tx.Bucket(rows)
	wasActive := old.State != "" && old.State != Discarded
	if !wasActive && r.State != Discarded {
		if _, err := bucket.NextSequence(); err != nil {
			return err
		}
	} else if wasActive && r.State == Discarded {
		if bucket.Sequence() == 0 {
			return ErrConflict
		}
		if err := bucket.SetSequence(bucket.Sequence() - 1); err != nil {
			return err
		}
	}
	index := tx.Bucket(due)
	if old.State == Pending || old.State == Verifying {
		if err := index.Delete(old.timer()); err != nil {
			return err
		}
	}
	if r.State == Pending {
		if err := index.Put(r.timer(), []byte{1}); err != nil {
			return err
		}
	}
	if r.State == Discarded {
		r.Payload = nil
		r.Policy = Policy{}
	}
	return put(tx.Bucket(rows), r.Key.bytes(), r)
}
func enqueue(tx *bolt.Tx, r *Row, now time.Time, audit *Release) error {
	id := uuid.NewString()
	d := Delivery{Event: r.Event, ID: id, FirstSeen: r.FirstSeen, QualifiedAt: now, Audit: audit}
	if r.Head == "" {
		r.Head = id
	} else if r.Clear && r.Tail == "" {
		r.Tail = id
	} else {
		return ErrConflict
	}
	r.State = Qualified
	return put(tx.Bucket(queue), []byte(id), d)
}
func advance(tx *bolt.Tx, r *Row, now time.Time, clear bool) error {
	if r.State != Pending {
		return nil
	}
	if !r.ValidUntil.After(r.Deadline) && !r.ValidUntil.After(now) {
		r.State = Discarded
		return nil
	}
	if now.After(r.Deadline) || now.Equal(r.Deadline) && !clear {
		return enqueue(tx, r, r.Deadline, nil)
	}
	return nil
}

// Observe serializes source acceptance with expiry, qualification and operator release.
func (s *Store) Observe(e Event, p Policy, now time.Time) (State, error) {
	if !e.Source.VerifiedScrape || e.Source.Type != "vmalert" {
		return Immediate, nil
	}
	if !e.Key.valid() || e.Occurrence == 0 || e.Sequence == 0 || len(e.Payload) > 128<<10 || now.IsZero() {
		return "", ErrInvalid
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(raw)
	var result State
	err = s.db.Update(func(tx *bolt.Tx) error {
		old, err := s.load(tx, e.Key)
		if err != nil {
			return err
		}
		r := old
		if e.Occurrence < r.Occurrence {
			return ErrStale
		}
		if e.Occurrence > r.Occurrence {
			if r.State != "" && r.State != Discarded {
				return ErrConflict
			}
			if !p.Types.Allows(e.Source) || !p.CanConfirm || p.Seconds == 0 || e.Critical && p.CriticalSeconds == 0 {
				result = Immediate
				return nil
			}
			if e.Clear {
				return ErrStale
			}
			if p.Seconds < 1 || p.Seconds > 7200 || p.CriticalSeconds < 0 || p.CriticalSeconds > 7200 || !e.ValidUntil.After(now) {
				return ErrInvalid
			}
			if tx.Bucket(rows).Sequence() >= uint64(s.limit) {
				return ErrCapacity
			}
			seconds := p.Seconds
			if e.Critical {
				seconds = min(seconds, p.CriticalSeconds)
			}
			r = Row{Event: e, Policy: p, FirstSeen: now, Deadline: now.Add(time.Duration(seconds) * time.Second), Epoch: s.epoch, Hash: hash, State: Pending}
		} else {
			if e.Sequence < r.Sequence {
				return ErrStale
			}
			if e.Sequence == r.Sequence {
				if hash != r.Hash {
					return ErrConflict
				}
				result = r.State
				return nil
			}
			if r.State == Discarded || r.Clear {
				if !e.Clear {
					return ErrStale
				}
				result = r.State
				return nil
			}
			if now.Before(r.FirstSeen) {
				return ErrInvalid
			}
			if r.State == Verifying {
				if !e.Continuous && !e.Clear {
					result = Verifying
					r.Sequence = e.Sequence
					r.Hash = hash
					return s.save(tx, old, r)
				}
				if e.Clear {
					r.State = Discarded
				} else {
					if !e.ValidUntil.After(now) {
						return ErrStale
					}
					r.Epoch = s.epoch
					r.State = Pending
					r.Event = e
				}
			}
			if err := advance(tx, &r, now, e.Clear); err != nil {
				return err
			}
			r.Event = e
			r.Hash = hash
			switch r.State {
			case Pending:
				if e.Clear {
					r.State = Discarded
				} else {
					if !e.ValidUntil.After(now) {
						return ErrStale
					}
					if e.Critical {
						deadline := r.FirstSeen.Add(time.Duration(r.Policy.CriticalSeconds) * time.Second)
						if deadline.Before(r.Deadline) {
							r.Deadline = deadline
						}
						if !r.Deadline.After(now) {
							if err := enqueue(tx, &r, now, nil); err != nil {
								return err
							}
						}
					}
				}
			case Qualified, Accepted:
				if e.Clear {
					if err := enqueue(tx, &r, now, nil); err != nil {
						return err
					}
				}
			}
		}
		result = r.State
		return s.save(tx, old, r)
	})
	if err != nil {
		return "", err
	}
	return result, nil
}

// Advance processes a bounded batch of due transitions in deadline order.
func (s *Store) Advance(now time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		for range 128 {
			k, _ := tx.Bucket(due).Cursor().First()
			if k == nil {
				return nil
			}
			if len(k) < 9 {
				return ErrInvalid
			}
			if binary.BigEndian.Uint64(k) > uint64(now.UnixNano()) {
				return nil
			}
			var key Key
			if err := json.Unmarshal(k[8:], &key); err != nil {
				return err
			}
			old, err := s.load(tx, key)
			if err != nil {
				return err
			}
			if !bytes.Equal(old.timer(), k) {
				return ErrConflict
			}
			r := old
			if err := advance(tx, &r, now, false); err != nil {
				return err
			}
			if err := s.save(tx, old, r); err != nil {
				return err
			}
		}
		return nil
	})
}

// Release audits an operator decision atomically with the normal handoff.
func (s *Store) Release(cmd Release, now time.Time) error {
	if !cmd.Authorized || !cmd.Key.valid() || strings.TrimSpace(cmd.Actor) == "" || strings.TrimSpace(cmd.Reason) == "" || strings.TrimSpace(cmd.Request) == "" || len(cmd.Request) > 128 || len(cmd.Actor) > 256 || len(cmd.Reason) > 1024 {
		return ErrDenied
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(audits)
		id, _ := json.Marshal([]string{cmd.Scope, cmd.Actor, cmd.Request})
		if data := b.Get(id); data != nil {
			var past Release
			if err := read(data, &past); err != nil {
				return err
			}
			if past != cmd {
				return ErrConflict
			}
			return nil
		}
		old, err := s.load(tx, cmd.Key)
		if err != nil {
			return err
		}
		if old.State != Pending || old.Occurrence != cmd.Occurrence || old.Policy.Revision != cmd.Revision || now.Before(old.FirstSeen) || !old.ValidUntil.After(now) || !old.Deadline.After(now) {
			return ErrStale
		}
		next := old
		if err := enqueue(tx, &next, now, &cmd); err != nil {
			return err
		}
		if err := put(b, id, cmd); err != nil {
			return err
		}
		return s.save(tx, old, next)
	})
}

// Active returns pending and not-yet-accepted projections in the caller's scope.
func (s *Store) Active(scope string) ([]Row, error) {
	var result []Row
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(rows).ForEach(func(k, v []byte) error {
			var key Key
			if err := json.Unmarshal(k, &key); err != nil {
				return err
			}
			if key.Scope != scope {
				return nil
			}
			r, err := s.load(tx, key)
			if err != nil {
				return err
			}
			if r.State == Pending || r.State == Verifying || r.State == Qualified && !r.Clear {
				result = append(result, r)
			}
			return nil
		})
	})
	return result, err
}

// Outbox returns pending deliveries. A queued clear follows its firing in the same batch.
func (s *Store) Outbox(limit int) ([]Delivery, error) {
	var result []Delivery
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(queue)
		c := b.Cursor()
		for k, v := c.First(); k != nil && len(result) < limit; k, v = c.Next() {
			var d Delivery
			if err := read(v, &d); err != nil {
				return err
			}
			r, err := s.load(tx, d.Key)
			if err != nil {
				return err
			}
			if d.ID != r.Head {
				continue
			}
			result = append(result, d)
			if r.Tail != "" {
				var clear Delivery
				if err := read(b.Get([]byte(r.Tail)), &clear); err != nil {
					return err
				}
				result = append(result, clear)
			}
		}
		return nil
	})
	return result, err
}

// Ack retires only the exact head command, preserving accepted routing through clear.
func (s *Store) Ack(id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(queue)
		raw := b.Get([]byte(id))
		if raw == nil {
			return nil
		}
		var d Delivery
		if err := read(raw, &d); err != nil {
			return err
		}
		old, err := s.load(tx, d.Key)
		if err != nil {
			return err
		}
		if old.Head != id || d.ID != id || old.Occurrence != d.Occurrence {
			return ErrConflict
		}
		next := old
		next.Head = old.Tail
		next.Tail = ""
		if next.Head == "" {
			next.State = Accepted
			if d.Clear {
				next.State = Discarded
			}
		}
		if err := b.Delete([]byte(id)); err != nil {
			return err
		}
		return s.save(tx, old, next)
	})
}
