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
	"sync"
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
	activeIndex = []byte("active-v2")
	quarantine  = []byte("invalid-timers-v2")
	counts      = []byte("wait-count-v2")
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
	Occurrence, Sequence uint64
	// ResolvedAt is authoritative source evidence for a replayed clear.
	ResolvedAt                  time.Time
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
	Watermark           uint64
	WatermarkHash       [32]byte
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
	Rule                   string
	Revision               int64
	FirstSeen, QualifiedAt time.Time
	Audit                  *Release
}

// Store serializes transitions and keeps outbound commands in the same transaction.
type Store struct {
	db          *bolt.DB
	epoch, path string
	limit       int
	cursorMu    sync.Mutex
	cursor      []byte
}

// Open requires explicit first-use initialization. Reopen never recreates lost state.
func Open(path string, create bool, limit int) (*Store, error) {
	if limit <= 0 {
		return nil, ErrInvalid
	}
	initialized := false
	if create {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err != nil {
			return nil, err
		}
		defer func() {
			if !initialized {
				_ = os.Remove(path)
			}
		}()
		if err = f.Close(); err != nil {
			return nil, err
		}
	} else if st, err := os.Stat(path); err != nil {
		return nil, err
	} else if st.Size() == 0 {
		return nil, ErrInvalid
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{rows, due, queue, audits, activeIndex, quarantine, counts} {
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
	initialized = true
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
	if r.State == Verifying || r.ValidUntil.Before(when) {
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
	if old.State == "" {
		if err := s.reserveRecord(tx.Bucket(rows)); err != nil {
			return err
		}
	}
	counter := tx.Bucket(counts)
	if !waiting(old.State) && waiting(r.State) {
		if counter.Sequence() >= uint64(s.limit) {
			return ErrCapacity
		}
		if _, err := counter.NextSequence(); err != nil {
			return err
		}
	} else if waiting(old.State) && !waiting(r.State) {
		if counter.Sequence() == 0 {
			return ErrConflict
		}
		if err := counter.SetSequence(counter.Sequence() - 1); err != nil {
			return err
		}
	}
	index := tx.Bucket(due)
	if waiting(old.State) {
		if err := index.Delete(old.timer()); err != nil {
			return err
		}
		if old.State == Verifying {
			old.State = Pending
			if err := index.Delete(old.timer()); err != nil {
				return err
			}
		}
	}
	if waiting(r.State) {
		if err := index.Put(r.timer(), []byte{1}); err != nil {
			return err
		}
	}
	if r.State == Discarded || r.State == Immediate {
		r.Payload = nil
		r.Policy = Policy{}
	}
	a := tx.Bucket(activeIndex)
	if waiting(r.State) || r.State == Qualified && !r.Clear {
		if err := a.Put(r.Key.bytes(), []byte{1}); err != nil {
			return err
		}
	} else if err := a.Delete(r.Key.bytes()); err != nil {
		return err
	}
	return put(tx.Bucket(rows), r.Key.bytes(), r)
}
func waiting(state State) bool { return state == Pending || state == Verifying }

func enqueue(tx *bolt.Tx, r *Row, now time.Time, audit *Release) error {
	id := uuid.NewString()
	d := Delivery{Event: r.Event, ID: id, Rule: r.Policy.Rule, Revision: r.Policy.Revision, FirstSeen: r.FirstSeen, QualifiedAt: now, Audit: audit}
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
	content := e
	content.Continuous = false
	raw, err := json.Marshal(content)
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
			if r.State != "" && r.State != Discarded && r.State != Verifying && r.State != Immediate {
				return ErrConflict
			}
			r, err = s.admit(e, p, now, hash)
			if err != nil {
				return err
			}
		} else {
			if e.Sequence < max(r.Sequence, r.Watermark) {
				return ErrStale
			}
			if e.Sequence == r.Watermark && hash != r.WatermarkHash {
				return ErrConflict
			}
			if e.Sequence == r.Sequence && hash != r.Hash {
				return ErrConflict
			}
			if r.State == Immediate {
				result = Immediate
				if e.Clear && !r.Clear {
					r.Event = e
					r.Hash = hash
					return s.save(tx, old, r)
				}
				return nil
			}
			if r.State == Discarded || r.Clear {
				if !e.Clear {
					return ErrStale
				}
				result = r.State
				return nil
			}
			if r.State == Verifying {
				if !now.Before(r.ValidUntil) {
					return ErrStale
				}
				if !e.Continuous && !e.Clear {
					r.Watermark = e.Sequence
					r.WatermarkHash = hash
					result = Verifying
					return s.save(tx, old, r)
				}
				if e.Clear {
					if e.Continuous && (e.ResolvedAt.IsZero() || e.ResolvedAt.Before(r.FirstSeen)) {
						return ErrInvalid
					}
					if e.Continuous && e.ResolvedAt.After(r.Deadline) {
						if e.ResolvedAt.After(now) {
							return ErrInvalid
						}
						if err := enqueue(tx, &r, r.Deadline, nil); err != nil {
							return err
						}
					} else {
						r.State = Discarded
					}
				} else {
					if !e.ValidUntil.After(now) {
						return ErrStale
					}
					r.Epoch = s.epoch
					r.State = Pending
					r.Event = e
				}
				r.Watermark = 0
				r.WatermarkHash = [32]byte{}
			} else if e.Sequence == r.Sequence {
				result = r.State
				return nil
			}
			if now.Before(r.FirstSeen) && !e.Clear && r.State == Pending {
				return ErrInvalid
			}
			if err := transition(tx, &r, e, hash, now); err != nil {
				return err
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

func (s *Store) admit(e Event, p Policy, now time.Time, hash [32]byte) (Row, error) {
	r := Row{Event: e, FirstSeen: now, Epoch: s.epoch, Hash: hash, State: Immediate}
	if !p.Types.Allows(e.Source) || !p.CanConfirm || p.Seconds == 0 || e.Critical && p.CriticalSeconds == 0 {
		return r, nil
	}
	if e.Clear {
		return Row{}, ErrStale
	}
	if p.Seconds < 1 || p.Seconds > 7200 || p.CriticalSeconds < 0 || p.CriticalSeconds > 7200 || !e.ValidUntil.After(now) || p.Revision <= 0 || len(p.Rule) == 0 || len(p.Rule) > 256 {
		return Row{}, ErrInvalid
	}
	seconds := p.Seconds
	if e.Critical {
		seconds = min(seconds, p.CriticalSeconds)
	}
	r.Deadline = now.Add(time.Duration(seconds) * time.Second)
	r.Policy = p
	r.State = Pending
	return r, nil
}

func transition(tx *bolt.Tx, r *Row, e Event, hash [32]byte, now time.Time) error {
	if err := advance(tx, r, now, e.Clear); err != nil {
		return err
	}
	r.Event = e
	r.Hash = hash
	switch r.State {
	case Pending:
		if e.Clear {
			r.State = Discarded
			return nil
		}
		if !e.ValidUntil.After(now) {
			return ErrStale
		}
		if e.Critical {
			deadline := r.FirstSeen.Add(time.Duration(r.Policy.CriticalSeconds) * time.Second)
			if deadline.Before(r.Deadline) {
				r.Deadline = deadline
			}
			if !r.Deadline.After(now) {
				return enqueue(tx, r, now, nil)
			}
		}
	case Qualified, Accepted:
		if e.Clear {
			return enqueue(tx, r, now, nil)
		}
	}
	return nil
}

// Advance processes a bounded batch and reports quarantined entries after commit.
func (s *Store) Advance(now time.Time) error {
	var diagnostic error
	err := s.db.Update(func(tx *bolt.Tx) error {
		index := tx.Bucket(due)
		for range 128 {
			k, _ := index.Cursor().First()
			if k == nil || len(k) >= 9 && binary.BigEndian.Uint64(k) > uint64(now.UnixNano()) {
				break
			}
			k = bytes.Clone(k)
			var key Key
			var old Row
			var err error
			if len(k) < 9 || json.Unmarshal(k[8:], &key) != nil {
				err = ErrInvalid
			} else {
				old, err = s.load(tx, key)
				original := old
				if original.State == Verifying {
					original.State = Pending
				}
				if err == nil && (!waiting(old.State) || !bytes.Equal(old.timer(), k) && !bytes.Equal(original.timer(), k)) {
					err = ErrConflict
				}
			}
			if err != nil {
				diagnostic = err
				if err := tx.Bucket(quarantine).Put(k, []byte(err.Error())); err != nil {
					return err
				}
				if err := index.Delete(k); err != nil {
					return err
				}
				continue
			}
			r := old
			if r.State == Verifying && !now.Before(r.ValidUntil) {
				r.State = Discarded
			}
			if err := advance(tx, &r, now, false); err != nil {
				return err
			}
			if err := s.save(tx, old, r); err != nil {
				return err
			}
		}
		return nil
	})
	return errors.Join(err, diagnostic)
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
		if err := s.reserveRecord(b); err != nil {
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
		prefix, _ := json.Marshal(scope)
		prefix = append(append([]byte(`{"Scope":`), prefix...), ',')
		c := tx.Bucket(activeIndex).Cursor()
		for k, _ := c.Seek(prefix); bytes.HasPrefix(k, prefix); k, _ = c.Next() {
			var key Key
			if err := json.Unmarshal(k, &key); err != nil {
				return err
			}
			r, err := s.load(tx, key)
			if err != nil {
				return err
			}
			if r.Scope != scope {
				return ErrConflict
			}
			result = append(result, r)
		}
		return nil
	})
	return result, err
}

// Outbox rotates across resources and never returns a clear ahead of its firing.
func (s *Store) Outbox(limit int) ([]Delivery, error) {
	if limit <= 0 {
		return nil, ErrInvalid
	}
	s.cursorMu.Lock()
	defer s.cursorMu.Unlock()
	var result []Delivery
	var next []byte
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(queue)
		c := b.Cursor()
		k, v := c.Seek(s.cursor)
		if k != nil && bytes.Equal(k, s.cursor) {
			k, v = c.Next()
		}
		if k == nil {
			k, v = c.First()
		}
		start := bytes.Clone(k)
		for k != nil {
			var d Delivery
			if err := read(v, &d); err != nil {
				return err
			}
			r, err := s.load(tx, d.Key)
			if err != nil {
				return err
			}
			if d.ID == r.Head {
				next = bytes.Clone(k)
				result = append(result, d)
				if r.Tail != "" && len(result) < limit {
					var clear Delivery
					if err := read(b.Get([]byte(r.Tail)), &clear); err != nil {
						return err
					}
					result = append(result, clear)
				}
				if len(result) == limit {
					break
				}
			}
			k, v = c.Next()
			if k == nil {
				k, v = c.First()
			}
			if bytes.Equal(start, k) {
				break
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.cursor = next
	return result, nil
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
