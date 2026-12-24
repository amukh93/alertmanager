// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

// Package qualification owns local alert waits independently of the OSCAR owner.
package qualification

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"
)

// State identifies the next owner of a source operation.
type State string

const (
	Unverified State = "unverified"
	Immediate  State = "immediate"
	Pending    State = "pending"
	Verifying  State = "verifying"
	Qualified  State = "qualified"
	Accepted   State = "accepted"
	Discarded  State = "discarded"
)

var (
	ErrMoreDue  = errors.New("additional timers due")
	ErrDenied   = errors.New("qualification release denied")
	ErrStale    = errors.New("stale occurrence or sequence")
	ErrConflict = errors.New("qualification conflict")
	ErrCapacity = errors.New("qualification capacity reached")
	ErrInvalid  = errors.New("invalid qualification input")
	activeIndex = []byte("active-v2")
	quarantine  = []byte("invalid-timers-v2")
	counts      = []byte("wait-count-v3")
	rows        = []byte("episodes-full-labels-v2")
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
	StartsAt time.Time
	// ConfirmedAt is the trusted source evaluation time, never delivery time.
	ConfirmedAt time.Time

	Source Source
	Key
	Occurrence, Sequence uint64
	// ResolvedAt is authoritative source evidence for a replayed clear.
	ResolvedAt                  time.Time
	Clear, Continuous, Critical bool
	Superseded                  bool
	ValidUntil                  time.Time
	Payload                     []byte
}

// Policy is selected by the trusted adapter for the first event of an occurrence.
type Policy struct {
	bypassVM bool
	// Owner is resolved by the trusted intake before rule matching. Immediate
	// remains on ordinary intake through clear. Pending denotes a bound wait.
	Owner State `json:"-"`

	Types TypeFilter `json:"-"`

	Revision        int64
	Seconds         int
	Rule            string
	CriticalSeconds int
}

// Row is the native projection for a single logical resource.
type Row struct {
	checkpoint    bool // in-memory renewal still awaiting a batch commit
	Permit        bool
	RetireAfter   time.Time
	Expired       bool // Only timer expiry permits a same-start retry.
	LastConfirmed time.Time
	Event
	Policy              Policy
	State               State
	FirstSeen, Deadline time.Time
	VerifyBy            time.Time

	Head, Tail    string
	Hash          [32]byte
	Watermark     uint64
	WatermarkHash [32]byte
	SkippedEnds   skippedEnds `json:",omitempty"`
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
	Episode                string `json:",omitempty"`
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
	attached atomic.Bool
	running  atomic.Bool
	vmBound  sync.Map
	marks    map[Key]mark

	db     *bolt.DB
	path   string
	limit  int
	mu     sync.RWMutex
	hot    map[Key]Row
	closed bool

	// Inspection must never choose the next delivery batch. Both positions
	// are transient and move only under mu.
	retentionCursor  []byte
	inspectionCursor []byte
	deliveryCursor   []byte
}

// Open requires explicit first-use initialization. Reopen never recreates lost state.
func Open(path string, create bool, limit int) (*Store, error) {
	return openAt(path, create, limit, time.Now())
}

// OpenPinned verifies the independently confirmed publication before restoring
// timers, so a mismatched deployment cannot mutate another binding's waits.
func OpenPinned(path string, limit int, expected Receipt) (*Store, error) {
	return openVerified(path, false, limit, time.Now(), &expected)
}

func openAt(path string, create bool, limit int, now time.Time) (*Store, error) {
	return openVerified(path, create, limit, now, nil)
}

func openVerified(path string, create bool, limit int, now time.Time, expected *Receipt) (*Store, error) {
	if limit <= 0 {
		return nil, ErrInvalid
	}
	// Preserve partial creation for inspection. Only a new empty volume may retry.
	if create {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err != nil {
			return nil, err
		}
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
	s := &Store{db: db, path: path, limit: limit, marks: make(map[Key]mark), hot: make(map[Key]Row)}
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
	if err == nil && expected != nil {
		var actual Receipt
		actual, err = s.InspectPublication()
		if err == nil && actual != *expected {
			err = ErrConflict
		}
	}
	if err == nil && !create {
		err = s.restore(now)
	}
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the exclusive volume lock.
func (s *Store) Close() error { s.mu.Lock(); defer s.mu.Unlock(); s.closed = true; return s.db.Close() }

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
	when := r.Deadline.Add(time.Nanosecond)
	if r.State == Verifying {
		when = r.VerifyBy
	}
	return append(binary.BigEndian.AppendUint64(nil, uint64(when.UnixNano())), r.Key.bytes()...)
}
func (s *Store) load(tx *bolt.Tx, k Key) (Row, error) {
	var r Row
	if tx.Bucket(quarantine).Get(k.bytes()) != nil {
		return r, ErrInvalid
	}
	if raw := tx.Bucket(rows).Get(k.bytes()); raw != nil {
		if err := read(raw, &r); err != nil {
			return r, err
		}
		if r.Key != k {
			return r, ErrConflict
		}
		if m, ok := s.marks[k]; ok && m.occurrence == r.Occurrence && m.sequence > r.Watermark {
			r.Watermark = m.sequence
			r.WatermarkHash = m.hash
			r.LastConfirmed = m.confirmed
		}
		if h, ok := s.hot[k]; ok && h.Occurrence == r.Occurrence && r.State == Pending {
			r = h
			r.Payload = bytes.Clone(h.Payload)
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
	if !held(old.State) && held(r.State) {
		if counter.Sequence() >= uint64(s.limit) {
			return ErrCapacity
		}
		if _, err := counter.NextSequence(); err != nil {
			return err
		}
	} else if held(old.State) && !held(r.State) {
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
	}
	if waiting(r.State) {
		if err := index.Put(r.timer(), []byte{1}); err != nil {
			return err
		}
	}
	// Queue evidence belongs to the occurrence across timer expiry and
	// re-admission. A real clear or a new start ends its lifetime.
	if r.Occurrence == old.Occurrence && len(r.SkippedEnds) == 0 {
		r.SkippedEnds = old.SkippedEnds
	}
	if r.State == Discarded {
		if !r.Expired {
			r.SkippedEnds = nil
		}
		r.Permit = false
		r.Payload = nil
		r.Policy = Policy{}
	}
	a := tx.Bucket(activeIndex)
	if r.vmBound() || held(r.State) || r.State == Qualified && !r.Clear {
		if err := a.Put(r.Key.bytes(), []byte(r.State)); err != nil {
			return err
		}
	} else if err := a.Delete(r.Key.bytes()); err != nil {
		return err
	}
	tx.OnCommit(func() {
		delete(s.marks, r.Key)
		if !r.StartsAt.IsZero() {
			if r.vmBound() {
				s.vmBound.Store(r.Key, r.vmHint())
			} else {
				s.vmBound.Delete(r.Key)
			}
		}
		if r.State == Pending {
			r.checkpoint = false
			s.hot[r.Key] = r
		} else {
			delete(s.hot, r.Key)
		}
	})
	return put(tx.Bucket(rows), r.Key.bytes(), r)
}
func held(state State) bool    { return waiting(state) || state == Unverified }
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

// Observe serializes source acceptance with expiry, qualification and operator release.
// Unverified with ErrConflict means contradictory evidence was fenced durably.
// Use a pinned Owner for all subsequent events. A new policy is for first admission only.
func (s *Store) Observe(e Event, p Policy, now time.Time) (State, error) {
	return s.observeAt(e, p, now, nil, nil)
}

func (s *Store) observeAt(e Event, p Policy, now time.Time, clock func() time.Time, handoff *skippedEnds) (State, error) {
	ordinaryRelease := handoff != nil
	if p.Owner == Immediate || p.Owner == "" && (!p.Types.Allows(e.Source) || p.Seconds == 0 || e.Critical && p.CriticalSeconds == 0) {
		return Immediate, nil
	}
	if e.Continuous && !e.Clear && e.ConfirmedAt.IsZero() || e.ConfirmedAt.After(now) || (p.Owner != "" && p.Owner != Pending) || !e.Source.VerifiedScrape || e.Source.Type != "vmalert" || now.Year() < 1970 || now.Year() > 2200 || !e.Clear && (!e.ValidUntil.After(now) || e.ValidUntil.Sub(now) > 24*time.Hour) || !e.Key.valid() || e.Occurrence == 0 || e.Sequence == 0 || len(e.Payload) > 128<<10 {
		return "", ErrInvalid
	}
	e.Payload = bytes.Clone(e.Payload)
	content := e
	content.Continuous = false
	raw, err := json.Marshal(content)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(raw)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", bolt.ErrDatabaseNotOpen
	}
	// Keep the arrival timestamp for classification. Never turn a firing
	// into a clear because it waited behind another transaction.
	if clock != nil && !e.Clear && !e.ValidUntil.After(clock()) {
		return "", errExpiredInQueue
	}
	if state, err := s.renew(e, hash, now, ordinaryRelease); err != nil || state != "" {
		return state, err
	}
	var result State
	var diagnostic error
	err = s.db.Update(func(tx *bolt.Tx) error {
		old, err := s.load(tx, e.Key)
		if err != nil {
			return err
		}
		r := old
		if !e.StartsAt.IsZero() {
			if err := s.observeVM(tx, &r, e, p, now, hash, ordinaryRelease); err != nil {
				if errors.Is(err, errBypassVM) {
					if old.Head != "" || old.Tail != "" || old.State == Qualified || old.State == Accepted {
						return ErrConflict
					}
					result = Immediate
					if e.Occurrence == old.Occurrence {
						// Transfer retry evidence with ownership before removing the row.
						if handoff != nil {
							*handoff = old.SkippedEnds
						}
						if held(old.State) {
							expired := old
							expired.State = Discarded
							if err := s.save(tx, old, expired); err != nil {
								return err
							}
						}
						if err := tx.Bucket(activeIndex).Delete(old.Key.bytes()); err != nil {
							return err
						}
						tx.OnCommit(func() { s.vmBound.Delete(old.Key); delete(s.hot, old.Key) })
						return removeRecord(tx.Bucket(rows), old.Key.bytes())
					}
					if !held(old.State) {
						return nil
					}
					r = old
					r.State = Discarded
					r.RetireAfter = now.Add(vmRetention)
					return s.save(tx, old, r)
				}
				var prior *PriorOccurrence
				if !errors.As(err, &prior) || !r.Superseded || old.Superseded {
					return err
				}
				diagnostic = err
			}
			result = r.State
			return s.save(tx, old, r)
		}
		if !old.StartsAt.IsZero() {
			return ErrConflict
		}
		if e.Occurrence < r.Occurrence {
			return ErrStale
		}
		if e.Occurrence > r.Occurrence {
			if p.Owner == Pending {
				return ErrStale
			}
			if r.State != "" && r.State != Discarded {
				return &PriorOccurrence{r.Occurrence, r.State}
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
			if r.State == Discarded || r.Clear {
				if !e.Clear {
					return ErrStale
				}
				result = r.State
				return nil
			}
			if r.State == Verifying || r.State == Unverified {
				if !e.Clear && !e.Continuous {
					return ErrInvalid
				}
				if e.Continuous && e.Sequence <= r.Sequence {
					return ErrStale
				}

				if !e.Clear {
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
				if !errors.Is(err, ErrConflict) || !held(old.State) || !e.Clear {
					return err
				}
				r = old
				r.State = Unverified
				r.Watermark = e.Sequence
				r.WatermarkHash = hash
				diagnostic = ErrConflict
			}
		}
		result = r.State
		return s.save(tx, old, r)
	})
	if err != nil {
		return "", err
	}
	return result, diagnostic
}

func (s *Store) admit(e Event, p Policy, now time.Time, hash [32]byte) (Row, error) {
	r := Row{Event: e, FirstSeen: now, Hash: hash, State: Immediate}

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
	if e.Continuous {
		r.LastConfirmed = e.ConfirmedAt
	}
	r.Deadline = now.Add(time.Duration(seconds) * time.Second)
	r.Policy = p
	r.State = Pending
	return r, nil
}

func transition(tx *bolt.Tx, r *Row, e Event, hash [32]byte, now time.Time) error {
	if e.Clear {
		if e.Continuous && (e.ResolvedAt.IsZero() || e.ResolvedAt.After(now)) {
			return ErrInvalid
		}
		if e.Continuous && !r.LastConfirmed.IsZero() && !e.ResolvedAt.After(r.LastConfirmed) {
			return ErrConflict
		}
		if waiting(r.State) || r.State == Unverified {
			qualified := e.Continuous && e.ResolvedAt.After(r.Deadline)

			if !e.Continuous && now.After(r.Deadline) {
				r.State = Unverified
				r.Watermark = e.Sequence
				r.WatermarkHash = hash
				return nil
			} else if qualified {
				if err := enqueue(tx, r, r.Deadline, nil); err != nil {
					return err
				}
			} else {
				r.State = Discarded
			}
		}
		r.Event = e
		r.Hash = hash
		if r.State == Qualified || r.State == Accepted {
			return enqueue(tx, r, now, nil)
		}
		return nil
	}
	if e.Continuous && e.ConfirmedAt.After(r.LastConfirmed) {
		r.LastConfirmed = e.ConfirmedAt
	}
	if r.State == Pending && !e.Continuous && (!r.ValidUntil.After(now) || now.After(r.Deadline)) {
		r.State = Unverified
		r.Watermark = e.Sequence
		r.WatermarkHash = hash
		return nil
	}
	r.Event = e
	r.Hash = hash
	if r.State == Pending && e.Critical {
		deadline := r.FirstSeen.Add(time.Duration(r.Policy.CriticalSeconds) * time.Second)
		if deadline.Before(r.Deadline) {
			r.Deadline = deadline
		}
		if r.Policy.CriticalSeconds == 0 {
			return enqueue(tx, r, now, nil)
		}
	}
	if r.State == Pending && now.After(r.Deadline) {
		if !e.Continuous || !e.ConfirmedAt.After(r.Deadline) {
			r.State = Unverified
			return nil
		}
		return enqueue(tx, r, now, nil)
	}
	return nil
}

// Advance processes a bounded batch and reports quarantined entries after commit.
func (s *Store) Advance(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if now.Year() < 1970 || now.Year() > 2200 {
		return ErrInvalid
	}
	if err := s.sweepVM(now); err != nil {
		return err
	}
	var ready, moreDue bool
	if err := s.db.View(func(tx *bolt.Tx) error {
		k, _ := tx.Bucket(due).Cursor().First()
		ready = k != nil && (len(k) < 9 || binary.BigEndian.Uint64(k) <= uint64(now.UnixNano()))
		return nil
	}); err != nil || !ready {
		return err
	}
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
			validTimerKey := len(k) >= 9 && json.Unmarshal(k[8:], &key) == nil && key.valid() && bytes.Equal(k[8:], key.bytes())
			if !validTimerKey {
				err = ErrInvalid
			} else {
				old, err = s.load(tx, key)
				if err == nil && (!waiting(old.State) || !bytes.Equal(old.timer(), k)) {
					err = ErrConflict
				}
			}
			if err != nil {
				diagnostic = err
				if validTimerKey && (!errors.Is(err, ErrConflict) || old.Key != key || old.State == "") {
					if err := quarantineActive(tx, key.bytes()); err != nil {
						return err
					}
					tx.OnCommit(func() { delete(s.hot, key); delete(s.marks, key); s.vmBound.Delete(key) })
				}
				if old.Key == key && validTimerKey && waiting(old.State) && errors.Is(err, ErrConflict) && index.Get(old.timer()) == nil {
					suspect := old
					suspect.State = Unverified
					if err := s.save(tx, old, suspect); err != nil {
						return err
					}
				}
				if err := tx.Bucket(quarantine).Put(k, []byte(err.Error())); err != nil {
					return err
				}
				if err := index.Delete(k); err != nil {
					return err
				}
				continue
			}
			r := old
			if r.State == Pending && !r.StartsAt.IsZero() {
				r.State = Verifying
				r.VerifyBy = r.Deadline.Add(refreshWindow)
			}
			if r.State == Verifying && !now.Before(r.VerifyBy) {
				if !r.StartsAt.IsZero() {
					r.State = Discarded
					r.Expired = true
					r.RetireAfter = now.Add(vmRetention)
					if err := s.save(tx, old, r); err != nil {
						return err
					}
					continue
				}
				r.State = Unverified
			}
			if r.State == Pending {
				// A timer is not evidence that the source was still firing.
				r.State = Unverified
			}
			if err := s.save(tx, old, r); err != nil {
				return err
			}
		}
		if k, _ := index.Cursor().First(); k != nil && (len(k) < 9 || binary.BigEndian.Uint64(k) <= uint64(now.UnixNano())) {
			moreDue = true
		}
		return nil
	})
	if moreDue {
		if err == nil && diagnostic == nil {
			return ErrMoreDue
		}
		return errors.Join(err, diagnostic, ErrMoreDue)
	}
	return errors.Join(err, diagnostic)
}

// Release audits an operator decision atomically with the normal handoff.
func (s *Store) Release(cmd Release, now time.Time) error {
	if cmd.Episode != "" {
		return ErrInvalid
	}
	return s.release(cmd, now)
}

func (s *Store) release(cmd Release, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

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
		if cmd.Episode != "" {
			if old.Permit || old.Episode() != cmd.Episode || old.StartsAt.IsZero() {
				return ErrConflict
			}
			next.Permit = true
		} else if err := enqueue(tx, &next, now, &cmd); err != nil {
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
	return s.CaptureActive(context.Background(), scope, nil)
}

// CaptureActive takes a synchronous provider snapshot at the same cut as
// the scoped waits. The callback must not reenter the store or perform I/O.
func (s *Store) CaptureActive(ctx context.Context, scope string, capture func()) ([]Row, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var diagnostic error
	var result []Row
	err := s.db.View(func(tx *bolt.Tx) error {
		prefix, _ := json.Marshal(scope)
		prefix = append(append([]byte(`{"Scope":`), prefix...), ',')
		c := tx.Bucket(activeIndex).Cursor()
		for k, v := c.Seek(prefix); bytes.HasPrefix(k, prefix); k, v = c.Next() {
			if err := ctx.Err(); err != nil {
				return err
			}
			if State(v) == Discarded || State(v) == Accepted {
				continue
			}
			var key Key
			if err := json.Unmarshal(k, &key); err != nil {
				diagnostic = err
				continue
			}
			r, err := s.load(tx, key)
			if err != nil {
				diagnostic = err
				continue
			}
			if r.Scope != scope {
				diagnostic = ErrConflict
				continue
			}
			if r.State != Accepted && r.State != Discarded && !r.Clear {
				result = append(result, r)
			}
		}
		return nil
	})
	if err == nil && diagnostic == nil && capture != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		capture()
	}
	return result, errors.Join(diagnostic, err)
}

func (s *Store) group(tx *bolt.Tx, k, v []byte) ([]Delivery, error) {
	var d Delivery
	if err := read(v, &d); err != nil {
		return nil, err
	}
	r, err := s.load(tx, d.Key)
	if err != nil {
		return nil, err
	}
	if string(k) != d.ID || r.Occurrence != d.Occurrence {
		return nil, ErrConflict
	}
	if d.ID == r.Tail {
		return nil, nil
	}
	if d.ID != r.Head {
		return nil, ErrConflict
	}
	if r.Tail == "" {
		return []Delivery{d}, nil
	}
	var clear Delivery
	if err := read(tx.Bucket(queue).Get([]byte(r.Tail)), &clear); err != nil {
		return nil, err
	}
	if !clear.Clear || clear.Key != d.Key || clear.Occurrence != d.Occurrence || clear.ID != r.Tail || clear.Sequence <= d.Sequence {
		return nil, ErrConflict
	}
	return []Delivery{d, clear}, nil
}

// Outbox returns intact groups even when a diagnostic error accompanies them.
// Outbox rotates across resources. The soft command limit may be exceeded by
// one to keep a known firing and its clear together.
func (s *Store) Outbox(limit int) ([]Delivery, error) {
	return s.outbox(limit, 1024, &s.inspectionCursor, nil)
}

func (s *Store) outbox(limit, scanLimit int, position *[]byte, retries retrySchedule) ([]Delivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if limit <= 0 {
		return nil, ErrInvalid
	}

	var result []Delivery
	var diagnostic error
	var next []byte
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(queue)
		c := b.Cursor()
		now := time.Now()
		k, v := c.Seek(*position)
		if k != nil && bytes.Equal(k, *position) {
			k, v = c.Next()
		}
		if k == nil {
			k, v = c.First()
		}
		start := bytes.Clone(k)
		for scanned := 0; k != nil && scanned < scanLimit; scanned++ {
			next = bytes.Clone(k)
			group, err := s.group(tx, k, v)
			if err != nil {
				diagnostic = err
			} else if len(group) > 0 && !retries.waiting(group[len(group)-1].ID, now) {
				result = append(result, group...)
			}
			if len(result) >= limit {
				break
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
	*position = next
	return result, diagnostic
}

// Ack retires only the exact head command, preserving accepted routing through clear.
func (s *Store) Ack(id string) error {
	return s.ackGroup(context.Background(), []string{id})
}

func (s *Store) ackGroup(ctx context.Context, ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.db.Update(func(tx *bolt.Tx) error {
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := s.ack(tx, id); err != nil {
				return err
			}
		}
		return ctx.Err()
	})
}

func (s *Store) ack(tx *bolt.Tx, id string) error {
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
}
