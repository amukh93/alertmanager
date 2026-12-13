// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"math"
	"time"

	bolt "go.etcd.io/bbolt"
)

const refreshWindow = 2 * time.Minute

// VMAlert uses the original notifier timestamps before any API defaults.
// Producer identity and eligibility are never read from the incoming labels.
type VMAlert struct {
	StartsAt time.Time `json:"startsAt"`
	EndsAt   time.Time `json:"endsAt"`
	Payload  []byte    `json:"-"`
	Critical bool      `json:"-"`
}

// ObserveVMAlert accepts only the configured trusted scrape receiver. Use the
// original policy for a bound occurrence and the current policy on a new start.
// The lease end orders refreshes. It is not evidence of a future firing.
func (s *Store) ObserveVMAlert(key Key, source Source, a VMAlert, p Policy, now time.Time) (State, error) {
	if !source.VerifiedScrape || source.Type != "vmalert" {
		return Immediate, nil
	}
	if p.Owner == Immediate || p.Owner == "" && (!p.Types.Allows(source) || p.Seconds == 0 || a.Critical && p.CriticalSeconds == 0) {
		if start, ok := s.vmHeld.Load(key); ok && a.StartsAt.Unix() > 0 && a.StartsAt.Year() <= 2200 && start == uint64(a.StartsAt.UnixNano()) {
			p.Owner = Pending
		} else {
			return s.bypassVM(key, a.StartsAt, now)
		}
	}
	if a.StartsAt.Unix() <= 0 || a.StartsAt.Year() > 2200 || a.StartsAt.After(now) || a.EndsAt.Before(a.StartsAt) || a.EndsAt.Year() > 2200 {
		return "", ErrInvalid
	}
	e := Event{Key: key, Source: source, StartsAt: a.StartsAt, Occurrence: uint64(a.StartsAt.UnixNano()), Sequence: uint64(a.EndsAt.UnixNano()), ValidUntil: a.EndsAt, Payload: a.Payload, Critical: a.Critical}
	if !a.EndsAt.After(now) {
		e.Clear = true
		e.ResolvedAt = a.EndsAt
		e.Sequence = math.MaxUint64
	}

	return s.Observe(e, p, now)
}

// observeVM runs inside the same transaction as delivery. Only a fresh,
// still-firing refresh can resume a saved timer. A clear never creates a
// firing retrospectively. Already qualified handoffs retain their exact order.
func (s *Store) observeVM(tx *bolt.Tx, r *Row, e Event, p Policy, now time.Time, hash [32]byte) error {
	if r.State != "" && r.StartsAt.IsZero() {
		return ErrConflict
	}
	if e.Occurrence < r.Occurrence {
		return ErrStale
	}
	if e.Occurrence > r.Occurrence {
		if r.State == Qualified || r.State == Accepted {
			prior := &PriorOccurrence{r.Occurrence, r.State}
			if !r.Clear && !e.Clear {
				// A later firing proves replacement, not the time the old alert cleared.
				// Deliver a distinct terminal marker, with no invented resolution time.
				r.Clear = true
				r.Superseded = true
				r.Sequence = math.MaxUint64
				r.Payload = nil
				if err := enqueue(tx, r, now, nil); err != nil {
					return err
				}
			}
			return prior
		}
		if e.Clear {
			return ErrStale
		}
		next, err := s.admit(e, p, now, hash)
		if err != nil {
			return err
		}
		*r = next
		return nil
	}
	if r.Clear || r.State == Discarded {
		if e.Clear {
			return nil
		}
		return ErrStale
	}
	if e.Clear {
		if e.ValidUntil.Equal(r.ValidUntil) || uint64(e.ValidUntil.UnixNano()) == r.Watermark {
			return ErrStale
		}
		r.Event = e
		r.Hash = hash
		if held(r.State) {
			r.State = Discarded
			return nil
		}
		return enqueue(tx, r, now, nil)
	}
	if e.Sequence <= max(r.Sequence, r.Watermark) || now.Before(r.FirstSeen) {
		return ErrStale
	}
	if !held(r.State) {
		return ErrConflict
	}
	if r.State == Verifying && !now.Before(r.VerifyBy) || r.State == Pending && !now.Before(r.Deadline.Add(refreshWindow)) {
		// The previous wait expired even if the timer worker has not run yet.
		next, err := s.admit(e, r.Policy, now, hash)
		if err != nil {
			return err
		}
		*r = next
		return nil
	}
	r.Event = e
	r.Hash = hash
	r.State = Pending
	r.VerifyBy = time.Time{}
	if e.Critical {
		d := r.FirstSeen.Add(time.Duration(r.Policy.CriticalSeconds) * time.Second)
		if d.Before(r.Deadline) {
			r.Deadline = d
		}
	}
	if now.After(r.Deadline) || e.Critical && r.Policy.CriticalSeconds == 0 {
		return enqueue(tx, r, now, nil)
	}
	return nil
}

// bypassVM does not open a transaction for an ordinary, unbound resource.
// A newer trusted firing also ends any older wait on that resource. Such a
// write retires only the previous wait, never storing the bypassing event.
func (s *Store) bypassVM(key Key, start, now time.Time) (State, error) {
	if _, ok := s.vmHeld.Load(key); !ok {
		return Immediate, nil
	}
	if start.IsZero() || start.After(now) {
		return "", ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.db.Update(func(tx *bolt.Tx) error {
		old, err := s.load(tx, key)
		if err != nil {
			return err
		}
		if old.StartsAt.IsZero() || !held(old.State) {
			return nil
		}
		if !start.After(old.StartsAt) {
			return ErrStale
		}
		next := old
		next.State = Discarded
		return s.save(tx, old, next)
	})
	if err != nil {
		return "", err
	}
	return Immediate, nil
}
