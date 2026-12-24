// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"errors"
	"math"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
)

var errBypassVM = errors.New("no live VMAlert wait")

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
	return s.observeVMAlertAt(key, source, a, p, now, nil, nil)
}

func (s *Store) observeVMAlertAt(key Key, source Source, a VMAlert, p Policy, now time.Time, clock func() time.Time, handoff *skippedEnds) (State, error) {
	if !source.VerifiedScrape || source.Type != "vmalert" {
		return Immediate, nil
	}
	if p.Owner == Immediate || p.Owner == "" && (!p.Types.Allows(source) || p.Seconds == 0 || a.Critical && p.CriticalSeconds == 0) {
		// A missing binding bypasses even if the database is unavailable. A hit
		// is only a hint. Recheck ownership under the transaction lock.
		value, ok := s.vmBound.Load(key)
		if !ok || a.StartsAt.After(value.(time.Time)) && !value.(time.Time).IsZero() {
			return Immediate, nil
		}
		p = Policy{Owner: Pending, bypassVM: true}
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

	return s.observeAt(e, p, now, clock, handoff)
}

// A zero hint means active. Terminal hints protect only their own and older
// occurrences, keeping newer ordinary events off the database path.
func (r Row) vmHint() time.Time {
	if r.State == Discarded {
		return r.StartsAt
	}
	return time.Time{}
}

func (r Row) vmBound() bool {
	return !r.StartsAt.IsZero() && (held(r.State) || r.State == Discarded || r.State == Qualified || r.State == Accepted)
}

// observeVM runs inside the same transaction as delivery. Only a fresh,
// still-firing refresh can resume a saved timer. A clear never creates a
// firing retrospectively. Already qualified handoffs retain their exact order.
func (s *Store) observeVM(tx *bolt.Tx, r *Row, e Event, p Policy, now time.Time, hash [32]byte, ordinaryRelease bool) error {
	if r.State != "" && r.StartsAt.IsZero() {
		return ErrConflict
	}
	if e.Occurrence < r.Occurrence {
		return ErrStale
	}
	if e.Occurrence > r.Occurrence {
		if e.Clear {
			return ErrStale
		}
		if r.State == Qualified || r.State == Accepted {
			prior := &PriorOccurrence{r.Occurrence, r.State}
			if !r.Clear {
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
		if p.bypassVM {
			return errBypassVM
		}
		next, err := s.admit(e, p, now, hash)
		if err != nil {
			return err
		}
		*r = next
		return nil
	}
	if !e.Clear && (e.Sequence <= max(r.Sequence, r.Watermark) || now.Before(r.FirstSeen)) {
		return ErrStale
	}
	// For an accepted occurrence the direct sender must never retry an
	// expired raise. A real clear can coincide with any earlier lease end.
	// Dropping it on timestamp equality would strand the accepted episode.
	if r.State != Accepted && e.Clear && (r.SkippedEnds.contains(e.ValidUntil) || e.ValidUntil.Equal(r.ValidUntil) || uint64(e.ValidUntil.UnixNano()) == r.Watermark) {
		return ErrStale
	}
	if r.State == Discarded && r.Expired {
		if e.Clear {
			r.Expired = false
			r.RetireAfter = now.Add(vmRetention)
			r.Clear = true
			return nil
		}
		if p.bypassVM {
			return errBypassVM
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
		r.Event = e
		r.Hash = hash
		if held(r.State) {
			r.State = Discarded
			r.RetireAfter = now.Add(vmRetention)
			return nil
		}
		return enqueue(tx, r, now, nil)
	}
	if !held(r.State) {
		return ErrConflict
	}
	if r.State == Verifying && !now.Before(r.VerifyBy) || r.State == Pending && !now.Before(r.Deadline.Add(refreshWindow)) {
		// The previous wait expired even if the timer worker has not run yet.
		if p.bypassVM {
			return errBypassVM
		}
		if p.Owner == Pending {
			p = r.Policy
		}
		next, err := s.admit(e, p, now, hash)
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
	if ordinaryRelease && r.Permit || now.After(r.Deadline) || e.Critical && r.Policy.CriticalSeconds == 0 {
		// The private receiver transfers ownership exactly like an ordinary
		// bypass. Its caller submits the live sample after the transaction.
		if ordinaryRelease {
			return errBypassVM
		}
		return enqueue(tx, r, now, nil)
	}
	return nil
}

// Keep exact ends, since a real clear may be between two retries. Bound
// memory even for a misbehaving source. A two-hour wait plus verification
// at five-second cadence has fewer than 1,500 observations.
type skippedEnds []int64

func (ends skippedEnds) contains(end time.Time) bool {
	return slices.Contains(ends, end.UnixNano())
}

func (ends skippedEnds) add(end time.Time) skippedEnds {
	if ends.contains(end) {
		return ends
	}
	if len(ends) >= 2048 {
		ends = ends[1:]
	}
	return append(slices.Clip(ends), end.UnixNano())
}

// Remember a queued firing's end before acknowledging it. A retry of the
// same batch after expiry would otherwise look like a source clear.
func (s *Store) rememberExpired(key Key, a VMAlert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.vmBound.Load(key); !ok {
		return errExpiredInQueue
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		row, err := s.load(tx, key)
		if err != nil {
			return err
		}
		if (!waiting(row.State) && !row.Expired) || !row.StartsAt.Equal(a.StartsAt) {
			return errExpiredInQueue
		}
		next := row
		next.SkippedEnds = row.SkippedEnds.add(a.EndsAt)
		return s.save(tx, row, next)
	})
}
