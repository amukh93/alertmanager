// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"context"
	"errors"
	"slices"
	"time"
)

// Accept commits one ordered occurrence group and returns the exact IDs only
// after durable, idempotent acceptance and provider publication. It must honor
// cancellation and deduplicate previously committed IDs across restarts.
type Accept func(context.Context, []Delivery) ([]string, error)

var (
	ErrDelivery = errors.New("qualification delivery not confirmed")
	ErrTimer    = errors.New("qualification timer maintenance failed")
)

// Run keeps native timers independent of downstream latency. The caller
// cancels and joins Run before closing the store. Diagnostics are best effort.
func (s *Store) Run(ctx context.Context, accept Accept, diagnostics chan<- error) error {
	if accept == nil {
		return ErrInvalid
	}
	return s.run(ctx, accept, diagnostics)
}

// RunTimers maintains local waits only. Normal ingress owns all delivery.
func (s *Store) RunTimers(ctx context.Context, diagnostics chan<- error) error {
	return s.run(ctx, nil, diagnostics)
}

func (s *Store) run(ctx context.Context, accept Accept, diagnostics chan<- error) error {
	if !s.running.CompareAndSwap(false, true) {
		return ErrConflict
	}
	defer s.running.Store(false)
	report := func(err error) {
		select {
		case diagnostics <- err:
		default:
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		everySecond(ctx, func() {
			if err := s.Advance(time.Now()); err != nil {
				if err == ErrMoreDue {
					report(ErrMoreDue)
				} else if errors.Is(err, ErrMoreDue) {
					report(errors.Join(ErrTimer, ErrMoreDue))
				} else {
					report(ErrTimer)
				}
			}
		})
	}()
	if accept == nil {
		<-done
		return ctx.Err()
	}
	retries := make(retrySchedule)
	everySecond(ctx, func() {
		if err := s.deliverBatch(ctx, accept, retries); err != nil {
			report(ErrDelivery)
		}
	})
	<-done
	return ctx.Err()
}

// Reset after completion so slow attempts cannot accumulate tick credits.
func everySecond(ctx context.Context, fn func()) {
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if ctx.Err() != nil {
				return
			}
			fn()
			timer.Reset(time.Second)
		}
	}
}

// A single worker owns these hints. Losing one only permits an earlier retry.
// Key by the final immutable command ID so a newly appended clear bypasses a
// firing timeout. No failed command is retired here.
type retrySchedule map[string]time.Time

func (r retrySchedule) deferRetry(id string, now time.Time) {
	if len(r) >= 128 {
		var oldest string
		for key, until := range r {
			if oldest == "" || until.Before(r[oldest]) {
				oldest = key
			}
		}
		delete(r, oldest)
	}
	r[id] = now.Add(5 * time.Second)
}

func (r retrySchedule) waiting(id string, now time.Time) bool {
	until, ok := r[id]
	if ok && !now.Before(until) {
		delete(r, id)
		return false
	}
	return ok
}

func (s *Store) deliverBatch(ctx context.Context, accept Accept, retries retrySchedule) error {
	commands, err := s.outbox(16, 32, &s.deliveryCursor, retries)
	for len(commands) > 0 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		n := 1
		if len(commands) > 1 && commands[1].Key == commands[0].Key {
			n = 2
		}
		group := commands[:n:n]
		commands = commands[n:]
		ids := make([]string, n)
		for i := range group {
			ids[i] = group[i].ID
		}
		attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
		deadline, _ := attempt.Deadline()
		receipt, failure := accept(attempt, group)
		// The cancellation callback may still be waiting to run at expiry.
		completed := time.Now()
		attemptErr := attempt.Err()
		cancel()
		if !completed.Before(deadline) || errors.Is(failure, context.DeadlineExceeded) || attemptErr == context.DeadlineExceeded {
			retries.deferRetry(ids[n-1], completed)
			err = ErrDelivery
			continue
		}
		if failure != nil || attemptErr != nil || !slices.Equal(receipt, ids) {
			err = ErrDelivery
			continue
		}
		if failure = s.ackGroup(ctx, ids); failure != nil {
			err = ErrDelivery
		} else {
			for _, id := range ids {
				delete(retries, id)
			}
		}
	}
	return err
}
