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
	everySecond(ctx, func() {
		if err := s.deliver(ctx, accept); err != nil {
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

func (s *Store) deliver(ctx context.Context, accept Accept) error {
	commands, err := s.outbox(16, 32, &s.deliveryCursor)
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
		receipt, failure := accept(attempt, group)
		live := attempt.Err() == nil
		cancel()
		if failure != nil || !live || !slices.Equal(receipt, ids) {
			err = ErrDelivery
			continue
		}
		if failure = s.ackGroup(ctx, ids); failure != nil {
			err = ErrDelivery
		}
	}
	return err
}
