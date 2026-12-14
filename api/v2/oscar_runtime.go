// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package v2

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"sync"

	q "github.com/prometheus/alertmanager/internal/qualification"
)

// QualificationConfig is supplied by a trusted startup adapter. The caller
// independently verifies the binding, fences previous owners and supplies
// a signed, cancellation-aware acceptor and an ordinary provider submission.
type QualificationConfig struct {
	Path                  string
	Limit                 int
	Expected              q.Receipt
	Ceiling               string
	Token                 string
	PublisherKey, ReadKey []byte
	Submit                q.Submit
	Renew                 q.Renew
	Accept                q.Accept
	Diagnostics           chan<- error
}

// QualificationRuntime exposes separate private handlers. Do not mount them on
// public routes. The caller enforces TLS and bounded HTTP header/body deadlines.
type QualificationRuntime struct {
	Intake, Publication, Scoped http.Handler
	store                       *q.Store
	gate                        sync.RWMutex
	done                        chan struct{}
	err                         error
}

// Wait joins the worker and all admitted requests after application cancellation.
func (r *QualificationRuntime) Wait() error {
	<-r.done
	return r.err
}

func (r *QualificationRuntime) guard(ctx context.Context, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		r.gate.RLock()
		defer r.gate.RUnlock()
		if ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		requestCtx, cancel := context.WithCancel(req.Context())
		stop := context.AfterFunc(ctx, cancel)
		defer stop()
		defer cancel()
		next.ServeHTTP(w, req.WithContext(requestCtx))
	})
}

// StartQualification is startup-only, on a new API before any requests. Never
// initialize a missing volume or let two authorities control a receiver.
func (api *API) StartQualification(ctx context.Context, c QualificationConfig) (*QualificationRuntime, error) {
	if ctx.Err() != nil || c.Submit == nil || c.Renew == nil || c.Accept == nil || api.qualificationRead != nil || api.persistence != nil || api.actionOwner != nil || len(api.persistenceKey) != 0 {
		return nil, q.ErrInvalid
	}
	keys := [][]byte{[]byte(c.Token), c.PublisherKey, c.ReadKey}
	reserved := [][]byte{api.conversionCallbackKey, api.silenceMutationKey}
	if api.managedOwner != nil {
		reserved = append(reserved, []byte(api.managedOwner.client.token))
	}
	for _, key := range api.actionForbidden {
		reserved = append(reserved, key)
	}
	for _, key := range keys {
		if len(key) < 32 || len(key) > 256 || !bytes.Equal(key, bytes.TrimSpace(key)) {
			return nil, q.ErrInvalid
		}
		for _, other := range reserved {
			if bytes.Equal(key, other) {
				return nil, q.ErrInvalid
			}
		}
		reserved = append(reserved, key)
	}
	s, err := q.OpenPinned(c.Path, c.Limit, c.Expected)
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			_ = s.Close()
		}
	}()
	if err = s.Diagnostics(); err != nil {
		return nil, err
	}
	receiver, err := q.Attach(s, c.Expected, c.Ceiling, c.Token, c.Submit, c.Renew)
	if err != nil {
		return nil, err
	}
	publisher, err := receiver.PublicationHandler(c.PublisherKey)
	if err != nil {
		return nil, err
	}
	if err = api.InstallQualificationRead(s, c.Expected.Scope); err != nil {
		return nil, err
	}
	r := &QualificationRuntime{store: s, done: make(chan struct{})}
	r.Intake = r.guard(ctx, receiver)
	r.Publication = r.guard(ctx, publisher)
	r.Scoped = r.guard(ctx, api.scopedPageRoutes(http.NotFoundHandler(), bytes.Clone(c.ReadKey)))
	ready = true
	go func() {
		defer close(r.done)
		runErr := s.Run(ctx, c.Accept, c.Diagnostics)
		r.gate.Lock()
		defer r.gate.Unlock()
		if errors.Is(runErr, context.Canceled) {
			runErr = nil
		}
		r.err = errors.Join(runErr, s.Close())
	}()
	return r, nil
}

// WaitContext bounds the caller's wait without relinquishing ownership of a
// store still in use by admitted handlers. Cleanup continues after timeout.
func (r *QualificationRuntime) WaitContext(ctx context.Context) error {
	select {
	case <-r.done:
		return r.err
	case <-ctx.Done():
		// HTTP shutdown may already have consumed the shared deadline.
		// Preserve an available close result, including any storage error.
		select {
		case <-r.done:
			return r.err
		default:
			return ctx.Err()
		}
	}
}
