// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package app

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"sync/atomic"

	"github.com/prometheus/alertmanager/api"
)

// QualificationHandlers are for a private, authenticated host with TLS and
// bounded request deadlines. They must never be mounted on the public mux.
type QualificationHandlers struct {
	Intake, Publication, Scoped http.Handler
}

type qualificationHost struct {
	listener net.Listener
	api      *api.API
	runtime  *api.QualificationRuntime
	cancel   context.CancelFunc
	handlers atomic.Pointer[QualificationHandlers]
}

// QualificationHandlers returns a copy only during the enrolled lifetime.
// Retained handlers refuse requests after cancellation.
func (a *App) QualificationHandlers() (QualificationHandlers, bool) {
	h := a.qualification.handlers.Load()
	if h == nil {
		return QualificationHandlers{}, false
	}
	return *h, true
}

func (o *Options) prepareQualification() error {
	if o.Qualification == nil {
		if o.QualificationListener != nil {
			return errors.New("private listener requires qualification")
		}
		return nil
	}
	if o.ClusterBindAddr != "" || len(o.PersistenceKey) > 0 {
		return errors.New("qualification requires an independent single owner")
	}
	if !o.ActionOwner.Enabled && (o.ActionOwner.PolicyKeyFile != "" || o.ActionOwner.StoreKeyFile != "") {
		return errors.New("qualification requires enabled actions or operator-only access")
	}
	if o.ActionOwner.Enabled && o.Qualification.Submit != nil {
		return errors.New("qualification with native actions requires ordinary intake")
	}
	c := *o.Qualification
	c.ReadKey = bytes.Clone(c.ReadKey)
	c.PublisherKey = bytes.Clone(c.PublisherKey)
	for _, key := range [][]byte{c.PublisherKey, c.ReadKey, []byte(c.Token)} {
		if bytes.Equal(key, o.InhibitionKey) || bytes.Equal(key, o.SilenceMutationKey) || bytes.Equal(key, o.ConversionCallbackKey) {
			return errors.New("qualification requires independent credentials")
		}
		for _, other := range o.ConversionAdmissionKeys {
			if bytes.Equal(key, other) {
				return errors.New("qualification credential reused")
			}
		}
	}
	o.Qualification = &c
	return nil
}

func (h *qualificationHost) start(parent context.Context, c *api.QualificationConfig) error {
	ctx, cancel := context.WithCancel(parent)
	r, err := h.api.StartQualification(ctx, *c)
	if err != nil {
		cancel()
		return err
	}
	h.runtime, h.cancel = r, cancel
	h.handlers.Store(&QualificationHandlers{Intake: r.Intake, Publication: r.Publication, Scoped: r.Scoped})
	return nil
}
