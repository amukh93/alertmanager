// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package app

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// QualificationListener exposes only the authenticated qualification handlers.
// Bind inside a fenced private network. Never publish this port externally.
type QualificationListener struct {
	Address, CertFile, KeyFile string
}

func validateQualificationAddress(address string) error {
	ap, err := netip.ParseAddrPort(address)
	ip := ap.Addr()
	if err != nil || ap.Port() == 0 || ip.Zone() != "" || ip.Is4In6() || !(ip.IsPrivate() || ip.IsLoopback()) {
		return errors.New("qualification requires a private IP literal and nonzero port")
	}
	return nil
}

func (a *App) setupQualificationListener(c *QualificationListener) error {
	if c == nil {
		return nil
	}
	if err := validateQualificationAddress(c.Address); err != nil {
		return err
	}
	pair, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return errors.New("qualification TLS certificate or key unavailable or invalid")
	}
	listener, err := net.Listen("tcp", c.Address)
	if err != nil {
		return errors.New("qualification listener bind failed")
	}
	a.qualification.listener = listener
	a.onStop("qualification listener", func() error { _ = listener.Close(); return nil })
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	server := &http.Server{
		DisableGeneralOptionsHandler: true,
		Handler:                      http.HandlerFunc(a.qualification.servePrivate),
		TLSConfig:                    &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}},
		Protocols:                    protocols,
		ReadHeaderTimeout:            3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	// Public listener addresses remain separate. All servers share one drain.
	a.servers = append(a.servers, server)
	return nil
}

func (h *qualificationHost) servePrivate(w http.ResponseWriter, r *http.Request) {
	handlers := h.handlers.Load()
	if handlers == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if r.TLS == nil || r.ProtoMajor != 1 || r.ProtoMinor != 1 || r.Method != http.MethodPost {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch r.RequestURI {
	case "/api/v2/alerts":
		handlers.Intake.ServeHTTP(w, r)
	case "/api/v2/internal/whole-publication":
		handlers.Publication.ServeHTTP(w, r)
	case "/api/v2/oscar/alerts/scoped-page":
		handlers.Scoped.ServeHTTP(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}
