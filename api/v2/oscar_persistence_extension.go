// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package v2

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/provider"
)

// Only the lease can advance without changing the History owner's identity.
// It cannot create a provider entry. Recovery first requires an authenticated
// owner record for this exact committed receipt, incarnation and generation.
type persistenceExtension struct {
	Receipt     string
	Incarnation string
	Generation  int64
	EndsAt      time.Time
}

func renewalMatches(a *alert.Alert, e persistenceEvent) bool {
	if a.EndsAt.Before(e.Alert.EndsAt) {
		return false
	}
	e.Alert.EndsAt = a.EndsAt
	return projectionMatches(a, e)
}

func (p *nativePersistence) extensionPath(e persistenceEvent) string {
	return filepath.Join(p.dir, "renewal-"+e.Fingerprint+"-"+e.ReceiptID)
}

// Prepare and sync the new lease before entering the provider. The final
// validator only renames the complete file. Sync the directory before ack.
func (p *nativePersistence) renewal(e persistenceEvent, end time.Time, release func()) (provider.PersistenceReceipt, error) {
	var staged string
	if !e.Alert.EndsAt.Equal(end) {
		data, err := json.Marshal(persistenceExtension{e.ReceiptID, e.Incarnation, e.Generation, end.UTC()})
		if err == nil {
			staged, err = p.stagePersistence(data)
		}
		if err != nil {
			release()
			return provider.PersistenceReceipt{}, err
		}
	}
	key := e.Fingerprint
	return provider.PersistenceReceipt{
		Ready: p.guard(key, e.Incarnation, false),
		Accept: func(stored *alert.Alert) error {
			if !renewalMatches(stored, e) || !stored.EndsAt.Equal(end) {
				return errStale
			}
			if staged != "" {
				return os.Rename(staged, p.extensionPath(e))
			}
			return nil
		},
		Complete: func(stored *alert.Alert) error {
			defer release()
			if staged == "" {
				return nil
			}
			if stored == nil {
				_ = os.Remove(staged)
				return nil
			}
			err := p.syncDirectory()
			p.mu.Lock()
			defer p.mu.Unlock()
			if err != nil {
				e.Operation = "unsynced"
				p.unsynced.Store(true)
			}
			e.Alert.EndsAt = stored.EndsAt
			p.records[key] = e
			return err
		},
	}, nil
}

func (p *nativePersistence) retryExtensions() error {
	if !p.unsynced.Swap(false) {
		return nil
	}
	if err := p.syncDirectory(); err != nil {
		p.unsynced.Store(true)
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.unsynced.Load() {
		return nil
	}
	for key, e := range p.records {
		if e.Operation == "unsynced" {
			e.Operation = "commit"
			p.records[key] = e
		}
	}
	return nil
}

// Recovery has installed the owner page before scanning local files. A
// superseded extension cannot be referenced again by a later receipt.
func (p *nativePersistence) pruneExtension(file string) error {
	key, id, ok := strings.Cut(strings.TrimPrefix(file, "renewal-"), "-")
	if !ok || len(key) != 16 || !managedUUID.MatchString(id) {
		return nil
	}
	p.mu.RLock()
	current := p.records[key]
	keep := p.inflight[key] || p.replaying[key] || current.ReceiptID == id || current.Operation == "unconfirmed"
	p.mu.RUnlock()
	if !keep {
		if err := os.Remove(filepath.Join(p.dir, file)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (p *nativePersistence) restoreExtension(e *persistenceEvent) error {
	if e.Source != "direct" || e.Resolved || e.Persistence.Unknown || len(e.Persistence.Rules) > 0 {
		return nil
	}
	data, err := os.ReadFile(p.extensionPath(*e))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var ext persistenceExtension
	if json.Unmarshal(data, &ext) != nil || ext.Receipt != e.ReceiptID || ext.Incarnation != e.Incarnation || ext.Generation != e.Generation || ext.EndsAt.Before(e.Alert.EndsAt) {
		return errUnverified
	}
	e.Alert.EndsAt = ext.EndsAt
	return nil
}
