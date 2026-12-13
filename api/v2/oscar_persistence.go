// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package v2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/common/model"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/config"
	"github.com/prometheus/alertmanager/provider"
)

type persistenceAction struct {
	Action     string    `json:"action"`
	AdmittedAt time.Time `json:"admitted_at"`
	EligibleAt time.Time `json:"eligible_at"`
	Revision   int64     `json:"revision"`
	RuleIDs    []string  `json:"rule_ids"`
}

type persistenceDecision struct {
	Revision   int64                    `json:"revision"`
	Digest     string                   `json:"digest"`
	AdmittedAt time.Time                `json:"admitted_at"`
	Pending    []persistenceAction      `json:"pending"`
	Unknown    bool                     `json:"unknown"`
	Rules      []config.PersistenceRule `json:"rules"`
}

type persistenceEvent struct {
	cutover           bool
	original          *persistenceEvent
	ManagedGeneration int64               `json:"managed_generation,omitempty"`
	Operation         string              `json:"operation"`
	Term              int64               `json:"term"`
	ReceiptID         string              `json:"receipt_id"`
	Incarnation       string              `json:"incarnation"`
	Source            string              `json:"source"`
	EpisodeKey        string              `json:"episode_key"`
	Generation        int64               `json:"generation"`
	Fingerprint       string              `json:"fingerprint"`
	StartsAt          time.Time           `json:"starts_at"`
	Alert             model.Alert         `json:"alert"`
	Resolved          bool                `json:"resolved"`
	Silenced          bool                `json:"silenced"`
	Inhibited         bool                `json:"inhibited"`
	Persistence       persistenceDecision `json:"persistence"`
}

type nativePersistence struct {
	snapshot      string
	changing      map[string]bool
	nextSweep     time.Time
	expired       map[string]*alert.Alert
	ownerRestored bool
	replaying     map[string]bool
	verify        []persistenceEvent
	expiry        chan *alert.Alert
	scan          *os.File
	compatible    func() bool
	claimed       int64
	debt          atomic.Bool
	serial        uint64
	broken        bool
	current       func(model.Fingerprint) (*alert.Alert, error)
	mu            sync.RWMutex
	active        *config.PersistenceSet
	verified      bool
	durable       int64
	term          int64
	runtime       string
	dir           string
	now           func() time.Time
	send          func(context.Context, persistenceEvent) error
	restrictions  func(context.Context, *alert.Alert) (bool, bool, error)
	records       map[string]persistenceEvent
	inflight      map[string]bool
	highWater     int
	wake          chan struct{}
}

func newPersistence(dir string) *nativePersistence {
	empty := &config.PersistenceSet{Rules: []config.PersistenceRule{}}
	_ = empty.Compile()
	return &nativePersistence{
		active: empty, runtime: uuid.NewString(), dir: dir, now: time.Now,
		replaying: map[string]bool{}, records: map[string]persistenceEvent{}, inflight: map[string]bool{},
		changing: map[string]bool{}, expired: map[string]*alert.Alert{}, expiry: make(chan *alert.Alert, 65536), wake: make(chan struct{}, 1),
	}
}

func identity(a *alert.Alert) string {
	if a.ManagedMember.Episode != "" {
		return a.ManagedMember.Episode
	}
	return a.Fingerprint().String()
}

func (d *persistenceDecision) evaluate(labels model.LabelSet) {
	d.Pending = []persistenceAction{}
	critical := strings.EqualFold(string(labels["severity"]), "critical")
	for _, action := range []string{"callout", "email", "ticket", "webhook"} {
		item := persistenceAction{Action: action, AdmittedAt: d.AdmittedAt, EligibleAt: d.AdmittedAt, Revision: d.Revision}
		for _, r := range d.Rules {
			if !slices.Contains(r.Actions, action) || !r.Applies(labels, false) {
				continue
			}
			item.RuleIDs = append(item.RuleIDs, r.ID)
			if critical && !r.CriticalConfirmed {
				continue
			}
			if at := d.AdmittedAt.Add(time.Duration(r.DurationSeconds) * time.Second); at.After(item.EligibleAt) {
				item.EligibleAt = at
			}
		}
		if len(item.RuleIDs) > 0 {
			d.Pending = append(d.Pending, item)
		}
	}
}

func (api *API) persistenceControls(a *alert.Alert, now time.Time) ([]persistenceAction, bool) {
	p := api.persistence
	if p == nil || a == nil || a.ManualEpisode != "" {
		return nil, false
	}
	source := a.ProviderSource()
	key := identity(source)
	p.mu.RLock()
	e, ok := p.records[key]
	uncertain := !ok && source.ManagedReceiver || p.inflight[key] || ok && e.ReceiptID != "" && (p.term == 0 || p.term != e.Term || e.Persistence.Unknown || e.Operation != "commit")
	p.mu.RUnlock()
	if !ok || e.Resolved || !e.StartsAt.Equal(source.StartsAt) || e.Fingerprint != source.Fingerprint().String() {
		return nil, uncertain
	}
	var pending []persistenceAction
	for _, x := range e.Persistence.Pending {
		if now.Before(x.EligibleAt) {
			pending = append(pending, x)
		}
	}
	return pending, uncertain
}

var errUnverified = errors.New("persistence authority unavailable")
var errStale = errors.New("stale persistence transition")

// prepare pins a miss as well as a match. Publication and admission use the same lock.
func (p *nativePersistence) prepareTransition(a *alert.Alert, expected string) (persistenceEvent, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := identity(a)
	if p.inflight[key] || p.replaying[key] {
		return persistenceEvent{}, errUnverified
	}
	now := p.now().UTC()
	if !p.nextSweep.After(now) {
		p.nextSweep = now.Add(time.Hour)
		for k, m := range p.records {
			if m.cutover && !p.inflight[k] && !m.Alert.EndsAt.Add(120*time.Hour).After(now) {
				delete(p.records, k)
				p.serial++
			}
		}
	}
	old, exists := p.records[key]
	if !exists && len(p.records)+len(p.changing) >= 65536 {
		return persistenceEvent{}, errors.New("persistence capacity exhausted")
	}
	managed := a.ManagedMember.Episode != ""
	resolved := a.ResolvedAt(now) || a.ManagedOperationKind == "clear"
	if expected != "" && expected != old.ReceiptID {
		return persistenceEvent{}, errStale
	}
	if exists && old.Operation == "unconfirmed" && (!managed && !a.StartsAt.Equal(old.StartsAt) || old.Resolved) {
		return persistenceEvent{}, errUnverified
	}
	if exists && managed && a.ManagedMember.Generation < old.ManagedGeneration {
		return persistenceEvent{}, errStale
	}
	if exists && !managed && old.ReceiptID != "" {
		if a.StartsAt.Before(old.StartsAt) || resolved && !a.StartsAt.Equal(old.StartsAt) {
			return persistenceEvent{}, errStale
		}
		if !a.StartsAt.Equal(old.StartsAt) && !old.Resolved && a.StartsAt.Before(old.Alert.EndsAt) {
			return persistenceEvent{}, errStale
		}
		if old.Resolved && !resolved && !a.StartsAt.After(old.StartsAt) {
			return persistenceEvent{}, errStale
		}
	}
	if exists && old.Resolved && !resolved && managed {
		return persistenceEvent{}, errStale
	}
	// A verified startup miss may already own History work. Keep its
	// receipt through clear, but exact resends need no new owner transition.
	if exists && !managed && !resolved && !old.Resolved && old.Operation == "commit" &&
		old.ReceiptID != "" && !old.Persistence.Unknown && len(old.Persistence.Rules) == 0 &&
		p.term > 0 && old.Term == p.term && projectionMatches(a, old) {
		p.inflight[key] = true
		return old, nil
	}
	e := old
	overlapMiss := exists && !old.Resolved && old.ReceiptID == "" && a.StartsAt.Before(old.Alert.EndsAt) && a.EndsAt.After(old.StartsAt)
	if !exists || !managed && !old.StartsAt.Equal(a.StartsAt) && !overlapMiss {
		e = persistenceEvent{Source: "direct", EpisodeKey: a.ManagedMember.Episode}
		if managed {
			e.Source = "managed"
		}
		if !resolved {
			// Direct severity is part of the fingerprint. Only a managed episode
			// can change severity without entering a new binding.
			var rules []config.PersistenceRule
			if managed {
				rules = p.active.Candidates(a.Labels)
			} else {
				rules = p.active.Match(a.Labels)
			}
			e.Persistence = persistenceDecision{Revision: p.active.Revision, Digest: p.active.Digest, AdmittedAt: now, Rules: rules, Unknown: p.broken || !p.verified}
		}
	}
	e.Fingerprint = a.Fingerprint().String()
	e.StartsAt = a.StartsAt.UTC()
	e.Alert = a.Alert
	e.Alert.StartsAt = e.StartsAt
	e.Resolved = resolved
	e.Term = p.term
	e.Generation++
	if managed {
		e.ManagedGeneration = a.ManagedMember.Generation
	}
	if old.Operation == "unconfirmed" && e.original == nil {
		old.Operation = "commit"
		e.original = &old
	}
	if p.verified && e.Persistence.Unknown && e.Persistence.Revision == p.active.Revision && e.Persistence.Digest == p.active.Digest {
		e.Persistence.Unknown = false
	}
	e.Operation = "reserve"
	if e.ReceiptID != "" || len(e.Persistence.Rules) > 0 || e.Persistence.Unknown {
		if e.Incarnation == "" {
			e.Incarnation = uuid.NewString()
		}
		e.ReceiptID = uuid.NewString()
		e.Persistence.evaluate(a.Labels)
	}
	// Ordinary refreshes retain the same pinned identity. Only changes
	// affecting the cutover snapshot need to serialize with publication.
	if !exists || old.Fingerprint != e.Fingerprint || !old.StartsAt.Equal(e.StartsAt) || old.Resolved != e.Resolved || old.Persistence.Unknown || (old.ReceiptID == "") != (e.ReceiptID == "") {
		p.changing[key] = true
	}
	p.inflight[key] = true
	return e, nil
}

// Journal only enrolled transitions. A prepared record alone never proves acceptance.
type persistenceJournal struct {
	persistenceEvent
	Queued *persistenceEvent `json:"queued,omitempty"`
}

func (p *nativePersistence) journal(e persistenceEvent) error {
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if len(data) > 128<<10 {
		return errors.New("persistence receipt exceeds owner limit")
	}
	if e.original != nil {
		data, err = json.Marshal(persistenceJournal{*e.original, &e})
		if err != nil {
			return err
		}
		e = *e.original
	}
	f, err := os.CreateTemp(p.dir, ".persistence-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), p.receiptPath(e)); err != nil {
		return err
	}
	dir, err := os.Open(p.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (p *nativePersistence) receiptPath(e persistenceEvent) string {
	return filepath.Join(p.dir, "persistence-"+e.ReceiptID+".json")
}

// begin runs outside provider locks. The completion argument is the actual stored member or nil.
func (p *nativePersistence) begin(ctx context.Context, a *alert.Alert) (provider.PersistenceReceipt, error) {
	return p.beginTransition(ctx, a, "")
}
func (p *nativePersistence) beginTransition(ctx context.Context, a *alert.Alert, expected string) (provider.PersistenceReceipt, error) {
	key := identity(a)
	e, err := p.prepareTransition(a, expected)
	if err != nil {
		return provider.PersistenceReceipt{}, err
	}
	release := func() {
		p.mu.Lock()
		delete(p.inflight, key)
		delete(p.changing, key)
		expired := p.expired[key]
		delete(p.expired, key)
		p.mu.Unlock()
		if expired != nil {
			p.expiry <- expired
		}
	}
	if e.Operation == "commit" {
		return provider.PersistenceReceipt{
			Ready: p.guard(key, e.Incarnation, false),
			Accept: func(stored *alert.Alert) error {
				if !projectionMatches(stored, e) {
					return errStale
				}
				return nil
			},
			Complete: func(*alert.Alert) error { release(); return nil },
		}, nil
	}
	var reserveErr error
	if e.ReceiptID != "" {
		if p.restrictions != nil {
			var checkErr error
			e.Silenced, e.Inhibited, checkErr = p.restrictions(ctx, a)
			if checkErr != nil {
				// A temporary restriction must not invalidate an immutable policy binding.
				e.Silenced = true
			}
		}
		if e.original != nil {
			reserveErr = errUnverified
		} else if err = p.journal(e); err != nil {
			release()
			return provider.PersistenceReceipt{}, err
		}
		if e.original == nil {
			reserveErr = p.send(ctx, e)
		}
	}
	var receipt provider.PersistenceReceipt
	if e.cutover && e.Resolved {
		receipt.Accept = func(stored *alert.Alert) error {
			if !stored.ResolvedAt(p.now()) && stored.ManagedOperationKind != "clear" {
				return errStale
			}
			if err := p.retireMiss(key); err != nil {
				return err
			}
			e.cutover = false
			return nil
		}
	}
	if e.ReceiptID != "" {
		receipt.Ready = p.guard(key, e.Incarnation, e.Resolved)
		receipt.Accept = func(stored *alert.Alert) error {
			e.Operation = "commit"
			e.Alert = stored.Alert
			e.StartsAt = stored.StartsAt.UTC()
			e.Alert.StartsAt = e.StartsAt
			return p.journal(e)
		}
	}
	receipt.Complete = func(stored *alert.Alert) error {
		defer release()
		e.Operation = "commit"
		if stored == nil {
			e.Operation = "cancel"
		} else {
			e.Alert = stored.Alert
			e.StartsAt = stored.StartsAt.UTC()
			e.Alert.StartsAt = e.StartsAt
		}
		if e.ReceiptID != "" {
			if stored == nil {
				if e.original != nil {
					return errUnverified
				}
				if err := p.journal(e); err != nil {
					return err
				}
			}
			if reserveErr == nil {
				reserveErr = p.send(ctx, e)
			}
			if reserveErr == nil {
				_ = os.Remove(p.receiptPath(e))
			}
		}
		if stored != nil {
			p.mu.Lock()
			if reserveErr != nil {
				e.Operation = "unconfirmed"
				p.debt.Store(true)
			}
			if p.changing[key] {
				p.serial++
			} else {
				e.cutover = p.records[key].cutover
			}
			p.records[key] = e
			p.highWater = max(p.highWater, len(p.records))
			p.mu.Unlock()
			if e.Resolved && e.ReceiptID != "" {
				select {
				case p.wake <- struct{}{}:
				default:
				}
			}
		}
		if reserveErr != nil {
			return fmt.Errorf("persistence handoff: %w", reserveErr)
		}
		return nil
	}
	return receipt, nil
}

func (p *nativePersistence) guard(key, incarnation string, resolved bool) func() bool {
	return func() bool {
		p.mu.RLock()
		defer p.mu.RUnlock()
		e := p.records[key]
		return p.term != 0 && p.term == e.Term && !p.inflight[key] && e.Operation == "commit" && e.Incarnation == incarnation && e.Resolved == resolved && !e.Persistence.Unknown
	}
}
