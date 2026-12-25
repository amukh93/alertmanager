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
	Episode    string    `json:"episode,omitempty"`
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
	cutoverGate   sync.RWMutex
	history       []persistenceEpoch
	proofs        map[persistenceBinding]*config.PersistenceSet
	preparing     map[string]persistenceEvent
	newKeys       map[string]bool
	misses        map[string]persistenceMiss
	version       uint64
	since         time.Time
	nextSweep     time.Time
	expired       map[string]*alert.Alert
	ownerRestored bool
	recovered     bool // Memory knows all states of earlier processes, or the owner has no persistence.
	replaying     map[string]bool
	verify        map[string]bool
	expiry        chan *alert.Alert
	scan          *os.File
	scans         int                       // Complete scans.
	busy          map[string]int            // Alert to the last scan that skipped a file of it.
	refusals      map[string]int            // Receipt to the scan of its first refusal.
	unproven      bool                      // A refusal in this pass did not prove the term.
	waiting       map[string]map[string]int // Alert to the receipts whose files it waits for, each with the last scan that left the file.
	compatible    func() bool
	claimed       int64
	debt          atomic.Bool // Work is left for a scan that has not started yet.
	unsynced      atomic.Bool

	broken       bool
	current      func(model.Fingerprint) (*alert.Alert, error)
	mu           sync.RWMutex
	active       *config.PersistenceSet
	verified     bool
	durable      int64
	term         int64
	runtime      string
	dir          string
	now          func() time.Time
	send         func(context.Context, persistenceEvent) error
	restrictions func(context.Context, *alert.Alert) (bool, bool, error)
	records      map[string]persistenceEvent
	inflight     map[string]bool
	highWater    int
	wake         chan struct{}
}

func newPersistence(dir string) *nativePersistence {
	empty := &config.PersistenceSet{Rules: []config.PersistenceRule{}}
	_ = empty.Compile()
	return &nativePersistence{
		active: empty, runtime: uuid.NewString(), dir: dir, now: time.Now,
		replaying: map[string]bool{}, refusals: map[string]int{}, busy: map[string]int{}, waiting: map[string]map[string]int{}, records: map[string]persistenceEvent{}, inflight: map[string]bool{},
		newKeys: map[string]bool{}, preparing: map[string]persistenceEvent{}, verify: map[string]bool{}, expired: map[string]*alert.Alert{}, expiry: make(chan *alert.Alert, 65536), wake: make(chan struct{}, 1),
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

var (
	errIgnoredWebhook = errors.New("obsolete webhook transition")
	errUnverified     = errors.New("persistence authority unavailable")
	errStale          = errors.New("stale persistence transition")
	// The owner answered and refused the request. It answers a stale term the same way.
	errRefused = errors.New("refused by owner")
	// The owner answered with another failure. An accepted wake tells if it concerns only this request.
	errUnsettled = errors.New("not settled by owner")
)

// Existing firing identities never wait for publication IO. A new or
// changed miss holds the reader gate until the provider confirms its outcome.
// A selected member releases the gate before journal or network IO.
func (p *nativePersistence) prepareTransition(a *alert.Alert, expected string) (persistenceEvent, bool, error) {
	p.mu.Lock()
	now := p.now().UTC()
	old, exists := p.records[identity(a)]
	_, cutover := p.misses[identity(a)]
	if exists && !old.Resolved && old.StartsAt.Equal(a.StartsAt) && old.Fingerprint == a.Fingerprint().String() &&
		!a.ResolvedAt(now) && a.ManagedOperationKind != "clear" && (!cutover || old.Alert.EndsAt.Add(120*time.Hour).After(now)) {
		e, err := p.prepareLocked(a, expected, now)
		p.mu.Unlock()
		return e, false, err
	}
	p.mu.Unlock()
	p.cutoverGate.RLock()
	p.mu.Lock()
	e, err := p.prepareLocked(a, expected, p.now().UTC())
	p.mu.Unlock()
	held := err == nil && e.ReceiptID == ""
	if !held {
		p.cutoverGate.RUnlock()
	}
	return e, held, err
}

func (p *nativePersistence) prepareLocked(a *alert.Alert, expected string, now time.Time) (persistenceEvent, error) {
	key := identity(a)
	if p.inflight[key] || p.replaying[key] {
		return persistenceEvent{}, errUnverified
	}
	if !p.nextSweep.After(now) {
		p.nextSweep = now.Add(time.Hour)
		for k, m := range p.records {
			if _, ok := p.misses[k]; ok && m.ReceiptID == "" && !p.inflight[k] && !m.Alert.EndsAt.Add(120*time.Hour).After(now) {
				delete(p.records, k)
				delete(p.misses, k)
			}
		}
	}
	old, exists := p.records[key]
	if !exists && len(p.records)+len(p.newKeys) >= 65536 {
		return persistenceEvent{}, errors.New("persistence capacity exhausted")
	}
	managed := a.ManagedMember.Episode != ""
	resolved := a.ResolvedAt(now) || a.ManagedOperationKind == "clear"
	if p.held(key, old) {
		return persistenceEvent{}, errUnverified
	}
	// The firing of this clear can still be at the owner or in a file. Accepted now, the clear would be lost.
	// A stored miss proves nothing, a later occurrence can have replaced it.
	if old.ReceiptID == "" && resolved && !p.recovered {
		return persistenceEvent{}, errUnverified
	}
	if expected != "" && expected != old.ReceiptID {
		return persistenceEvent{}, errStale
	}
	if exists && old.Operation == "unconfirmed" && (!managed && !a.StartsAt.Equal(old.StartsAt) || old.Resolved) {
		return persistenceEvent{}, errUnverified
	}
	if exists && managed && a.ManagedMember.Generation < old.ManagedGeneration {
		return persistenceEvent{}, errStale
	}
	if expected == "" && exists && !managed && old.Source == "direct" && old.Operation == "commit" && a.Annotations[alert.WebhookOrder] != "" {
		if replacement, ignore := alert.OrderedWebhook(&old.Alert, a, now); ignore {
			return persistenceEvent{}, errIgnoredWebhook
		} else if replacement != nil {
			*a = *replacement // beginTransition owns this copy.
		}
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
	// receipt through clear. Lease extensions need no new owner transition.
	if exists && !managed && !resolved && !old.Resolved && old.Operation == "commit" &&
		old.ReceiptID != "" && !old.Persistence.Unknown && len(old.Persistence.Rules) == 0 &&
		p.term > 0 && old.Term == p.term && renewalMatches(a, old) {
		p.inflight[key] = true
		return old, nil
	}
	e := old
	overlapMiss := exists && !old.Resolved && old.ReceiptID == "" && a.StartsAt.Before(old.Alert.EndsAt) && a.EndsAt.After(old.StartsAt)
	if !exists || !managed && (old.Resolved && !resolved || !old.StartsAt.Equal(a.StartsAt) && !overlapMiss) {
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
	if proof := p.evidence(e); proof != nil {
		e.Persistence.Unknown = false
		e.Persistence.Revision = proof.Revision
		e.Persistence.Digest = proof.Digest
		e.Persistence.Rules = proof.Match(a.Labels)
		if managed {
			e.Persistence.Rules = proof.Candidates(a.Labels)
		}
	}
	e.Operation = "reserve"
	if e.ReceiptID != "" || len(e.Persistence.Rules) > 0 || e.Persistence.Unknown {
		if e.Incarnation == "" {
			e.Incarnation = uuid.NewString()
		}
		e.ReceiptID = uuid.NewString()
		e.Persistence.evaluate(a.Labels)
	}
	if !exists {
		p.newKeys[key] = true
	}
	// A later direct refire can replace a resolved record under the same
	// key. Preserve its pending proof without charging another capacity slot.
	if e.Persistence.Unknown && e.Incarnation != old.Incarnation {
		p.preparing[key] = e
		p.version++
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
	name, err := p.stagePersistence(data)
	if err != nil {
		return err
	}
	defer os.Remove(name)
	if err = os.Rename(name, p.receiptPath(e)); err != nil {
		return err
	}
	return p.syncDirectory()
}

func (p *nativePersistence) stagePersistence(data []byte) (string, error) {
	f, err := os.CreateTemp(p.dir, ".persistence-*")
	if err != nil {
		return "", err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func (p *nativePersistence) syncDirectory() error {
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
	ordered := expected == "" && a.Annotations[alert.WebhookOrder] != ""
	if ordered {
		copy := *a
		a = &copy
	}
	e, held, err := p.prepareTransition(a, expected)
	if errors.Is(err, errIgnoredWebhook) {
		return provider.PersistenceReceipt{Ignored: true}, nil
	}
	if err != nil {
		return provider.PersistenceReceipt{}, err
	}
	release := func() {
		p.mu.Lock()
		delete(p.inflight, key)
		delete(p.preparing, key)
		delete(p.newKeys, key)
		p.queueVerification(key, p.records[key])
		expired := p.expired[key]
		delete(p.expired, key)
		p.mu.Unlock()
		if held {
			p.cutoverGate.RUnlock()
		}
		if expired != nil {
			p.expiry <- expired
		}
	}
	if e.Operation == "commit" {
		return p.renewal(e, a.EndsAt, release)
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
	if ordered {
		receipt.Ordered = a
	}
	if e.Resolved && held {
		p.mu.RLock()
		_, retiring := p.misses[key]
		p.mu.RUnlock()
		if retiring {
			receipt.Accept = func(stored *alert.Alert) error {
				if !stored.ResolvedAt(p.now()) && stored.ManagedOperationKind != "clear" {
					return errStale
				}
				return p.retireMiss(key)
			}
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
			prior := p.records[key]
			if reserveErr != nil {
				e.Operation = "unconfirmed"
				p.debt.Store(true)
			}
			if held {
				if e.Resolved {
					delete(p.misses, key)
				}
				p.version++
			}
			delete(p.preparing, key)
			delete(p.newKeys, key)
			p.records[key] = e
			p.highWater = max(p.highWater, len(p.records))
			p.mu.Unlock()
			if reserveErr == nil && prior.Source == "direct" && prior.ReceiptID != "" && !prior.Persistence.Unknown && len(prior.Persistence.Rules) == 0 {
				_ = os.Remove(p.extensionPath(prior))
			}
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

// held reports whether a file with a state that memory does not know is still waiting. An unconfirmed
// record knows its file. Caller holds p.mu.
func (p *nativePersistence) held(key string, e persistenceEvent) bool {
	_, waiting := p.waiting[key]
	return waiting && (e.Operation == "commit" || e.ReceiptID == "")
}

func (p *nativePersistence) guard(key, incarnation string, resolved bool) func() bool {
	return func() bool {
		p.mu.RLock()
		defer p.mu.RUnlock()
		e := p.records[key]
		return p.term != 0 && p.term == e.Term && !p.inflight[key] && !p.held(key, e) && e.Operation == "commit" && e.Incarnation == incarnation && e.Resolved == resolved && !e.Persistence.Unknown
	}
}
