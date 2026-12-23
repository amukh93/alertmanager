// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package v2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/config"
	"github.com/prometheus/alertmanager/provider"
)

type (
	persistenceRestore struct{}
	persistenceReplace struct{}
)

var errReplayPending = errors.New("persistence replay in progress")

// ConfigurePersistence installs a separate publisher without loading managed inhibition.
func (api *API) ConfigurePersistence(c *config.Coordinator, dir string, key []byte, forbidden ...[]byte) error {
	if len(key) == 0 {
		return nil
	}
	if len(key) < 32 || c == nil || dir == "" {
		return errors.New("invalid persistence configuration")
	}
	for _, other := range forbidden {
		if string(key) == string(other) {
			return errors.New("persistence credential reused")
		}
	}
	p := newPersistence(dir)
	if err := p.load(); err != nil {
		p.broken = true
		api.logger.Error("Native persistence overlay unavailable", "err", err)
	}
	api.persistence = p
	api.persistenceKey = key
	api.Handler = api.persistenceRoutes(api.Handler, c, key)
	return nil
}

func (api *API) installPersistence() error {
	store, ok := api.alerts.(interface {
		SetPersistence(provider.PersistenceAdmission, func(*alert.Alert))
	})
	o := api.managedOwner
	p := api.persistence
	if p == nil {
		return nil
	}
	if !ok || o == nil || string(api.persistenceKey) == o.client.token {
		return errors.New("persistence requires a distinct managed owner")
	}
	p.compatible = api.conversionCallbackReady
	p.restrictions = api.restrictions
	p.current = api.alerts.Get
	p.send = api.sendPersistence

	store.SetPersistence(p.admit, func(a *alert.Alert) {
		select {
		case p.expiry <- a:
		case <-o.store.ManagedShutdown():
		}
	})
	go func() {
		for {
			select {
			case a := <-p.expiry:
				api.persistenceExpired(a)
			case <-o.store.ManagedShutdown():
				return
			}
		}
	}()
	o.persistence.Store(api)
	return nil
}

func (api *API) sendPersistence(ctx context.Context, e persistenceEvent) error {
	var ack struct{ Accepted bool }
	if err := api.managedOwner.client.call(ctx, "persistence", e, &ack); err != nil || !ack.Accepted {
		api.logger.Error("Native persistence handoff unavailable", "operation", e.Operation, "admitted_at", e.Persistence.AdmittedAt)
		api.persistence.debt.Store(true)
		if errors.Is(err, errRefused) || errors.Is(err, errUnsettled) {
			return fmt.Errorf("%w: %w", errUnverified, err)
		}
		return errUnverified
	}
	return nil
}

func (api *API) wakePersistence() {
	if p := api.persistence; p != nil {
		select {
		case p.wake <- struct{}{}:
		default:
		}
	}
}

func (api *API) persistenceExpired(a *alert.Alert) {
	p := api.persistence
	key := identity(a)
	p.mu.Lock()
	if p.inflight[key] || p.held(key, p.records[key]) {
		p.expired[key] = a
		p.mu.Unlock()
		return
	}
	e, ok := p.records[key]
	p.mu.Unlock()
	// Operator retirement updates EndsAt in the provider's ordered batch
	// without a new source admission. Only its exact managed stamp qualifies.
	retired := e.Source == "managed" && a.ManagedMember.Generation == e.ManagedGeneration &&
		a.ResolvedAt(p.now()) && a.EndsAt.Before(e.Alert.EndsAt)
	if !ok || !e.StartsAt.Equal(a.StartsAt) || !retired && !a.EndsAt.Equal(e.Alert.EndsAt) || e.Fingerprint != a.Fingerprint().String() {
		return
	}
	if p.current != nil {
		if _, err := p.current(a.Fingerprint()); err == nil {
			return
		}
	}
	if !e.Resolved && e.ReceiptID != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ended := *a
		ended.EndsAt = p.now()
		if ended.ManagedMember.Episode != "" {
			ended.ManagedMember.Generation = e.ManagedGeneration
		}
		receipt, err := p.beginTransition(ctx, &ended, e.ReceiptID)
		if err == nil {
			err = receipt.Accept(&ended)
		}
		if err == nil {
			err = receipt.Complete(&ended)
		} else if receipt.Complete != nil {
			_ = receipt.Complete(nil)
		}
		if err != nil {
			api.logger.Error("Native persistence recovery requires reconciliation", "err", err)
			return
		}
	}
	p.cutoverGate.RLock()
	defer p.cutoverGate.RUnlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	current := p.records[key]
	if p.inflight[key] || !current.StartsAt.Equal(a.StartsAt) || current.Fingerprint != e.Fingerprint || current.Operation != "commit" ||
		!current.Resolved && (current.ReceiptID != "" || current.Generation != e.Generation) {
		return
	}
	if _, ok := p.misses[key]; ok && current.ReceiptID == "" {
		p.inflight[key] = true
		p.mu.Unlock()
		err := p.retireMiss(key)
		p.mu.Lock()
		delete(p.inflight, key)
		delete(p.expired, key)
		if err != nil {
			api.logger.Error("Failed to retire persistence miss")
			return
		}
	}
	delete(p.records, key)
	if current.ReceiptID == "" {
		delete(p.misses, key)
		if !current.Resolved {
			p.version++
		}
	}
	delete(p.verify, key)
}

// The managed owner loop is the sole term acquirer and journal replayer.
func (api *API) syncPersistence(ctx context.Context, version int, ownerTerm int64) error {
	p := api.persistence
	p.mu.Lock()
	if version != 1 || p.claimed > 0 && ownerTerm != p.claimed {
		p.term = 0
		claimed := p.claimed
		p.mu.Unlock()
		if version != 1 && claimed == 0 {
			if version == 0 {
				p.mu.Lock()
				p.recovered = true
				p.mu.Unlock()
			}
			return nil
		}
		return errUnverified
	}
	term := p.claimed
	if p.scans > 0 {
		// The owner answers again under the same term. After one complete scan memory knows all states,
		// so admission does not wait for another one.
		p.term = term
	}
	p.mu.Unlock()
	if term == 0 || p.scan != nil || p.debt.Load() {
		if err := api.recoverPersistence(ctx, term); err != nil {
			// Files that wait for a later pass do not end a term that is already open.
			pending := errors.Is(err, errReplayPending)
			if !pending {
				p.closeScan()
				p.debt.Store(true)
			}
			p.mu.Lock()
			open := pending && p.term > 0
			if !open {
				p.term = 0
			}
			p.mu.Unlock()
			if !open {
				return err
			}
		}
	}
	p.mu.Lock()
	p.term = p.claimed
	term = p.term
	p.mu.Unlock()
	if err := p.retryExtensions(); err != nil {
		return err
	}
	p.verifyBindings(ctx)
	select {
	case <-p.wake:
		var ack struct{ Accepted bool }
		if err := api.managedOwner.client.call(ctx, "persistence", map[string]any{"operation": "wake", "term": term}, &ack); err != nil || !ack.Accepted {
			api.wakePersistence()
			return errUnverified
		}
	default:
	}
	return nil
}

func (api *API) recoverPersistence(ctx context.Context, term int64) error {
	p := api.persistence
	cursor := ""
	for !p.ownerRestored {
		var page struct {
			Accepted              bool
			Term                  int64
			Cursor                string
			Records, Reservations []persistenceEvent
		}
		if err := api.managedOwner.client.call(ctx, "persistence", map[string]any{"operation": "recover", "term": term, "cursor": cursor}, &page); err != nil {
			return err
		}
		if !page.Accepted || page.Term < 1 || term != 0 && page.Term != term || len(page.Records)+len(page.Reservations) > 100 || page.Cursor != "" && page.Cursor <= cursor {
			return errUnverified
		}
		term = page.Term
		p.mu.Lock()
		p.claimed = term
		p.mu.Unlock()
		for _, event := range page.Records {
			event.Operation = "commit"
			if err := api.restorePersistence(ctx, event); err != nil {
				return err
			}
		}
		for _, event := range page.Reservations {
			if !managedUUID.MatchString(event.ReceiptID) {
				return errUnverified
			}
			if _, err := os.Stat(p.receiptPath(event)); err != nil {
				// A new owner cannot infer acceptance or refusal from missing local evidence.
				if _, err := os.Stat(p.refusedPath(event.ReceiptID)); err != nil {
					return errUnverified
				}
				event.Operation, event.Term = "cancel", term
				if err := p.send(ctx, event); err != nil {
					return err
				}
			}
		}
		cursor = page.Cursor
		if cursor == "" {
			p.ownerRestored = true
			break
		}
	}
	if p.scan == nil {
		p.debt.Store(false)
		dir, err := os.Open(p.dir)
		if err != nil {
			return err
		}
		p.scan = dir
	}
	names, err := p.scan.Readdirnames(100)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(names) < 100 {
		p.closeScan()
	}
	for _, file := range names {
		if strings.HasPrefix(file, "renewal-") {
			if err := p.pruneExtension(file); err != nil {
				return err
			}
			continue
		}
		if !strings.HasPrefix(file, "persistence-") || !strings.HasSuffix(file, ".json") {
			continue
		}
		if err := api.replayJournal(ctx, term, filepath.Join(p.dir, file)); err != nil {
			return fmt.Errorf("replay %s: %w", file, err)
		}
	}
	if p.unproven {
		if err := p.send(ctx, persistenceEvent{Operation: "wake", Term: term}); err != nil {
			return err
		}
		p.unproven = false
	}
	if p.scan != nil {
		return errReplayPending
	}
	p.mu.Lock()
	p.recovered = true
	var expired []*alert.Alert
	for key, files := range p.waiting {
		for receipt, scan := range files {
			if scan != p.scans {
				delete(files, receipt)
			}
		}
		if a := p.endHold(key); a != nil {
			expired = append(expired, a)
		}
	}
	p.mu.Unlock()
	for _, a := range expired {
		p.expiry <- a
	}
	p.scans++
	if len(p.refusals) == 0 {
		clear(p.busy)
	}
	return nil
}

func projectionMatches(a *alert.Alert, e persistenceEvent) bool {
	return a != nil && a.StartsAt.Equal(e.StartsAt) && a.EndsAt.Equal(e.Alert.EndsAt) && a.Annotations.Equal(e.Alert.Annotations) && a.Labels.Equal(e.Alert.Labels) && a.GeneratorURL == e.Alert.GeneratorURL
}

func (api *API) restorePersistence(ctx context.Context, e persistenceEvent) error {
	p := api.persistence
	if !managedUUID.MatchString(e.Incarnation) || !managedUUID.MatchString(e.ReceiptID) || e.Generation < 1 || e.Fingerprint != e.Alert.Fingerprint().String() || !e.StartsAt.Equal(e.Alert.StartsAt) {
		return errUnverified
	}
	if err := p.restoreExtension(&e); err != nil {
		return err
	}
	set := config.PersistenceSet{Revision: e.Persistence.Revision, Rules: e.Persistence.Rules}
	if len(set.Rules) > 0 {
		if err := set.Compile(); err != nil {
			return err
		}
		e.Persistence.Rules = set.Rules
	}
	key := e.Fingerprint
	if e.Source == "managed" {
		key = e.EpisodeKey
	}
	if e.Source == "direct" && p.current != nil {
		if current, err := p.current(e.Alert.Fingerprint()); err == nil {
			// The provider holds one occurrence of an alert. The later one counts.
			if e.StartsAt.Before(current.StartsAt) {
				return nil
			}
			if e.StartsAt.After(current.StartsAt) {
				ctx = context.WithValue(ctx, persistenceReplace{}, true)
			}
			// The provider keeps the later end when it merges two states of one occurrence.
			if e.StartsAt.Equal(current.StartsAt) && current.EndsAt.After(e.Alert.EndsAt) && (!e.Resolved || current.ResolvedAt(p.now())) {
				e.Alert.EndsAt = current.EndsAt
			}
		}
	}
	p.mu.Lock()
	old := p.records[key]
	if old.Incarnation == e.Incarnation && old.Generation > e.Generation && old.Operation == "unconfirmed" {
		p.mu.Unlock()
		return nil
	}
	if p.inflight[key] || old.Incarnation == e.Incarnation && old.Generation > e.Generation {
		p.mu.Unlock()
		return errUnverified
	}
	if old.Fingerprint == "" && len(p.records)+len(p.newKeys) >= 65536 {
		p.mu.Unlock()
		return errUnverified
	}
	p.records[key] = e
	if old.ReceiptID == "" && old.Fingerprint != "" || e.Persistence.Unknown && e.Incarnation != old.Incarnation {
		p.version++
	}
	p.queueVerification(key, e)
	p.mu.Unlock()
	if e.Source == "direct" && p.current != nil {
		if current, err := p.current(e.Alert.Fingerprint()); err == nil {
			if projectionMatches(current, e) && old.Incarnation == e.Incarnation && old.Generation == e.Generation {
				return nil
			}
		} else if e.Resolved {
			return nil
		}
		a := alert.New(e.Alert, p.now(), false)
		if err := api.alerts.Put(context.WithValue(ctx, persistenceRestore{}, e), a); err != nil {
			return err
		}
		current, err := p.current(a.Fingerprint())
		if err != nil || !projectionMatches(current, e) {
			return errUnverified
		}
	}
	return nil
}

func (p *nativePersistence) closeScan() {
	if p.scan != nil {
		_ = p.scan.Close()
		p.scan = nil
	}
}

func (api *API) replayJournal(ctx context.Context, term int64, name string) error {
	p := api.persistence
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var journal persistenceJournal
	if json.Unmarshal(data, &journal) != nil {
		return errUnverified
	}
	e := journal.persistenceEvent
	if !managedUUID.MatchString(e.ReceiptID) || name != p.receiptPath(e) {
		return errUnverified
	}
	key := e.Fingerprint
	if e.Source == "managed" {
		key = e.EpisodeKey
	}
	p.mu.Lock()
	if p.inflight[key] || p.replaying[key] {
		p.mu.Unlock()
		p.skipBusy(key, e.ReceiptID)
		return nil
	}
	p.replaying[key] = true
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.replaying, key)
		var expired *alert.Alert
		// The first scan can still find another file of this alert.
		if p.scans > 0 {
			expired = p.endHold(key)
		}
		p.mu.Unlock()
		if expired != nil {
			p.expiry <- expired
		}
	}()
	// A refresh may have atomically replaced the journal before we claimed the member.
	current, err := os.ReadFile(name)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if !bytes.Equal(data, current) {
		p.skipBusy(key, e.ReceiptID)
		return nil
	}
	p.mu.RLock()
	open := p.term > 0
	p.mu.RUnlock()
	next, err := api.replayTransition(ctx, term, key, name, journal)
	if err != nil || next == nil || !open {
		return err
	}
	// Do not leave the queued state for the next scan. A sender that repeats faster than a scan would have
	// queued another one by then. The first scan does leave it, so that admission opens sooner.
	_, err = api.replayTransition(ctx, term, key, p.receiptPath(*next), persistenceJournal{persistenceEvent: *next})
	return err
}

// replayTransition sends one state to the owner. It returns the queued state when that is now a file of its own.
func (api *API) replayTransition(ctx context.Context, term int64, key, name string, journal persistenceJournal) (*persistenceEvent, error) {
	p := api.persistence
	e := journal.persistenceEvent
	e.Term = term
	var refusal error
	switch e.Operation {
	case "reserve", "cancel":
		e.Operation = "cancel"
	case "commit":
		reserve := e
		reserve.Operation = "reserve"
		// The owner refuses to repeat a reservation whose end the provider has changed, but accepts its commit.
		if refusal = p.send(ctx, reserve); errors.Is(refusal, errRefused) {
			refusal = nil
		}
	default:
		return nil, errUnverified
	}
	if refusal == nil {
		refusal = p.send(ctx, e)
	}
	if errors.Is(refusal, errUnsettled) {
		if err := p.send(ctx, persistenceEvent{Operation: "wake", Term: term}); err != nil {
			return nil, err
		}
		return nil, api.keep(key, e.ReceiptID, refusal)
	}
	if refusal != nil {
		if !errors.Is(refusal, errRefused) {
			return nil, refusal
		}
		if final, err := p.refusedForGood(ctx, key, e); err != nil || !final {
			p.wait(key, e.ReceiptID)
			return nil, err
		}
	} else if e.Operation == "commit" {
		if err := api.restorePersistence(ctx, e); err != nil {
			return nil, api.keep(key, e.ReceiptID, err)
		}
	}
	delete(p.refusals, e.ReceiptID)
	if next := journal.Queued; next != nil {
		if next.Incarnation != e.Incarnation || next.Generation <= e.Generation || next.Operation != "commit" || !managedUUID.MatchString(next.ReceiptID) {
			return nil, errUnverified
		}
		if err := p.journal(*next); err != nil {
			return nil, err
		}
		p.debt.Store(true)
		p.wait(key, next.ReceiptID)
		p.mu.Lock()
		if record := p.records[key]; record.ReceiptID == next.ReceiptID {
			record.original = nil
			p.records[key] = record
		}
		p.mu.Unlock()
	}
	if refusal != nil {
		if err := api.setAside(key, name, journal.Operation, e.ReceiptID, refusal); err != nil {
			return nil, err
		}
	} else if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	p.mu.Lock()
	delete(p.waiting[key], e.ReceiptID)
	p.mu.Unlock()
	return journal.Queued, nil
}

// After a restart only the file knows the later state. Hold the alert until the file is dealt with.
func (p *nativePersistence) wait(key, receipt string) {
	p.mu.Lock()
	p.waitLocked(key, receipt)
	p.mu.Unlock()
}

func (p *nativePersistence) waitLocked(key, receipt string) {
	if p.waiting[key] == nil {
		p.waiting[key] = map[string]int{}
	}
	p.waiting[key][receipt] = p.scans
}

// endHold releases an alert that waits for no file any longer. It returns an expiry that the caller must
// repeat after it has released p.mu.
func (p *nativePersistence) endHold(key string) *alert.Alert {
	files, held := p.waiting[key]
	if !held || len(files) > 0 {
		return nil
	}
	delete(p.waiting, key)
	a := p.expired[key]
	if a == nil || p.inflight[key] {
		return nil
	}
	delete(p.expired, key)
	return a
}

// The owner is available, so a failure of one file leaves only its alert waiting.
func (api *API) keep(key, receipt string, reason error) error {
	api.logger.Error("Native persistence handoff file kept for a later scan", "receipt_id", receipt, "reason", reason)
	api.persistence.skipBusy(key, receipt)
	return nil
}

func (p *nativePersistence) skipBusy(key, receipt string) {
	p.busy[key] = p.scans
	p.mu.Lock()
	// While admission is open, memory knows the states of all files that no scan has read.
	if _, waiting := p.waiting[key]; waiting || p.term == 0 {
		p.waitLocked(key, receipt)
	}
	p.mu.Unlock()
	p.debt.Store(true)
}

// A refusal can depend on another file of the same alert that was not replayed yet. It is final
// when the owner repeats it after a complete scan that skipped no such file, under a current term.
func (p *nativePersistence) refusedForGood(ctx context.Context, key string, e persistenceEvent) (bool, error) {
	proven := false
	if e.Operation == "commit" {
		// Release the reservation now, another file can wait for it.
		e.Operation = "cancel"
		err := p.send(ctx, e)
		if err != nil && !errors.Is(err, errRefused) && !errors.Is(err, errUnsettled) {
			return false, err
		}
		proven = err == nil
	}
	first, seen := p.refusals[e.ReceiptID]
	skipped, busy := p.busy[key]
	if !seen || p.scans <= first || busy && skipped >= first {
		p.refusals[e.ReceiptID] = p.scans
		// One request at the end of the pass proves the term for all of them.
		p.unproven = p.unproven || !proven
		return false, nil
	}
	if !proven {
		if err := p.send(ctx, persistenceEvent{Operation: "wake", Term: e.Term}); err != nil {
			return false, err
		}
	}
	return true, nil
}

func (p *nativePersistence) refusedPath(receipt string) string {
	return filepath.Join(p.dir, "refused", receipt+".json")
}

func (api *API) setAside(key, name, operation, receipt string, reason error) error {
	p := api.persistence
	target := p.refusedPath(receipt)
	dir := filepath.Dir(target)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	// No sync: after a crash the file is in one of the two directories, and replay sets it aside again.
	if err := os.Rename(name, target); err != nil {
		return err
	}
	api.logger.Error("Native persistence handoff file set aside", "receipt_id", receipt, "operation", operation, "file", target, "reason", reason)
	// An unconfirmed record would refuse every later post of this alert.
	p.mu.Lock()
	if p.records[key].ReceiptID == receipt {
		delete(p.records, key)
		delete(p.verify, key)
	}
	p.mu.Unlock()
	return nil
}

func (p *nativePersistence) admit(ctx context.Context, a *alert.Alert) (provider.PersistenceReceipt, error) {
	if ctx.Value(persistenceRestore{}) != nil {
		key, fp, start := identity(a), a.Fingerprint().String(), a.StartsAt
		restored, direct := ctx.Value(persistenceRestore{}).(persistenceEvent)
		if !direct {
			p.mu.RLock()
			_, known := p.records[key]
			term := p.term
			p.mu.RUnlock()
			if !known {
				if term == 0 {
					return provider.PersistenceReceipt{}, errUnverified
				}
				return p.begin(ctx, a)
			}
		}
		return provider.PersistenceReceipt{Replace: ctx.Value(persistenceReplace{}) != nil, Ready: func() bool {
			p.mu.RLock()
			defer p.mu.RUnlock()
			e, ok := p.records[key]
			if !ok || direct && (e.Incarnation != restored.Incarnation || e.Resolved != restored.Resolved || !projectionMatches(a, e)) {
				return false
			}
			if e.Fingerprint != fp || !e.StartsAt.Equal(start) || p.inflight[key] || p.held(key, e) {
				return false
			}
			return e.ReceiptID == "" || p.term > 0 && e.Term == p.term && e.Operation == "commit" && !e.Persistence.Unknown
		}}, nil
	}
	return p.begin(ctx, a)
}
