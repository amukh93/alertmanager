// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/common/model"

	"github.com/prometheus/alertmanager/alert"
)

// Submit receives ordinary alerts only. It must
// preserve per-resource ordering and tolerate retries after partial success.
type Submit func(context.Context, model.Alert) error

// Receiver belongs to one dedicated direct VMAlert scrape notifier. Mount
// only on its private TLS route with a unique random producer credential.
type Receiver struct {
	store                  *Store
	scope, producer, group string
	credential             [32]byte
	submit                 Submit
	now                    func() time.Time

	mu             sync.Mutex
	policy         atomic.Pointer[compiledPolicy]
	pins           map[Key]leasePin
	nextSweep      time.Time
	retiredThrough time.Time
	ordinary       map[Key]ordinaryStart
}

// leasePin keeps a released occurrence on ordinary intake even if unrelated
// traffic rotates the short-lived deduplication cache. Never store payloads.
type leasePin struct {
	start, end  time.Time
	clearFailed bool
}

type ordinaryStart struct {
	start   time.Time
	cleared bool
}

func newReceiver(store *Store, scope, producer, group, token string, submit Submit) (*Receiver, error) {
	if store == nil || submit == nil || !(Key{scope, producer, group}).valid() || len(token) < 32 || strings.ContainsAny(token, " \t\r\n") {
		return nil, ErrInvalid
	}
	return &Receiver{store: store, scope: scope, producer: producer, group: group, credential: sha256.Sum256([]byte("Bearer " + token)), submit: submit, now: time.Now, ordinary: make(map[Key]ordinaryStart), pins: make(map[Key]leasePin)}, nil
}

type sample struct {
	alert model.Alert
	key   Key
	vm    VMAlert
}

func (r *Receiver) decode(body io.Reader, now time.Time) ([]sample, error) {
	raw, err := io.ReadAll(io.LimitReader(body, (4<<20)+1))
	if err != nil || len(raw) > 4<<20 {
		return nil, ErrInvalid
	}
	var alerts []model.Alert
	if json.Unmarshal(raw, &alerts) != nil || len(alerts) == 0 || len(alerts) > 512 {
		return nil, ErrInvalid
	}
	batch := make([]sample, 0, len(alerts))
	seen := make(map[Key]bool)
	for _, a := range alerts {
		// Match ordinary v2 intake before both selection and identity hashing.
		// Reserved metadata must not split a wait across policy revisions.
		delete(a.Labels, "__oscar_managed_native")
		delete(a.Labels, "__oscar_managed_lifecycle")
		delete(a.Annotations, "__oscar_managed_native")
		delete(a.Annotations, "__oscar_managed_lifecycle")
		delete(a.Annotations, "__oscar_fingerprint_conversion")
		delete(a.Annotations, "__oscar_fingerprint_conversion_resolution")
		for k, v := range a.Labels {
			if v == "" {
				delete(a.Labels, k)
			}
		}
		if alert.Validate(&a) != nil || a.Labels["alertname"] == "" || string(a.Labels["alertgroup"]) != r.group || a.Labels["type"] != "vmalert" || a.StartsAt.Unix() <= 0 || a.StartsAt.After(now) || a.EndsAt.IsZero() || a.EndsAt.After(now.Add(24*time.Hour)) {
			return nil, ErrInvalid
		}
		if a.EndsAt.After(now) && a.EndsAt.Sub(now) < 30*time.Second {
			return nil, ErrStale
		}
		labels := a.Labels
		data, err := json.Marshal(labels)
		if err != nil {
			return nil, err
		}
		hash := sha256.Sum256(data)
		key := Key{r.scope, r.producer, hex.EncodeToString(hash[:])}
		if seen[key] {
			return nil, ErrInvalid
		}
		seen[key] = true
		payload, err := json.Marshal(a)
		if err != nil || len(payload) > 128<<10 {
			return nil, ErrInvalid
		}
		batch = append(batch, sample{a, key, VMAlert{a.StartsAt, a.EndsAt, payload, strings.EqualFold(string(a.Labels["severity"]), "critical")}})
	}
	return batch, nil
}

func (r *Receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	now := r.now()
	auth := sha256.Sum256([]byte(req.Header.Get("Authorization")))
	if req.TLS == nil || len(req.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare(auth[:], r.credential[:]) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if req.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	batch, err := r.decode(req.Body, now)
	if errors.Is(err, ErrStale) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	status := http.StatusOK
	for _, item := range batch {
		if err := r.receive(req.Context(), item, now); err != nil {
			status = http.StatusServiceUnavailable
		}
	}
	w.WriteHeader(status)
}

func (r *Receiver) receive(ctx context.Context, item sample, now time.Time) error {
	if item.vm.EndsAt.After(now) && !item.vm.EndsAt.After(r.now()) {
		return ErrStale
	}
	source := Source{Type: "vmalert", VerifiedScrape: true}
	a := item.vm
	current := r.policy.Load()
	if current == nil {
		return ErrConflict
	}
	// Active ordinary leases do not occupy pending wait slots. Reclaim
	// expired entries on ingress, at most once per minute. Direct producers
	// supply an end time no more than 24 hours ahead.
	if !now.Before(r.nextSweep) {
		for k, v := range r.pins {
			if !v.clearFailed && !v.end.After(now) {
				// A late renewal or clear still belongs to ordinary intake.
				// Advance only through the retired source start, never to
				// wall time or the end of the sender lease. Existing waits
				// continue under their own pinned policy.
				if v.start.After(r.retiredThrough) {
					r.retiredThrough = v.start
				}
				delete(r.pins, k)
			}
		}
		r.nextSweep = now.Add(time.Minute)
	}
	pin, pinned := r.pins[item.key]
	if pinned && a.StartsAt.Before(pin.start) {
		return nil
	}
	if pinned && pin.start.Equal(a.StartsAt) {
		if a.EndsAt.After(pin.end) {
			r.pins[item.key] = leasePin{start: a.StartsAt, end: a.EndsAt}
		}
		err := r.submit(ctx, item.alert)
		if !a.EndsAt.After(now) {
			if err != nil {
				// Keep this source start eligible for a retry even if the
				// original lease expires while a newer wait is pending.
				pin.clearFailed = true
				r.pins[item.key] = pin
				return err
			}
			delete(r.pins, item.key)
			r.remember(item.key, ordinaryStart{a.StartsAt, true})
		}
		return err
	}
	old, known := r.ordinary[item.key]
	if known && (a.StartsAt.Before(old.start) || a.StartsAt.Equal(old.start) && old.cleared && a.EndsAt.After(now)) {
		return nil
	}
	// A newer wait must not swallow retries for an already admitted alert.
	if known && a.StartsAt.Equal(old.start) {
		if !a.EndsAt.After(now) {
			r.ordinary[item.key] = ordinaryStart{a.StartsAt, true}
		}
		return r.submit(ctx, item.alert)
	}
	var p Policy
	if current.enabled && a.StartsAt.After(current.since) && a.StartsAt.After(r.retiredThrough) && (!known || a.StartsAt.After(old.start)) {
		p = current.rules.Select(source, item.alert.Labels)
	}
	hint, bound := r.store.vmBound.Load(item.key)
	transferring := bound && hint.(time.Time).IsZero() && a.EndsAt.After(now)
	state, err := r.store.observeVMAlertAt(item.key, source, a, p, now, r.now, true)
	if errors.Is(err, ErrStale) {
		return nil
	}
	if err != nil {
		return err
	}
	switch state {
	case Immediate:
		if transferring {
			delete(r.ordinary, item.key)
			r.pins[item.key] = leasePin{start: a.StartsAt, end: a.EndsAt}
		} else {
			r.remember(item.key, ordinaryStart{a.StartsAt, !a.EndsAt.After(now)})
		}
		return r.submit(ctx, item.alert)
	case Accepted, Qualified:
		return ErrConflict
	}
	return nil
}

func (r *Receiver) remember(k Key, start ordinaryStart) {
	if len(r.ordinary) >= r.store.limit {
		clear(r.ordinary)
	}
	r.ordinary[k] = start
}
