// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"container/heap"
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

	mu       sync.Mutex
	policy   atomic.Pointer[compiledPolicy]
	ordinary map[Key]*ordinaryStart
	expiry   expiryHeap
	capacity int
}

func newReceiver(store *Store, scope, producer, group, token string, submit Submit) (*Receiver, error) {
	if store == nil || submit == nil || !(Key{scope, producer, group}).valid() || len(token) < 32 || strings.ContainsAny(token, " \t\r\n") {
		return nil, ErrInvalid
	}
	return &Receiver{store: store, scope: scope, producer: producer, group: group, credential: sha256.Sum256([]byte("Bearer " + token)), submit: submit, now: time.Now, ordinary: make(map[Key]*ordinaryStart), capacity: admissionLimit}, nil
}

var errExpiredInQueue = errors.New("firing expired while queued")

type sample struct {
	alert model.Alert
	key   Key
	vm    VMAlert
}

func shortWaitValidity(end, now time.Time) bool {
	return end.After(now) && end.Sub(now) < 30*time.Second
}

func (r *Receiver) bound(a model.Alert) bool {
	// New packages use a reserved, versioned binding. Preserve older
	// installations' exact source group, including an identically named group.
	all := r.scope == "oscar-local-v1" && r.producer == "vmalert-direct-v1" && r.group == "all-vmalert"
	return a.Labels["type"] == "vmalert" && (all || string(a.Labels["alertgroup"]) == r.group)
}

func (r *Receiver) decode(body io.Reader, now time.Time) ([]sample, error) {
	return r.decodeBatch(body, now, false)
}

func (r *Receiver) decodeBatch(body io.Reader, now time.Time, shared bool) ([]sample, error) {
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
		bound := r.bound(a)
		if alert.Validate(&a) != nil || a.Labels["alertname"] == "" || a.StartsAt.Unix() <= 0 || a.StartsAt.After(now) || a.EndsAt.IsZero() {
			return nil, ErrInvalid
		}
		if (!shared && !bound) || (bound && a.EndsAt.After(now.Add(24*time.Hour))) {
			return nil, ErrInvalid
		}
		if !shared && shortWaitValidity(a.EndsAt, now) {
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
		if !bound {
			batch = append(batch, sample{alert: a})
			continue
		}
		payload, err := json.Marshal(a)
		if err != nil || len(payload) > 128<<10 {
			return nil, ErrInvalid
		}
		batch = append(batch, sample{a, key, VMAlert{a.StartsAt, a.EndsAt, payload, strings.EqualFold(string(a.Labels["severity"]), "critical")}})
	}
	return batch, nil
}

// SharedNotifier is only for a trusted VMAlert sender serving several groups.
// Only the configured binding and type may participate in a wait.
func (r *ManagedReceiver) SharedNotifier() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { r.receiver.serve(w, req, true) })
}

func (r *Receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.serve(w, req, false)
}

func (r *Receiver) serve(w http.ResponseWriter, req *http.Request, shared bool) {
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
	// A launcher probe must not queue behind alert delivery or create an occurrence.
	if probe := req.Header.Values("X-OSCAR-Qualification-Probe"); len(probe) > 0 {
		if !shared || len(probe) != 1 || probe[0] != "shared-v1" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(io.LimitReader(req.Body, 3))
		if err != nil || string(body) != "[]" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.Context().Err() != nil || r.policy.Load() == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("X-OSCAR-Qualification-Ready", "shared-v1")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	batch, err := r.decodeBatch(req.Body, now, shared)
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
		// Keep ordering across mixed batches. Never turn a queued firing into a clear.
		if shared && !r.bound(item.alert) {
			end := item.alert.EndsAt
			if (end.After(now) && !end.After(r.now())) || r.submit(req.Context(), item.alert) != nil {
				status = http.StatusServiceUnavailable
			}
			continue
		}
		err := r.receive(req.Context(), item, now)
		if shared && errors.Is(err, errExpiredInQueue) {
			// Route the retry evidence to the current owner. The store may
			// have already transferred this start without submitting a raise.
			old := r.lookup(item.key, now)
			if old != nil && old.start.Equal(item.vm.StartsAt) && !old.submitted && !old.cleared {
				old.skipped = old.skipped.add(item.vm.EndsAt)
				err = nil
			} else {
				err = r.store.rememberExpired(item.key, item.vm)
			}
		}
		if err != nil {
			status = http.StatusServiceUnavailable
		}
	}
	if r.store.checkpointRefreshes(batch) != nil {
		status = http.StatusServiceUnavailable
	}
	w.WriteHeader(status)
}

func (r *Receiver) receive(ctx context.Context, item sample, now time.Time) error {
	if item.vm.EndsAt.After(now) && !item.vm.EndsAt.After(r.now()) {
		return errExpiredInQueue
	}
	source := Source{Type: "vmalert", VerifiedScrape: true}
	a := item.vm
	current := r.policy.Load()
	if current == nil {
		return ErrConflict
	}
	old := r.lookup(item.key, now)
	if old != nil {
		if a.StartsAt.Before(old.start) || a.StartsAt.Equal(old.start) && old.cleared && a.EndsAt.After(now) {
			return nil
		}
		if a.StartsAt.Equal(old.start) {
			return r.submitKnown(ctx, item, old, now)
		}
	}
	// New keys cannot displace a live admission. Existing waits have
	// reserved headroom up to the store's independent pending limit.
	// A zero hint means a live binding, never a discarded tombstone.
	full := old == nil && len(r.ordinary) >= r.capacity
	if full {
		hint, ok := r.store.vmBound.Load(item.key)
		full = !ok || !hint.(time.Time).IsZero()
		if full && a.EndsAt.After(now) {
			return ErrCapacity
		}
	}
	var p Policy
	// Attach sets since to boot. A restored binding is evidence that the
	// pre-boot occurrence was waiting, even after verification expires.
	hint, bound := r.store.vmBound.Load(item.key)
	if current.enabled && (a.StartsAt.After(current.since) || bound && (hint.(time.Time).IsZero() || a.StartsAt.Equal(hint.(time.Time)))) {
		p = current.rules.Select(source, item.alert.Labels)
	}
	var skipped skippedEnds
	state, err := r.store.observeVMAlertAt(item.key, source, a, p, now, r.now, &skipped)
	if errors.Is(err, ErrStale) {
		return nil
	}
	if err != nil {
		return err
	}
	switch state {
	case Immediate:
		if full {
			return ErrCapacity
		}
		entry := r.remember(item.key, a.StartsAt, a.EndsAt, now)
		entry.skipped = skipped
		return r.submitKnown(ctx, item, entry, now)
	case Accepted, Qualified:
		return ErrConflict
	}
	return nil
}

// A retry of a clear must reach ordinary intake even if a newer start is
// waiting. Only successful clears close an occurrence. Repeated clears
// and failed retries cannot extend the retention window.
func (r *Receiver) submitKnown(ctx context.Context, item sample, old *ordinaryStart, now time.Time) error {
	end := item.vm.EndsAt
	if end.After(now) {
		// The wait may have transferred while the sample expired. Never
		// submit it as a clear or let a retry close an unraised occurrence.
		if !end.After(r.now()) {
			if !old.submitted {
				old.skipped = old.skipped.add(end)
			}
			return nil
		}
		if until := end.Add(admissionGrace); until.After(old.until) {
			old.until = until
			heap.Fix(&r.expiry, old.index)
		}
		if err := r.submit(ctx, item.alert); err != nil {
			return err
		}
		old.submitted = true
		old.skipped = nil
		return nil
	}
	if !old.submitted && old.skipped.contains(end) {
		return nil
	}
	if err := r.submit(ctx, item.alert); err != nil {
		return err
	}
	if !old.cleared {
		old.cleared = true
		old.until = r.now().Add(admissionGrace)
		heap.Fix(&r.expiry, old.index)
	}
	return nil
}
