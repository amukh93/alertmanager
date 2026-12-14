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

// Renew updates only a known, authorized, open projection for this trusted
// resource and occurrence. It must respect cancellation, tolerate retries,
// and atomically ignore older lease ends even after a receiver restart.
// Never create a firing, submit ordinary traffic or reopen an episode here.
type Renew func(context.Context, Key, uint64, model.Alert) error

// Receiver belongs to one dedicated direct VMAlert scrape notifier. Mount
// only on its private TLS route with a unique random producer credential.
type Receiver struct {
	store                  *Store
	scope, producer, group string
	credential             [32]byte
	submit                 Submit
	renew                  Renew
	now                    func() time.Time

	mu       sync.Mutex
	policy   atomic.Pointer[compiledPolicy]
	since    time.Time
	ordinary map[Key]ordinaryStart
}

type ordinaryStart struct {
	start   time.Time
	cleared bool
}

func newReceiver(store *Store, scope, producer, group, token string, submit Submit, renew Renew) (*Receiver, error) {
	if store == nil || submit == nil || renew == nil || !(Key{scope, producer, group}).valid() || len(token) < 32 || strings.ContainsAny(token, " \t\r\n") {
		return nil, ErrInvalid
	}
	return &Receiver{store: store, scope: scope, producer: producer, group: group, credential: sha256.Sum256([]byte("Bearer " + token)), submit: submit, renew: renew, now: time.Now, ordinary: make(map[Key]ordinaryStart)}, nil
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
		labels := a.Labels.Clone()
		delete(labels, "severity")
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
	old, known := r.ordinary[item.key]
	if known && (a.StartsAt.Before(old.start) || a.StartsAt.Equal(old.start) && old.cleared && a.EndsAt.After(now)) {
		return nil
	}
	var p Policy
	if current.enabled && a.StartsAt.After(current.since) && a.StartsAt.After(r.since) && (!known || a.StartsAt.After(old.start)) {
		p = current.rules.Select(source, item.alert.Labels)
	}
	state, err := r.store.observeVMAlertAt(item.key, source, a, p, now, r.now)
	if errors.Is(err, ErrStale) {
		return nil
	}
	if err != nil {
		return err
	}
	switch state {
	case Immediate:
		if !known && len(r.ordinary) >= r.store.limit {
			clear(r.ordinary)
			r.since = r.now()
		}
		r.ordinary[item.key] = ordinaryStart{a.StartsAt, !a.EndsAt.After(now)}
		return r.submit(ctx, item.alert)
	case Accepted:
		if a.EndsAt.After(now) {
			if !a.EndsAt.After(r.now()) {
				return ErrStale
			}
			return r.renew(ctx, item.key, uint64(a.StartsAt.UnixNano()), item.alert)
		}
	}
	return nil
}
