// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package v2

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/config"
)

type persistenceMiss struct {
	Fingerprint      string
	StartsAt, EndsAt time.Time
	Generation       int64
}

// Closed intervals from verified local activations only. Gaps stay unknown.
type persistenceEpoch struct {
	Since, Until time.Time
	Set          config.PersistenceSet
	Digest       string
}

const maxEpochs = 4

type persistenceBinding struct {
	Incarnation string
	AdmittedAt  time.Time
	Revision    int64
	Digest      string
}

func (e persistenceEvent) binding() persistenceBinding {
	d := e.Persistence
	return persistenceBinding{e.Incarnation, d.AdmittedAt.UTC(), d.Revision, d.Digest}
}

// Retain one copy per policy while any unverified incarnation still needs
// it. The next publication removes settled proofs. The overlay byte cap
// applies to proofs too. An oversized change cannot evict live evidence.
type persistenceProof struct {
	Set      config.PersistenceSet
	Digest   string
	Bindings []persistenceBinding
}

type persistenceOverlay struct {
	Proofs   map[int64]*persistenceProof
	History  []persistenceEpoch
	Snapshot string
	Set      config.PersistenceSet
	Misses   map[string]persistenceMiss
}

func (p *nativePersistence) load() error {
	data, err := os.ReadFile(filepath.Join(p.dir, "oscar-persistence.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var disk persistenceOverlay
	if len(data) > 32<<20 || json.Unmarshal(data, &disk) != nil || disk.Set.Compile() != nil || len(disk.Misses) > 65536 {
		return errUnverified
	}
	if disk.Snapshot != "" && !managedUUID.MatchString(disk.Snapshot) {
		return errUnverified
	}
	if len(disk.History) > maxEpochs {
		return errUnverified
	}
	for i := range disk.History {
		h := &disk.History[i]
		if !h.Since.Before(h.Until) || h.Set.Compile() != nil || h.Set.Digest != h.Digest ||
			h.Set.Revision >= disk.Set.Revision || i > 0 && (disk.History[i-1].Until.After(h.Since) || disk.History[i-1].Set.Revision >= h.Set.Revision) {
			return errUnverified
		}
	}
	proofs := map[persistenceBinding]*config.PersistenceSet{}
	for rev, proof := range disk.Proofs {
		if proof == nil || proof.Set.Revision != rev || rev > disk.Set.Revision || proof.Set.Compile() != nil || proof.Set.Digest != proof.Digest ||
			rev == disk.Set.Revision && proof.Set.Digest != disk.Set.Digest {
			return errUnverified
		}
		for _, id := range proof.Bindings {
			if !managedUUID.MatchString(id.Incarnation) || id.AdmittedAt.IsZero() || proofs[id] != nil || len(proofs) >= 65536 {
				return errUnverified
			}
			proofs[id] = &proof.Set
		}
	}
	p.proofs = proofs
	p.history = disk.History
	p.snapshot = disk.Snapshot
	retired, err := os.ReadFile(p.retirementPath())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for key := range strings.FieldsSeq(string(retired)) {
		delete(disk.Misses, key)
	}
	p.active = &disk.Set
	p.durable = disk.Set.Revision
	p.misses = disk.Misses
	for key, m := range disk.Misses {
		// Allow rolling timeouts through a full five-day retention horizon.
		if !m.EndsAt.Add(120 * time.Hour).After(p.now()) {
			delete(p.misses, key)
			continue
		}
		e := persistenceEvent{Operation: "commit", Generation: m.Generation, StartsAt: m.StartsAt, Fingerprint: m.Fingerprint, Source: "direct"}
		e.Alert.EndsAt = m.EndsAt
		if key != m.Fingerprint {
			e.Source = "managed"
			e.EpisodeKey = key
		}
		p.records[key] = e
	}
	return nil
}

func (p *nativePersistence) etag() string {
	return fmt.Sprintf(`"%s-%d"`, p.runtime, p.active.Revision)
}

var errSnapshotChanged = errors.New("persistence membership changed during staging")

func (p *nativePersistence) publish(c *config.Coordinator, etag string, set *config.PersistenceSet) error {
	return c.PublishPersistence(p.dir, func(save func([]byte, func(func() error) error) error) error {
		if p.compatible != nil && !p.compatible() {
			return errUnverified
		}
		// Restage once on conflicting admissions. Sustained churn returns a
		// retryable conflict rather than freezing intake through file sync.
		for range 2 {
			if err := p.stagePublication(etag, set, save); !errors.Is(err, errSnapshotChanged) {
				return err
			}
		}
		return errSnapshotChanged
	})
}

func (p *nativePersistence) stagePublication(etag string, set *config.PersistenceSet, save func([]byte, func(func() error) error) error) error {
	p.mu.RLock()
	if etag != p.etag() || set.Revision < p.active.Revision || set.Revision == p.active.Revision && set.Digest != p.active.Digest {
		p.mu.RUnlock()
		return errStale
	}
	if p.term == 0 {
		p.mu.RUnlock()
		return errUnverified
	}
	term, version := p.term, p.version
	disk := persistenceOverlay{Snapshot: uuid.NewString(), Set: *set, Misses: map[string]persistenceMiss{}}
	disk.History = p.history
	now := p.now().UTC()
	if p.verified && p.active.Revision < set.Revision && !p.since.IsZero() && p.since.Before(now) {
		disk.History = append(append([]persistenceEpoch{}, p.history...), persistenceEpoch{p.since, now, *p.active, p.active.Digest})
		if len(disk.History) > maxEpochs {
			disk.History = disk.History[1:]
		}
	}
	disk.Proofs = map[int64]*persistenceProof{}
	proofs := map[persistenceBinding]*config.PersistenceSet{}
	verify := map[string]bool{}
	retain := func(key string, e persistenceEvent) {
		if e.Resolved || !e.Persistence.Unknown || e.Incarnation == "" || proofs[e.binding()] != nil {
			return
		}
		proof := p.bindingProof(e, set)
		if proof == nil {
			return
		}
		group := disk.Proofs[proof.Revision]
		if group == nil {
			group = &persistenceProof{Set: *proof, Digest: proof.Digest}
			disk.Proofs[proof.Revision] = group
		}
		group.Bindings = append(group.Bindings, e.binding())
		proofs[e.binding()] = proof
		verify[key] = true
	}
	for key, e := range p.preparing {
		retain(key, e)
	}
	for k, e := range p.records {
		retain(k, e)
		if !e.Resolved && e.ReceiptID == "" && e.Alert.EndsAt.Add(120*time.Hour).After(now) {
			disk.Misses[k] = persistenceMiss{e.Fingerprint, e.StartsAt, e.Alert.EndsAt, e.Generation}
		}
	}
	p.mu.RUnlock()
	if len(proofs) > 65536 {
		return errUnverified
	}
	data, err := json.Marshal(disk)
	if err != nil || len(data) > 32<<20 {
		return errUnverified
	}
	return save(data, func(persist func() error) error {
		p.cutoverGate.Lock()
		defer p.cutoverGate.Unlock()
		p.mu.RLock()
		valid := p.term == term && p.version == version
		p.mu.RUnlock()
		if !valid {
			return errSnapshotChanged
		}
		// File sync does not block status, eligibility or completion.
		if err := persist(); err != nil {
			p.mu.Lock()
			p.broken = true
			p.verified = false
			p.mu.Unlock()
			return err
		}
		_ = os.Remove(p.retirementPath())
		p.mu.Lock()
		defer p.mu.Unlock()
		p.history = disk.History
		p.proofs = proofs
		if !p.verified || p.active.Revision != set.Revision {
			p.since = p.now().UTC()
			if n := len(p.history); n > 0 && p.since.Before(p.history[n-1].Until) {
				p.since = p.history[n-1].Until
			}
		}
		p.snapshot = disk.Snapshot
		p.misses = disk.Misses
		p.verify = verify
		p.active = set
		p.verified = term == p.term
		p.broken = false
		p.durable = set.Revision
		if !p.verified {
			return errUnverified
		}
		return nil
	})
}

// Exact authenticated bindings outrank wall time, including when a restart
// has moved the clock backwards into an older activation interval.
func (p *nativePersistence) evidence(e persistenceEvent) *config.PersistenceSet {
	if !p.verified || !e.Persistence.Unknown || e.Resolved {
		return nil
	}
	return p.bindingProof(e, p.active)
}

// Called under p.mu. Publishing can also confirm the exact incoming set.
func (p *nativePersistence) bindingProof(e persistenceEvent, incoming *config.PersistenceSet) *config.PersistenceSet {
	if proof := p.proofs[e.binding()]; proof != nil {
		return proof
	}
	d := e.Persistence
	if d.Revision == incoming.Revision && d.Digest == incoming.Digest {
		return incoming
	}
	if p.verified && d.Revision == p.active.Revision && d.Digest == p.active.Digest {
		return p.active
	}
	if len(p.history) == 0 || p.now().Before(p.history[len(p.history)-1].Until) {
		return nil
	}
	for i := range p.history {
		h := &p.history[i]
		if !d.AdmittedAt.Before(h.Since) && d.AdmittedAt.Before(h.Until) {
			// A conflicting policy or a later revision makes ordering ambiguous.
			if d.Revision > h.Set.Revision || d.Digest != "" && d.Digest != h.Digest {
				return nil
			}
			return &h.Set
		}
	}
	return nil
}

func (p *nativePersistence) queueVerification(key string, e persistenceEvent) {
	if e.Operation == "commit" && !p.inflight[key] && p.evidence(e) != nil {
		p.verify[key] = true
	} else {
		delete(p.verify, key)
	}
}

// Resolve the latest generation, including any refresh in flight at cutover.
func (p *nativePersistence) verifyBindings(ctx context.Context) {
	p.mu.Lock()
	verify := make([]persistenceEvent, 0, 32)
	for key := range p.verify {
		e := p.records[key]
		if p.held(key, e) {
			continue
		}
		delete(p.verify, key)
		if e.Operation == "commit" && !p.inflight[key] && p.evidence(e) != nil {
			verify = append(verify, e)
		}
		if len(verify) == 32 {
			break
		}
	}
	p.mu.Unlock()
	for _, e := range verify {
		a := alert.New(e.Alert, p.now(), false)
		a.ManagedMember = alert.ManagedMembership{Episode: e.EpisodeKey, Generation: e.ManagedGeneration}
		receipt, err := p.beginTransition(ctx, a, e.ReceiptID)
		if err != nil {
			continue
		}
		if err := receipt.Accept(a); err != nil {
			_ = receipt.Complete(nil)
			continue
		}
		_ = receipt.Complete(a)
	}
}

func (p *nativePersistence) status(ready bool) any {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var oldest *time.Time
	unknown := 0
	for _, e := range p.records {
		if e.ReceiptID == "" || e.Operation == "commit" && (e.Resolved || e.Term == p.term && p.term != 0 && !e.Persistence.Unknown) {
			continue
		}
		unknown++
		if oldest == nil || e.Persistence.AdmittedAt.Before(*oldest) {
			oldest = new(e.Persistence.AdmittedAt)
		}
	}
	return map[string]any{
		"term":               p.term,
		"unknown_count":      unknown,
		"oldest_unknown_at":  oldest,
		"runtime_id":         p.runtime,
		"revision":           p.active.Revision,
		"digest":             p.active.Digest,
		"etag":               p.etag(),
		"verified":           p.verified,
		"persisted_revision": p.durable,
		"durable":            p.durable == p.active.Revision && !p.broken,
		"rules":              p.active.Rules,
		"ready":              ready && p.term > 0,
		"high_water":         p.highWater,
		"limits": map[string]int{
			"max_rules":            500,
			"max_matchers":         20,
			"min_duration_seconds": 1,
			"max_duration_seconds": 7200,
		},
	}
}

const persistencePrefix = "/api/v2/oscar/persistence/"

func (api *API) persistenceRoutes(next http.Handler, c *config.Coordinator, key []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op, ok := strings.CutPrefix(r.URL.Path, persistencePrefix)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		write := func(code int, body any) { w.WriteHeader(code); _ = json.NewEncoder(w).Encode(body) }
		fail := func(code int, message string) { write(code, map[string]string{"error": message}) }
		allowed := len(key) > 0 && hmac.Equal(key, []byte(r.Header.Get(oscarInhibitionHeader)))
		if op == "check" {
			allowed = api.managedOwner != nil && hmac.Equal([]byte("Bearer "+api.managedOwner.client.token), []byte(r.Header.Get("Authorization")))
		}
		if !allowed {
			fail(403, "forbidden")
			return
		}
		method := map[string]string{"status": "GET", "validate": "POST", "rules": "PUT", "check": "POST"}[op]
		if method == "" {
			fail(404, "unknown operation")
			return
		}
		if method != r.Method {
			w.Header().Set("Allow", method)
			fail(405, "unsupported method")
			return
		}
		p := api.persistence
		if p == nil {
			fail(503, "managed persistence unavailable")
			return
		}
		ready := api.managedOwner != nil && api.managedOwner.ready.Load() && api.conversionCallbackReady()
		if op == "status" {
			write(200, p.status(ready))
			return
		}
		if !ready {
			fail(503, "managed and direct lifecycle support required")
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, config.ManagedInhibitionMaxBodyBytes))
		if err != nil || !validScopeEscapes(data) {
			fail(400, "invalid request")
			return
		}
		if op == "check" {
			var batch struct {
				Checks []persistenceCheck `json:"checks"`
			}
			if decodeAction(data, &batch) && len(batch.Checks) > 0 && len(batch.Checks) <= 100 {
				results := make([]any, len(batch.Checks))
				for i, q := range batch.Checks {
					result, err := api.checkPersistence(r.Context(), q)
					if errors.Is(err, errStale) {
						results[i] = map[string]bool{"stale": true}
					} else if err != nil {
						results[i] = map[string]bool{"unavailable": true}
					} else {
						results[i] = result
					}
				}
				write(200, map[string]any{"results": results})
				return
			}
			var q persistenceCheck
			if !decodeAction(data, &q) {
				fail(400, "invalid check")
				return
			}
			result, err := api.checkPersistence(r.Context(), q)
			if errors.Is(err, errStale) {
				fail(409, "stale check")
				return
			}
			if err != nil {
				fail(503, "unverified")
				return
			}
			write(200, result)
			return
		}
		var input struct {
			config.PersistenceSet
			PreviewID string              `json:"preview_id,omitempty"`
			Example   *persistenceExample `json:"example,omitempty"`
		}
		if !decodeAction(data, &input) {
			fail(400, "invalid rule set")
			return
		}
		if err := input.Compile(); err != nil {
			fail(422, err.Error())
			return
		}
		if op == "validate" {
			if input.PreviewID != "" {
				preview, err := api.persistencePreview(&input.PersistenceSet, input.PreviewID, input.Example)
				if err != nil {
					fail(422, "preview unavailable")
					return
				}
				write(200, preview)
				return
			}
			write(200, map[string]any{"valid": true, "digest": input.Digest, "rules": input.Rules})
			return
		}
		if c == nil || input.PreviewID != "" || input.Example != nil {
			fail(400, "invalid publication")
			return
		}
		err = p.publish(c, r.Header.Get("If-Match"), &input.PersistenceSet)
		if errors.Is(err, errStale) {
			fail(412, "stale publication")
			return
		}
		if errors.Is(err, errSnapshotChanged) {
			w.Header().Set("Retry-After", "1")
			fail(503, "admissions changed during publication, retry")
			return
		}
		if err != nil {
			fail(503, "publication unconfirmed")
			return
		}
		write(200, p.status(ready))
	})
}

// ValidatePersistenceConfig prevents an active policy from losing its only delivery gate.
func (api *API) ValidatePersistenceConfig(cfg *config.Config) error {
	p := api.persistence
	if p == nil {
		return nil
	}
	p.mu.RLock()
	active := len(p.active.Rules) > 0 || p.broken
	if !active {
		for _, e := range p.records {
			if e.ReceiptID != "" && !e.Resolved {
				active = true
				break
			}
		}
	}
	p.mu.RUnlock()
	if active && !callbackConfigReady(cfg, api.conversionCallbackKey, api.managedOwner.client, false) {
		return errors.New("persistence requires authenticated OSCAR receivers")
	}
	return nil
}

// A snapshot contains at most one open miss per key. Append each retirement
// once, then compact the log when the next overlay replaces that snapshot.
func (p *nativePersistence) retirementPath() string {
	return filepath.Join(p.dir, "retired-"+p.snapshot+".log")
}

func (p *nativePersistence) retireMiss(key string) error {
	f, err := os.OpenFile(p.retirementPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.WriteString(key + "\n"); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	d, err := os.Open(p.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
