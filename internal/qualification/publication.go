// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"

	"github.com/prometheus/alertmanager/config"
)

const maxContent = 1 << 20

var publicationBucket = []byte("whole-publication-v1")
var latest = []byte("current")

type Binding struct{ Scope, Producer, Group string }
type Receipt struct {
	Binding
	Revision          int64
	RequestID, Digest string
}
type Selection struct {
	Excluded []string                 `json:"excluded_types"`
	Included []string                 `json:"included_types"`
	Rules    []config.PersistenceRule `json:"rules"`
}
type record struct {
	Receipt
	Selection
}
type compiledPolicy struct {
	receipt Receipt
	since   time.Time
	enabled bool
	rules   Rules
}

func validRequest(id string) bool {
	if len(id) != 36 {
		return false
	}
	u, err := uuid.Parse(id)
	return err == nil && u != uuid.Nil && u.String() == id
}

func (sel Selection) validate() error {
	if sel.Excluded == nil || sel.Included == nil || sel.Rules == nil || len(sel.Rules) > config.ManagedInhibitionMaxRules {
		return ErrInvalid
	}
	if _, err := (TypeSettings{sel.Included, sel.Excluded}).Compile(); err != nil {
		return err
	}
	total := 0
	for _, r := range sel.Rules {
		if len(r.ID) != 36 || !utf8.ValidString(r.ID) || len(r.Name) > 256 || !utf8.ValidString(r.Name) || r.Actions != nil || len(r.Matchers) > config.ManagedInhibitionMaxMatchers {
			return ErrInvalid
		}
		total += len(r.Name) + len(r.ID)
		for _, m := range r.Matchers {
			if len(m.Label) > 256 || len(m.Operator) > 2 || len(m.Value) > 1024 ||
				!utf8.ValidString(m.Label) || !utf8.ValidString(m.Operator) || !utf8.ValidString(m.Value) {
				return ErrInvalid
			}
			total += len(m.Label) + len(m.Value) + len(m.Operator)
		}
		if total > maxContent {
			return ErrCapacity
		}
	}
	return nil
}

// Build privately. Nothing visible to intake changes until after durable commit.
func prepare(binding Binding, n int64, id string, sel Selection) (*compiledPolicy, record, error) {
	if !(Key{binding.Scope, binding.Producer, binding.Group}).valid() || n < 0 || (n > 0 && !validRequest(id)) ||
		(n == 0 && (id != "" || len(sel.Included)+len(sel.Excluded)+len(sel.Rules) != 0)) {
		return nil, record{}, ErrInvalid
	}
	if err := sel.validate(); err != nil {
		return nil, record{}, err
	}
	p := &compiledPolicy{}
	if n > 0 {
		if err := p.rules.Publish(n, TypeSettings{sel.Included, sel.Excluded}, sel.Rules); err != nil {
			return nil, record{}, err
		}
		sel.Rules = p.rules.current.Load().set.Rules
	}
	sel.Excluded = slices.Clone(sel.Excluded)
	slices.Sort(sel.Excluded)
	raw, err := json.Marshal(sel)
	if err != nil || len(raw) > maxContent {
		return nil, record{}, ErrCapacity
	}
	sum := sha256.Sum256(raw)
	p.receipt = Receipt{binding, n, id, hex.EncodeToString(sum[:])}
	return p, record{p.receipt, sel}, nil
}

// InitializePublication is an explicit first-install operation. Never run on restart.
func (s *Store) InitializePublication(binding Binding) (Receipt, error) {
	_, rec, err := prepare(binding, 0, "", Selection{[]string{}, []string{}, []config.PersistenceRule{}})
	if err != nil {
		return Receipt{}, err
	}
	err = s.db.Update(func(tx *bolt.Tx) error {
		b, e := tx.CreateBucket(publicationBucket)
		if e != nil {
			return e
		}
		return put(b, latest, rec)
	})
	if err != nil {
		return Receipt{}, err
	}
	return rec.Receipt, nil
}

func (s *Store) recoverPublication() (*compiledPolicy, error) {
	var rec record
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(publicationBucket)
		if b == nil {
			return ErrInvalid
		}
		raw := b.Get(latest)
		if len(raw) > maxContent+32768 || read(raw, &rec) != nil {
			return ErrInvalid
		}
		data, err := json.Marshal(rec)
		if err != nil || !bytes.Equal(data, raw[32:]) {
			return ErrInvalid
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	p, canonical, err := prepare(rec.Binding, rec.Revision, rec.RequestID, rec.Selection)
	if err != nil || canonical.Receipt != rec.Receipt {
		return nil, ErrInvalid
	}
	before, _ := json.Marshal(rec)
	after, _ := json.Marshal(canonical)
	if !bytes.Equal(before, after) {
		return nil, ErrInvalid
	}
	return p, nil
}

// InspectPublication provides durable evidence for reconciling a lost response.
// The publisher must compare it with its own independent record before attach.
func (s *Store) InspectPublication() (Receipt, error) {
	p, err := s.recoverPublication()
	if err != nil {
		return Receipt{}, err
	}
	return p.receipt, nil
}

type ManagedReceiver struct {
	receiver *Receiver
	writer   sync.Mutex
	ceiling  string
}

func Attach(s *Store, expected Receipt, ceiling, token string, submit Submit, renew Renew) (*ManagedReceiver, error) {
	r, err := newReceiver(s, expected.Scope, expected.Producer, expected.Group, token, submit, renew)
	if err != nil {
		return nil, err
	}
	if !s.attached.CompareAndSwap(false, true) {
		return nil, ErrConflict
	}
	p, err := s.recoverPublication()
	if err != nil || p.receipt != expected {
		s.attached.Store(false)
		return nil, ErrConflict
	}
	p.since = r.now()
	p.enabled = ceiling == "true"
	r.policy.Store(p)
	return &ManagedReceiver{receiver: r, ceiling: ceiling}, nil
}

func (r *ManagedReceiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.receiver.ServeHTTP(w, req)
}

func (r *ManagedReceiver) Status() (Receipt, string, error) {
	p := r.receiver.policy.Load()
	if p == nil {
		return Receipt{}, r.ceiling, ErrConflict
	}
	return p.receipt, r.ceiling, nil
}

func (r *ManagedReceiver) Apply(expected int64, id string, sel Selection) (Receipt, error) {
	r.writer.Lock()
	defer r.writer.Unlock()
	return r.applyLocked(expected, id, sel, nil, "", false)
}

// The local operator and private publisher share the same commit boundary.
// Only the wire path supplies an independent predecessor and content digest.
func (r *ManagedReceiver) applyLocked(expected int64, id string, sel Selection, prior *Receipt, digest string, preview bool) (Receipt, error) {
	old := r.receiver.policy.Load()
	if old == nil || expected < 0 || expected == math.MaxInt64 {
		return Receipt{}, ErrConflict
	}
	prev := old.receipt
	if expected != prev.Revision && expected+1 != prev.Revision {
		return Receipt{}, ErrConflict
	}
	next, rec, err := prepare(prev.Binding, expected+1, id, sel)
	if err != nil {
		return Receipt{}, err
	}
	if prior != nil && (prior.Binding != prev.Binding || digest != rec.Digest) {
		return Receipt{}, ErrConflict
	}
	if !preview && rec.Receipt == prev {
		return prev, nil
	}
	if expected != prev.Revision || id == prev.RequestID || (prior != nil && *prior != prev) {
		return Receipt{}, ErrConflict
	}
	if r.ceiling != "true" && len(sel.Included) > 0 {
		return Receipt{}, ErrDenied
	}
	if preview {
		return rec.Receipt, nil
	}
	err = r.receiver.store.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(publicationBucket)
		if b == nil {
			return ErrInvalid
		}
		raw := b.Get(latest)
		var prior record
		if len(raw) > maxContent+32768 || read(raw, &prior) != nil || prior.Receipt != prev {
			return ErrConflict
		}
		return put(b, latest, rec)
	})
	if err != nil {
		r.receiver.policy.Store(nil)
		return Receipt{}, err
	}
	next.enabled = r.ceiling == "true"
	next.since = r.receiver.now()
	r.receiver.policy.Store(next)
	return next.receipt, nil
}
