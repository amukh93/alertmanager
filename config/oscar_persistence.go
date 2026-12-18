// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/prometheus/common/model"

	"github.com/prometheus/alertmanager/config/common"
)

// PersistenceRule selects the automatic actions deferred for an original episode.
type PersistenceRule struct {
	ID                string                     `json:"id"`
	Name              string                     `json:"name"`
	Matchers          []ManagedInhibitionMatcher `json:"matchers"`
	Actions           []string                   `json:"actions"`
	DurationSeconds   int                        `json:"duration_seconds"`
	CriticalConfirmed bool                       `json:"critical_confirmed"`
	compiled          common.Matchers
}

// PersistenceSet is immutable after compilation.
type PersistenceSet struct {
	Revision int64             `json:"revision"`
	Rules    []PersistenceRule `json:"rules"`
	Digest   string            `json:"-"`
	index    map[model.LabelPair][]int
	fallback []int
}

// Compile validates the complete revision and builds a first-match index.
func (s *PersistenceSet) Compile() error { return s.compile(false) }

// CompileWhole reuses the matcher index for native whole-alert waits.
// Mixing legacy per-action rules with whole-alert rules is unsupported.
func (s *PersistenceSet) CompileWhole() error { return s.compile(true) }

func (s *PersistenceSet) compile(whole bool) error {
	if s.Revision < 0 || s.Rules == nil || len(s.Rules) > ManagedInhibitionMaxRules {
		return errors.New("invalid persistence revision or rule count")
	}
	s.index = make(map[model.LabelPair][]int)
	s.fallback = nil
	slices.SortFunc(s.Rules, func(a, b PersistenceRule) int { return strings.Compare(a.ID, b.ID) })
	for i := range s.Rules {
		r := &s.Rules[i]
		if uuid.Validate(r.ID) != nil || len(r.ID) != 36 || i > 0 && r.ID == s.Rules[i-1].ID || strings.TrimSpace(r.Name) == "" || len(r.Name) > 256 || r.DurationSeconds < 1 || r.DurationSeconds > 7200 || (whole && r.Actions != nil) || (!whole && len(r.Actions) == 0) {
			return errors.New("invalid persistence rule identity, duration or actions")
		}
		slices.Sort(r.Actions)
		for j, action := range r.Actions {
			if !slices.Contains([]string{"ticket", "callout", "email", "webhook"}, action) || j > 0 && action == r.Actions[j-1] {
				return errors.New("invalid persistence action")
			}
		}
		var err error
		r.Matchers, r.compiled, err = managedMatchers(r.Matchers, nil, "matchers")
		if err != nil {
			return err
		}
		var key model.LabelPair
		selective, critical := false, false
		for j, m := range r.Matchers {
			if m.Value == "" || len(m.Value) > 1024 || strings.HasPrefix(m.Label, "__") {
				return errors.New("invalid persistence matcher")
			}
			if whole && m.Label == "type" {
				if !r.compiled[j].Matches("vmalert") {
					return errors.New("ineligible persistence source")
				}
				continue
			}
			if m.Label == "severity" {
				critical = m.Operator == "=" && strings.EqualFold(m.Value, "critical")
				continue
			}
			if m.Operator == "=" || m.Operator == "=~" && !r.compiled[j].Matches("") && !r.compiled[j].Matches("__oscar_all__") {
				selective = true
			}
			if m.Operator == "=" {
				key = model.LabelPair{Name: model.LabelName(m.Label), Value: model.LabelValue(m.Value)}
			}
		}
		if !selective || critical != r.CriticalConfirmed {
			return errors.New("persistence needs a selective scope and explicit Critical confirmation")
		}
		if key.Name == "" {
			s.fallback = append(s.fallback, i)
		} else {
			s.index[key] = append(s.index[key], i)
		}
	}
	data, err := json.Marshal(s.Rules)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(data)
	s.Digest = hex.EncodeToString(digest[:])
	return nil
}

// Applies checks presence even for negative predicates.
func (r PersistenceRule) Applies(labels model.LabelSet, ignoreSeverity bool) bool {
	for i, m := range r.Matchers {
		if ignoreSeverity && m.Label == "severity" {
			continue
		}
		v, ok := labels[model.LabelName(m.Label)]
		sameSeverity := m.Label == "severity" && m.Operator == "=" && strings.EqualFold(string(v), m.Value)
		if !ok || !sameSeverity && !r.compiled[i].Matches(string(v)) {
			return false
		}
	}
	return true
}

// Candidates includes pinned severity variants for later verified escalations.
func (s *PersistenceSet) Candidates(labels model.LabelSet) []PersistenceRule {
	var out []PersistenceRule
	add := func(indexes []int) {
		for _, i := range indexes {
			if s.Rules[i].Applies(labels, true) {
				out = append(out, s.Rules[i])
			}
		}
	}
	add(s.fallback)
	for k, v := range labels {
		add(s.index[model.LabelPair{Name: k, Value: v}])
	}
	slices.SortFunc(out, func(a, b PersistenceRule) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// Match returns the current matches for preview.
func (s *PersistenceSet) Match(labels model.LabelSet) []PersistenceRule {
	return slices.DeleteFunc(s.Candidates(labels), func(r PersistenceRule) bool { return !r.Applies(labels, false) })
}

// PublishPersistence serializes an independent policy overlay with base reloads.
func (c *Coordinator) PublishPersistence(dir string, apply func(func([]byte, func(func() error) error) error) error) error {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if dir == "" || c.base == nil || len(c.subscribers) != 1 {
		return errors.New("managed runtime unavailable")
	}
	return apply(func(data []byte, activate func(func() error) error) error {
		m := &managedOverlay{path: filepath.Join(dir, "oscar-persistence.json")}
		name, err := m.prepareBytes(data)
		if err != nil {
			return err
		}
		defer os.Remove(name)
		return activate(func() error { return m.persist(name) })
	})
}
