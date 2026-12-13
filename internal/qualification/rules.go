// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"regexp/syntax"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/prometheus/alertmanager/config"
	"github.com/prometheus/common/model"
)

// Rules replaces whole-alert revisions atomically. Publication and producer
// authorization are caller responsibilities. The zero value has no waits.
type Rules struct{ current atomic.Pointer[revision] }
type revision struct {
	types TypeFilter
	set   config.PersistenceSet
}

// Publish snapshots validated inputs. Legacy action rules cannot be imported.
func (r *Rules) Publish(number int64, settings TypeSettings, input []config.PersistenceRule) error {
	f, err := settings.Compile()
	if err != nil {
		return err
	}
	if number <= 0 || input == nil || len(input) > config.ManagedInhibitionMaxRules {
		return ErrInvalid
	}
	rev := &revision{types: f, set: config.PersistenceSet{Revision: number, Rules: slices.Clone(input)}}
	for i := range rev.set.Rules {
		item := &rev.set.Rules[i]
		if item.Actions != nil || len(item.Matchers) > config.ManagedInhibitionMaxMatchers {
			return ErrInvalid
		}
		item.Matchers = slices.Clone(item.Matchers)
		for _, m := range item.Matchers {
			if m.Label == "type" && m.Operator == "=" && m.Value != "vmalert" {
				return ErrInvalid
			}
		}
	}
	if err := validateExpressions(rev.set.Rules); err != nil {
		return err
	}
	if err := rev.set.CompileWhole(); err != nil {
		return err
	}
	old := r.current.Load()
	if old != nil && old.set.Revision >= number || !r.current.CompareAndSwap(old, rev) {
		return ErrConflict
	}
	return nil
}

// Select applies only on the first event of an unbound occurrence. Critical
// escalation uses the same frozen revision and the shorter applicable wait.
func (r *Rules) Select(source Source, labels model.LabelSet) Policy {
	rev := r.current.Load()
	if rev == nil || !rev.types.Allows(source) || labels["type"] != "vmalert" {
		return Policy{}
	}
	critical := strings.EqualFold(string(labels["severity"]), "critical")
	p := Policy{Types: rev.types, Revision: rev.set.Revision}
	var future model.LabelSet
	for _, rule := range rev.set.Candidates(labels) {
		if rule.CriticalConfirmed {
			if future == nil {
				future = labels.Clone()
				future["severity"] = "critical"
			}
			if rule.Applies(future, false) {
				p.CriticalSeconds = max(p.CriticalSeconds, rule.DurationSeconds)
			}
		}
		if critical && !rule.CriticalConfirmed || !rule.Applies(labels, false) {
			continue
		}
		if rule.DurationSeconds > p.Seconds {
			p.Seconds = rule.DurationSeconds
			p.Rule = rule.ID
		}
	}
	return p
}

// Count expanded syntax nodes and literal/class runes before regexp.Compile.
// Repetition costs its maximum expansion (or the minimum plus one loop).
// Stop before multiplying to keep deeply nested inputs within the budget.
func chargeExpression(re *syntax.Regexp, copies int, remaining *int) bool {
	if re.Op == syntax.OpRepeat {
		n := re.Max
		if n < 0 {
			n = re.Min + 1
		}
		n = max(1, n)
		if copies > *remaining/n {
			return false
		}
		copies *= n
	}
	weight := 1 + len(re.Rune)
	if copies > *remaining/weight {
		return false
	}
	*remaining -= copies * weight
	for _, child := range re.Sub {
		if !chargeExpression(child, copies, remaining) {
			return false
		}
	}
	return true
}

func validateExpressions(rules []config.PersistenceRule) error {
	remaining := 64 << 10
	for _, rule := range rules {
		for _, matcher := range rule.Matchers {
			if matcher.Operator != "=~" && matcher.Operator != "!~" {
				continue
			}
			if len(matcher.Value) > 1024 {
				return ErrInvalid
			}
			re, err := syntax.Parse("^(?:"+matcher.Value+")$", syntax.Perl)
			if err != nil {
				return ErrInvalid
			}
			if !chargeExpression(re, 1, &remaining) {
				return ErrCapacity
			}
		}
	}
	return nil
}
