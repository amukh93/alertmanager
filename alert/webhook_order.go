// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package alert

import (
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/common/model"
)

// WebhookOrder is reserved for authenticated canonical webhook deliveries.
const WebhookOrder = "__oscar_webhook_order_v1"

type webhookStamp struct {
	source string
	kind   byte
	micros int64
}

func stamp(a *model.Alert) (webhookStamp, bool) {
	s := string(a.Annotations[WebhookOrder])
	if len(s) < 71 || len(s) > 89 || !strings.HasPrefix(s, "v1:") || s[67] != ':' || s[69] != ':' || !strings.ContainsRune("fcur", rune(s[68])) {
		return webhookStamp{}, false
	}
	for _, c := range s[3:67] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return webhookStamp{}, false
		}
	}
	n, err := strconv.ParseInt(s[70:], 10, 64)
	if err != nil || strconv.FormatInt(n, 10) != s[70:] || n < -62135596800000000 || n >= 253402300800000000 {
		return webhookStamp{}, false
	}
	return webhookStamp{s[3:67], s[68], n}, true
}

// ValidWebhookOrder checks provenance before defaulting missing native times.
func ValidWebhookOrder(a *model.Alert, now time.Time) bool {
	w, ok := stamp(a)
	if !ok || a.StartsAt.IsZero() {
		return false
	}
	clear := w.kind == 'c' || w.kind == 'r'
	if clear != a.ResolvedAt(now) {
		return false
	}
	adjusted := a.StartsAt
	if clear {
		adjusted = a.EndsAt
	}
	if w.kind == 'r' || w.kind == 'u' {
		return adjusted.UnixMicro() == w.micros
	}
	return adjusted.UnixMicro() <= w.micros
}

// OrderedWebhook returns a replacement or a successful no-op. No decision
// leaves ordinary interval merging intact. The caller owns the episode lock.
func OrderedWebhook(old *model.Alert, incoming *Alert, now time.Time) (replacement *Alert, ignore bool) {
	if incoming.ManagedMember.Episode != "" || incoming.Annotations[WebhookOrder] == "" {
		return nil, false
	}
	next, ok := stamp(&incoming.Alert)
	prev, known := stamp(old)
	if !ok || !known || next.source != prev.source || !old.Labels.Equal(incoming.Labels) {
		return nil, false
	}
	if prev.kind == 'c' || prev.kind == 'r' {
		if prev == next || prev.kind == 'c' && (next.kind == 'c' || next.kind == 'f') && next.micros < prev.micros {
			return nil, true
		}
		// A later firing is a new episode even if delivery overlapped the
		// previous clear. Merging by UpdatedAt could keep it resolved.
		if prev.kind == 'c' && next.kind == 'f' && next.micros > prev.micros && !incoming.ResolvedAt(now) {
			return incoming, false
		}
		return nil, false
	}
	if old.ResolvedAt(now) {
		return nil, false
	}
	if prev.kind == 'f' && (next.kind == 'c' || next.kind == 'f') && next.micros < prev.micros {
		return nil, true
	}
	if incoming.EndsAt.Before(old.StartsAt) || !incoming.StartsAt.Before(old.EndsAt) {
		return nil, false
	}
	x := *incoming
	x.StartsAt = old.StartsAt
	if next.kind == 'f' || next.kind == 'u' {
		if incoming.ResolvedAt(now) {
			return nil, false
		}
		if old.EndsAt.After(x.EndsAt) {
			x.EndsAt = old.EndsAt
		}
		if next.kind == 'u' && prev.kind == 'f' {
			x.Annotations = maps.Clone(x.Annotations)
			x.Annotations[WebhookOrder] = old.Annotations[WebhookOrder]
		}
	}
	return &x, false
}
