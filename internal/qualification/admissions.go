// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"container/heap"
	"time"
)

// Only the serialized private receiver uses this index. Its capacity is
// independent of the number of pending timers. There is one node per key,
// never one per renewal. No alert payload or delivery work is retained.
const (
	admissionLimit = 1 << 16
	admissionGrace = 15 * time.Minute
)

type ordinaryStart struct {
	key          Key
	start, until time.Time
	cleared      bool
	submitted    bool
	skipped      skippedEnds
	index        int
}

type expiryHeap []*ordinaryStart

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].until.Before(h[j].until) }
func (h expiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i]; h[i].index = i; h[j].index = j }
func (h *expiryHeap) Push(v any)        { a := v.(*ordinaryStart); a.index = len(*h); *h = append(*h, a) }
func (h *expiryHeap) Pop() any {
	n := len(*h) - 1
	a := (*h)[n]
	(*h)[n] = nil
	*h = (*h)[:n]
	return a
}

func (r *Receiver) forget(a *ordinaryStart) {
	heap.Remove(&r.expiry, a.index)
	delete(r.ordinary, a.key)
}

func (r *Receiver) lookup(k Key, now time.Time) *ordinaryStart {
	// Bound cleanup work even when many leases end together.
	for i := 0; i < 8 && len(r.expiry) > 0 && !r.expiry[0].until.After(now); i++ {
		r.forget(r.expiry[0])
	}
	a := r.ordinary[k]
	if a != nil && !a.until.After(now) {
		r.forget(a)
		return nil
	}
	return a
}

func (r *Receiver) remember(k Key, start, end, now time.Time) *ordinaryStart {
	a := r.ordinary[k]
	if a == nil {
		a = &ordinaryStart{key: k}
		r.ordinary[k] = a
		heap.Push(&r.expiry, a)
	}
	a.start = start
	a.cleared = false
	a.submitted = false
	a.skipped = nil
	if end.Before(now) {
		end = now
	}
	a.until = end.Add(admissionGrace)
	heap.Fix(&r.expiry, a.index)
	return a
}
