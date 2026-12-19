// Copyright The Prometheus Authors
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/common/model"

	"github.com/prometheus/alertmanager/alert"
	v2 "github.com/prometheus/alertmanager/api/v2"
	"github.com/prometheus/alertmanager/config"
	"github.com/prometheus/alertmanager/dispatch"
	"github.com/prometheus/alertmanager/inhibit"
	"github.com/prometheus/alertmanager/nflog"
	"github.com/prometheus/alertmanager/nflog/nflogpb"
	"github.com/prometheus/alertmanager/notify"
	"github.com/prometheus/alertmanager/silence"
)

const nativeDispatchVersion = 1

var actionHeld = errors.New("ACTION_RECONCILIATION_REQUIRED")

type actionIntegration struct {
	name, digest, callbackPath string
	index                      int
	canonical                  bool
	maxAlerts                  uint64
	prepared                   *notify.Integration
}
type actionGraph struct {
	graphID              string
	retired              chan *alert.Alert
	sweepRetired         atomic.Bool
	generation           uint64
	adapter              *nativeActions
	canonical, published bool
	epoch, cutoff        uint64
	cursor               *list.Element
	scanning, rescan     bool
	dirty                list.List
	queued               map[*actionResident]*list.Element
	supported            bool
	key                  func() []byte
	log                  notify.NotificationLog
	routes               *dispatch.Route
	targets              map[string][]actionIntegration
	inhibitor            *inhibit.Inhibitor
	silencer             *silence.Silencer
	timeMuter            notify.TimeMuter
	dispatcher           *dispatch.Dispatcher
	pipeline             notify.Stage
	ledger               *deliveryLedger // per graph: a reload starts empty
	ctx                  context.Context
	cancel               context.CancelFunc
}
type publishedMember struct {
	p      v2.EpisodeProjection
	member *alert.Alert
}
type nativeActions struct {
	recovery             v2.RecoveryJournal
	residents            map[string]*actionResident
	order                list.List
	sequence, generation uint64
	scheme, caFile       string
	recipientKey         func() []byte
	version              int
	mu                   sync.RWMutex
	graph                *actionGraph
	journal              v2.ActionJournal
	sources              map[model.Fingerprint]publishedMember
	episodes             map[string]publishedMember
	pending              map[string]bool
	read                 func(string, string, func(*alert.Alert))
	ledgerMetrics        *ledgerMetrics
	key                  []byte
	logger               *slog.Logger
	countHeld            func(error, bool)            // journal metrics; nil when unbound
	held                 map[*actionResident]struct{} // residents held for reconciliation
}

func newNativeActions(read func(string, string, func(*alert.Alert)), key []byte, logger *slog.Logger) *nativeActions {
	return &nativeActions{residents: make(map[string]*actionResident), version: nativeDispatchVersion, read: read, key: key, logger: logger, sources: make(map[model.Fingerprint]publishedMember), episodes: make(map[string]publishedMember), pending: make(map[string]bool), held: make(map[*actionResident]struct{})}
}

func (a *nativeActions) Bind(j v2.ActionJournal) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.journal = j
	a.recovery, _ = j.(v2.RecoveryJournal)
	a.recipientKey = nil
	if owner, ok := j.(interface{ RecipientKey() []byte }); ok {
		a.recipientKey = owner.RecipientKey
	}
	a.countHeld = nil
	if owner, ok := j.(interface{ CountHeld(error, bool) }); ok {
		a.countHeld = owner.CountHeld
	}
	return nil
}

func (a *nativeActions) bindingKey() func() []byte {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.recipientKey
}

func (a *nativeActions) canInstall() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.version == 1 && a.journal != nil
}

func (a *nativeActions) Version() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.recovery != nil && a.graph != nil && a.graph.pipeline != nil && a.graph.supported && a.graph.published {
		epoch, receipts := a.recovery.RecoveryState()
		if cohort, ok := a.journal.(v2.OrdinaryCohortJournal); ok && !cohort.CohortSupported() {
			return 0
		}
		if epoch == 0 || epoch != a.graph.epoch || a.graph.canonical && !receipts {
			return 0
		}
		return a.version
	}
	return 0
}

func (a *nativeActions) snapshot() *actionGraph {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.graph
}

func (a *nativeActions) pause() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.generation++
	if a.graph != nil {
		a.ledgerMetrics.invalidated("config", a.graph.ledger.count())
		a.graph.cancel()
		a.graph = nil
	}
}

func (a *nativeActions) readView(source *alert.Alert, use func(*alert.Alert)) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.recovery != nil && (a.graph == nil || !a.currentLocked(a.graph, source)) {
		return
	}
	p, ok := a.sources[source.Fingerprint()]
	if !ok {
		use(source)
	} else if p.member.ProviderSource() == source {
		use(p.member)
	}
}

func (a *nativeActions) ReadView(source *alert.Alert) *alert.Alert {
	var result *alert.Alert
	a.readView(source, func(v *alert.Alert) { result = v })
	return result
}

func effectiveMember(source *alert.Alert, p v2.EpisodeProjection) (*alert.Alert, error) {
	if p.State == "resolved" && p.EffectiveSeverity() == "cleared" {
		return source, nil
	}
	view, err := alert.BuildDispatchView(source, p.EpisodeRef, p.EffectiveSeverity(), p.SeverityRevision)
	if err != nil {
		return nil, err
	}
	return view.NotificationMember(), nil
}

func (a *nativeActions) Publish(ctx context.Context, p v2.EpisodeProjection) error {
	if p.State != "resolved" {
		return actionHeld
	}
	return a.PublishSource(ctx, p, nil)
}

func (a *nativeActions) PublishSource(ctx context.Context, p v2.EpisodeProjection, source *alert.Alert) error {
	if a.recovery != nil {
		return a.publishResident(ctx, p, source)
	}
	owner := ""
	if p.ManualOwner != nil {
		owner = "u/" + p.ManualOwner.SourceEpisodeID
	} else if p.ManagedOwner != nil {
		owner = p.ManagedOwner.EpisodeKey
	}
	if source != nil {
		verified := false
		a.read(owner, p.NativeVariant.Fingerprint, func(current *alert.Alert) { verified = current == source })
		if !verified {
			return actionHeld
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	g := a.graph
	if g == nil {
		return actionHeld
	}
	prev, ok := a.episodes[p.EpisodeRef.EpisodeID]
	if ok && (prev.p.EpisodeRef.Generation > p.EpisodeRef.Generation || prev.p.EpisodeRef.Generation == p.EpisodeRef.Generation && (prev.p.LifecycleSeq > p.LifecycleSeq || prev.p.LifecycleSeq == p.LifecycleSeq && prev.p.SeverityRevision > p.SeverityRevision)) {
		return actionHeld
	}
	if p.State == "resolved" && source == nil {
		if ok {
			delete(a.episodes, p.EpisodeRef.EpisodeID)
			delete(a.sources, prev.member.ProviderSource().Fingerprint())
			g.inhibitor.UpdateProjection(prev.member.ProviderSource().Fingerprint(), nil)
			g.dispatcher.ReplaceProjection(ctx, prev.member, nil)
		}
		return nil
	}
	start, err := time.Parse(time.RFC3339Nano, p.NativeVariant.StartsAt)
	if source == nil || err != nil || source.Fingerprint().String() != p.NativeVariant.Fingerprint || !source.StartsAt.Equal(start) {
		return actionHeld
	}
	if ok && prev.member.ProviderSource() == source && prev.p.EpisodeRef == p.EpisodeRef && prev.p.SeverityRevision == p.SeverityRevision && prev.p.LifecycleSeq == p.LifecycleSeq {
		return nil
	}
	member, err := effectiveMember(source, p)
	if err != nil {
		return err
	}
	old := source
	if ok {
		old = prev.member
		delete(a.sources, old.ProviderSource().Fingerprint())
	}
	pub := publishedMember{p, member}
	a.episodes[p.EpisodeRef.EpisodeID] = pub
	a.sources[source.Fingerprint()] = pub
	if old.ProviderSource().Fingerprint() != source.Fingerprint() {
		g.inhibitor.UpdateProjection(old.ProviderSource().Fingerprint(), nil)
	}
	g.inhibitor.UpdateProjection(source.Fingerprint(), member)
	g.dispatcher.ReplaceProjection(ctx, old, member)
	return nil
}

func actionScope(receiver string, canonical bool, requested []alert.TargetScopeEntry) ([]alert.TargetScopeEntry, bool) {
	scope := []alert.TargetScopeEntry{}
	if len(requested) == 0 {
		return scope, true
	}
	for _, s := range requested {
		if s.ReceiverID != receiver {
			continue
		}
		if s.NotifierID == nil {
			return []alert.TargetScopeEntry{s}, true
		}
		if canonical {
			scope = append(scope, s)
		}
	}
	return scope, len(scope) > 0
}

type plannedContact struct {
	v2.DispatchTarget
	integration actionIntegration
	route       *dispatch.Route
}

// callbackProvenance uses structural routing before mute, time, dedup or action scope
// filters. An oversized set drops the whole enrollment description.
func (g *actionGraph) callbackProvenance(m *alert.Alert, sent plannedContact) *v2.CallbackProvenance {
	if !sent.integration.canonical || sent.route == nil {
		return nil
	}
	selected := sent.route.ID()
	proof := &v2.CallbackProvenance{Graph: g.graphID, Path: sent.integration.callbackPath,
		GroupDigest:   fmt.Sprintf("%x", sha256.Sum256([]byte(dispatch.GroupKeyForAlert(m, sent.route)))),
		SelectedRoute: fmt.Sprintf("%x", sha256.Sum256([]byte(selected)))}
	source := m.ProviderSource()
	if !source.ManagedReceiver {
		if value, ok := source.Labels["severity"]; ok {
			value := string(value)
			proof.SourceSeverity = &value
		}
	}
	var routes []v2.CanonicalRoute
	var contains bool
	size := 0
	for _, r := range g.routes.Match(m.Labels) {
		for _, i := range g.targets[r.RouteOpts.Receiver] {
			if !i.canonical {
				continue
			}
			scope := v2.CanonicalRoute{Route: r.ID(), GroupKey: dispatch.GroupKeyForAlert(m, r),
				Receiver: r.RouteOpts.Receiver, Digest: i.digest, Path: i.callbackPath}
			encoded, err := json.Marshal(scope)
			size += len(encoded) + 1
			if err != nil || len(routes) >= 100 || size > 16<<10 {
				return proof
			}
			contains = contains || (r == sent.route && i.digest == sent.integration.digest)
			routes = append(routes, scope)
		}
	}
	if contains {
		proof.Routes = routes
	}
	return proof
}

func (g *actionGraph) contacts(ctx context.Context, source *alert.Alert, p v2.EpisodeProjection, scope []alert.TargetScopeEntry) ([]plannedContact, error) {
	if a := g.adapter; a != nil && a.recovery != nil {
		a.mu.RLock()
		pub, ok := a.sources[source.Fingerprint()]
		a.mu.RUnlock()
		base := pub.p
		if !ok || pub.member.ProviderSource() != source || base.EpisodeRef != p.EpisodeRef || base.LifecycleSeq != p.LifecycleSeq ||
			!(base.SeverityRevision == p.SeverityRevision && base.EffectiveSeverity() == p.EffectiveSeverity() ||
				base.SeverityRevision+1 == p.SeverityRevision && p.PreviousEffective == base.EffectiveSeverity()) {
			return nil, actionHeld
		}
	}
	member, err := effectiveMember(source, p)
	if err != nil {
		return nil, err
	}
	labels := []*alert.Alert{source, member}
	if p.PreviousEffective != "" && p.PreviousEffective != p.EffectiveSeverity() {
		v, err := alert.BuildDispatchView(source, p.EpisodeRef, p.PreviousEffective, p.SeverityRevision)
		if err != nil {
			return nil, err
		}
		labels = append(labels, v.NotificationMember())
	}
	return g.matchContacts(ctx, source, member, labels, scope)
}

type batchDestination struct {
	config  string
	members []*alert.Alert
	digest  string
}
type batchDestinationKey struct{}

func (g *actionGraph) destination(ctx context.Context, i actionIntegration, route *dispatch.Route, member *alert.Alert) (string, error) {
	if i.prepared == nil {
		return i.digest, nil
	}
	if g.key == nil {
		return "", actionHeld
	}
	key := g.key()
	if len(key) != 32 {
		return "", actionHeld
	}
	var members []*alert.Alert
	batch, _ := ctx.Value(batchDestinationKey{}).(*batchDestination)
	if batch != nil && batch.config == i.digest {
		if batch.digest != "" {
			return batch.digest, nil
		}
		members = batch.members
	} else {
		members = []*alert.Alert{member.NotificationCopy(time.Now())}
		ctx = notify.WithNotificationReason(g.dispatcher.SelectedContext(ctx, route, member), notify.ReasonUnknown)
	}
	if i.name == "slack" {
		store, err := g.providerStore(ctx, route.RouteOpts.Receiver, i)
		if err != nil {
			return "", err
		}
		ctx = notify.WithNflogStore(ctx, store)
	}
	digest, err := i.prepared.PreparedDigest(ctx, key, i.digest, members)
	if batch != nil && err == nil {
		batch.digest = digest
	}
	return digest, err
}

func (g *actionGraph) providerStore(ctx context.Context, receiver string, i actionIntegration) (*nflog.Store, error) {
	key, _ := notify.GroupKey(ctx)
	entries, err := g.log.Query(nflog.QGroupKey(key), nflog.QReceiver(&nflogpb.Receiver{GroupName: receiver, Integration: i.name, Idx: uint32(i.index)}))
	if err != nil && !errors.Is(err, nflog.ErrNotFound) || len(entries) > 1 {
		return nil, actionHeld
	}
	if len(entries) == 0 {
		return nflog.NewStore(nil), nil
	}
	if reason, _ := notify.NotificationReason(ctx); reason == notify.ReasonFirstNotification {
		// Dedup starts a fresh ordinary provider store after a resolved group.
		if prior, ok := notify.PreviousNotification(ctx); ok && entries[0].GetTimestamp().AsTime().UnixNano() == prior {
			return nflog.NewStore(nil), nil
		}
	}
	return nflog.NewStore(entries[0]), nil
}

func (g *actionGraph) matchContacts(ctx context.Context, source, member *alert.Alert, labels []*alert.Alert, scope []alert.TargetScopeEntry) ([]plannedContact, error) {
	if !g.checkViews(ctx, source, labels) {
		return nil, actionHeld
	}
	for _, m := range labels {
		available := false
		for _, route := range g.routes.Match(m.Labels) {
			opts := route.RouteOpts
			active, muted, err := notify.MutedByTimeIntervals(g.timeMuter, opts.ActiveTimeIntervals, opts.MuteTimeIntervals, time.Now())
			if err != nil {
				return nil, err
			}
			if len(active)+len(muted) == 0 {
				available = true
				break
			}
		}
		if !available {
			return nil, nil
		}
		if g.inhibitor.MutesView(ctx, m, source.Fingerprint()) || g.silencer.Mutes(ctx, m.LabelSet()) {
			return nil, nil
		}
	}
	var contacts []plannedContact
	persisted, revalidating := v2.PersistedTarget(ctx)
	seen := map[string]bool{}
	for _, route := range g.routes.Match(member.Labels) {
		opts := route.RouteOpts
		active, muted, err := notify.MutedByTimeIntervals(g.timeMuter, opts.ActiveTimeIntervals, opts.MuteTimeIntervals, time.Now())
		if err != nil {
			return nil, err
		}
		if len(active)+len(muted) > 0 {
			continue
		}
		if revalidating && opts.Receiver != persisted.ReceiverID {
			continue
		}
		for _, i := range g.targets[opts.Receiver] {
			frozen, ok := actionScope(opts.Receiver, i.canonical, scope)
			if !ok || source.ManagedReceiver && !i.canonical {
				continue
			}
			if batch, ok := ctx.Value(batchDestinationKey{}).(*batchDestination); ok && (batch.config != i.digest || !currentGroup(ctx, member, route)) {
				continue
			}
			digest, err := g.destination(ctx, i, route, member)
			if revalidating && (err != nil || digest != persisted.IntegrationDigest) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if seen[digest] {
				continue
			}
			seen[digest] = true
			interval := opts.RepeatInterval.Microseconds()
			if opts.RepeatInterval%time.Microsecond != 0 {
				interval++
			}
			contacts = append(contacts, plannedContact{v2.DispatchTarget{ReceiverID: opts.Receiver, IntegrationDigest: digest, Scope: frozen, RepeatIntervalUS: interval}, i, route})
		}
	}
	// Rendering and receiver metadata reads can block. Reevaluate the
	// published dependencies before returning this plan.
	if !g.checkViews(ctx, source, labels) {
		return nil, actionHeld
	}
	for _, m := range labels {
		if g.inhibitor.HoldsView(ctx, m, source.Fingerprint()) {
			return nil, nil
		}
	}
	return contacts, nil
}

func (a *nativeActions) Plan(ctx context.Context, s *alert.Alert, p v2.EpisodeProjection, req v2.ActionRequestV1) ([]v2.DispatchTarget, string, error) {
	g := a.snapshot()
	if g == nil {
		return nil, "", actionHeld
	}
	contacts, err := g.contacts(ctx, s, p, req.TargetScope)
	if err != nil {
		return nil, "", err
	}
	if len(contacts) == 0 {
		return nil, "NATIVE_SUPPRESSED", nil
	}
	out := make([]v2.DispatchTarget, len(contacts))
	for i, t := range contacts {
		out[i] = t.DispatchTarget
	}
	return out, "", nil
}

func (a *nativeActions) Wake(_ context.Context, id string) error {
	a.mu.Lock()
	g := a.graph
	if g == nil || len(a.pending) >= 32 {
		a.mu.Unlock()
		return actionHeld
	}
	if a.pending[id] {
		a.mu.Unlock()
		return nil
	}
	a.pending[id] = true
	a.mu.Unlock()
	go func() {
		defer func() { a.mu.Lock(); delete(a.pending, id); a.mu.Unlock() }()
		ctx, cancel := context.WithTimeout(g.ctx, 30*time.Second)
		defer cancel()
		if err := a.dispatchPending(ctx, g, id); err != nil {
			a.logger.Debug("native action pending", "operation", id, "err", err)
		}
	}()
	return nil
}

func (a *nativeActions) dispatchPending(ctx context.Context, g *actionGraph, id string) error {
	r, err := a.journal.Lookup(ctx, id)
	if err != nil {
		return err
	}
	a.mu.RLock()
	pub, ok := a.episodes[r.EpisodeRef.EpisodeID]
	a.mu.RUnlock()
	if !ok || pub.p.EpisodeRef != r.EpisodeRef || pub.p.SeverityRevision != r.SeverityRevision {
		return actionHeld
	}
	source := pub.member.ProviderSource()
	var result error
	for _, t := range r.Targets {
		if t.State != "pending" || t.SuccessorID != nil {
			continue
		}
		contacts, err := g.contacts(v2.WithPersistedTarget(ctx, t.Target), source, pub.p, t.Target.Scope)
		if err != nil {
			result = errors.Join(result, err)
			continue
		}
		if len(contacts) == 0 {
			result = errors.Join(result, actionHeld)
		}
		for _, c := range contacts {
			if !reflect.DeepEqual(c.DispatchTarget, t.Target) {
				continue
			}
			member := pub.member.NotificationCopy(time.Now())
			cctx := g.dispatcher.SelectedContext(ctx, c.route, member)
			s := notify.SelectedAction{
				Source: source, Receiver: c.ReceiverID, Integration: c.integration.name, Index: c.integration.index,
				Invoke: func(ctx context.Context, i *notify.Integration, m *alert.Alert) notify.NotifyVerdict {
					v, _, _ := a.invoke(ctx, g, i, []*alert.Alert{m}, []ordinaryContact{{operation: id, target: t, contact: c, p: pub.p}}, 0)
					return v
				},
			}
			_, _, err = g.pipeline.Exec(notify.WithSelectedAction(cctx, s), a.logger, member)
			result = errors.Join(result, err)
			break
		}
	}
	return result
}

type ordinaryContact struct {
	admission *v2.OrdinaryAdmission
	legacy    bool
	ordinary  bool // planned by the ordinary reader, not a selected/explicit action
	operation string
	target    v2.TargetResult
	contact   plannedContact
	p         v2.EpisodeProjection
	pass      *v2.OrdinaryPass
}

func (a *nativeActions) prepare(ctx context.Context, g *actionGraph, receiver, name string, index int, members []*alert.Alert, due func([]*alert.Alert) bool) (notify.OrdinaryBatch, error) {
	var result notify.OrdinaryBatch
	if g == nil || g != a.snapshot() {
		return result, actionHeld
	}
	match := slices.IndexFunc(g.targets[receiver], func(i actionIntegration) bool { return i.index == index && i.name == name })
	if match < 0 {
		return result, actionHeld
	}
	i := g.targets[receiver][match]
	var ordinary []*alert.Alert
	var held, backoff error
	var heldResolved bool
	hold := func(m *alert.Alert, err error) {
		if a.trackHold(ctx, m.ProviderSource(), err) {
			err = notify.Quiet(err) // The held gauge and WARN cover it; logged at debug level unless another failure joins it.
		}
		held = errors.Join(held, err)
		heldResolved = heldResolved || m.Resolved()
		if a.countHeld != nil {
			a.countHeld(err, m.Resolved())
		}
	}
	epoch, start := a.ledgerEpoch(), g.ledger.clock()
	// retry backs off a member whose OSCAR call failed, timed out or was held by
	// OSCAR. Proven-untracked direct members (pass) keep upstream per-tick retries.
	retry := func(m *alert.Alert, c ordinaryContact) {
		if c.pass == nil {
			g.ledger.fail(ledgerKeyFor(ctx, receiver, name, index, m), epoch, snapOf(c.p, m, start), start)
		}
	}
	contacts := make(map[*alert.Alert]ordinaryContact, len(members))
	for _, m := range members {
		source := m.ProviderSource()
		if source.ManagedReceiver && !i.canonical {
			continue
		}
		if !g.checkViews(ctx, source, []*alert.Alert{m, source}) {
			hold(m, actionHeld)
			continue
		}
		var p *v2.EpisodeProjection
		var pass *v2.OrdinaryPass
		var err error
		if a.recovery != nil && (!i.canonical || g.callbackCommissioned()) {
			p = a.publishedFiring(g, m)
		}
		if p == nil {
			// An inspection refused for capacity or a failed call backs off this member alone.
			if g.ledger.deferred(ledgerKeyFor(ctx, receiver, name, index, m), epoch, snapOf(v2.EpisodeProjection{}, m, start)) {
				g.ledger.metrics.decided("defer", "backoff")
				if m.Resolved() || source.Resolved() {
					heldResolved = true
					backoff = errors.Join(backoff, errRetryBackoff)
				}
				continue
			}
			p, pass, err = a.journal.InspectOrdinary(ctx, source)
			if v2.TransientActionError(err) {
				retry(m, ordinaryContact{})
			}
		}
		if err != nil {
			hold(m, err)
			continue
		}
		c := ordinaryContact{ordinary: true, pass: pass, contact: plannedContact{DispatchTarget: v2.DispatchTarget{ReceiverID: receiver}, integration: i}}
		if p != nil {
			c.p = *p
			view, err := effectiveMember(source, *p)
			if err != nil || !view.Labels.Equal(m.Labels) || p.State == "resolved" && !m.TerminalWireValid() {
				hold(m, actionHeld)
				continue
			}
		}
		if p == nil || p.State == "resolved" {
			ordinary = append(ordinary, m)
		}
		contacts[m] = c
	}
	groupDue, subsetDue := due(members), due(ordinary)
	ack, incomplete, repeatDue := notify.OrdinaryLogBaseline(ctx)
	unacknowledged := func(m *alert.Alert) bool { return ack == nil || !ack(m) }
	resume := incomplete && slices.ContainsFunc(members, unacknowledged)
	for _, m := range members {
		c, ok := contacts[m]
		if !ok {
			continue
		}
		if c.p.State != "firing" {
			source := m.ProviderSource()
			terminal := c.p.State == "resolved" || source.Resolved() || source.ManagedReceiver && source.ManagedOperationKind == "clear"
			if !resume && (terminal && !groupDue || !terminal && !subsetDue) {
				delete(contacts, m)
				continue
			}
		}
		if c.pass != nil {
			// Proven-untracked direct member: no ledger state, upstream behaviour.
			result.Members = append(result.Members, m)
			continue
		}
		k, snap := ledgerKeyFor(ctx, receiver, name, index, m), snapOf(c.p, m, start)
		switch decision, _ := g.ledger.decide(k, epoch, snap, i.prepared == nil); decision {
		case "defer":
			// Per-alert backoff: no call. A terminal member fails the flush so the dispatcher keeps it.
			delete(contacts, m)
			if snap.wire || c.p.State == "resolved" {
				heldResolved = true
				backoff = errors.Join(backoff, errRetryBackoff)
			}
			continue
		case "skip":
			delete(contacts, m) // OSCAR would answer covered.
			continue
		}
		result.Members = append(result.Members, m)
	}
	if len(result.Members) == 0 {
		return result, errors.Join(held, backoff)
	}
	full := len(result.Members) == len(members)
	if i.maxAlerts != 0 {
		// An unverifiable member could occupy the native post-send_resolved prefix.
		if held != nil {
			return result, held
		}
		// Keep nondue positions until RetryStage filters resolved members and Invoke fixes the prefix.
		result.Members = members
	}
	// A deferred resolve must not hold back its siblings above, but it keeps the group.
	held = errors.Join(held, backoff)
	var logMembers []*alert.Alert
	if full {
		// RetryStage can finish an all-resolved, send_resolved=false batch without invoking a provider.
		logMembers = members
	}
	result.LogMembers = func() ([]*alert.Alert, error) { return logMembers, held }
	result.Invoke = func(ctx context.Context, integration *notify.Integration, sent []*alert.Alert) notify.NotifyVerdict {
		var truncated uint64
		if limit := i.maxAlerts; limit != 0 && uint64(len(sent)) > limit {
			truncated = uint64(len(sent)) - limit
			sent = sent[:limit]
		}
		var pending, accepted, candidates []*alert.Alert
		var entries []ordinaryContact
		var ordinaryAcceptance bool
		var providerProgress bool
		// OSCAR confirmed this contact in another group, as an escalation does when it moves the alert here
		// (OSC-1403). Log it as firing in this group too, or dedup drops its later resolve as never notified.
		joinedCovered := func(m *alert.Alert) bool { return !m.Resolved() && unacknowledged(m) }
		for _, m := range sent {
			if _, ok := contacts[m]; !ok {
				continue
			}
			if incomplete && contacts[m].pass != nil && ack(m) && (m.Resolved() || !repeatDue) {
				accepted = append(accepted, m)
				continue
			}
			candidates = append(candidates, m)
		}
		if i.prepared != nil && len(candidates) > 1 && slices.ContainsFunc(candidates, func(m *alert.Alert) bool { return contacts[m].pass == nil }) {
			var completed []*alert.Alert
			candidates, completed = a.inspectCohort(ctx, g, i, contacts, candidates, hold)
			completed = slices.DeleteFunc(completed, func(m *alert.Alert) bool { return !m.Resolved() && !joinedCovered(m) })
			accepted = append(accepted, completed...)
			ordinaryAcceptance = len(completed) > 0
		}
		contentIncomplete := false
		if len(candidates) > 0 {
			contentCtx, retained, err := integration.PrepareContent(ctx, candidates, truncated)
			if err != nil {
				return notify.Unrecoverable(err, notify.EncodingErrorReason)
			}
			if incomplete && len(retained) < len(candidates) {
				// Tracked firing repeats follow the journal's deadline. Direct repeats follow
				// the group deadline. Either can occupy the only encoded position on every flush.
				repeat := func(m *alert.Alert) bool { return !m.Resolved() && ack(m) }
				if slices.ContainsFunc(retained, repeat) && slices.ContainsFunc(candidates[len(retained):], unacknowledged) {
					before := len(candidates)
					candidates = slices.DeleteFunc(candidates, repeat)
					truncated += uint64(before - len(candidates))
					contentCtx, retained, err = integration.PrepareContent(ctx, candidates, truncated)
					if err != nil {
						return notify.Unrecoverable(err, notify.EncodingErrorReason)
					}
				}
			}
			ctx = contentCtx
			contentIncomplete = len(retained) != len(candidates)
			if contentIncomplete && slices.ContainsFunc(candidates[len(retained):], func(m *alert.Alert) bool { return m.Resolved() }) {
				// SetNotifies persists accepted members before reporting the hold.
				// Dispatcher keeps the original resolved alerts for the next flush.
				held = errors.Join(held, actionHeld)
			}
			candidates = retained
		}
		ctx = context.WithValue(notify.ForMembers(ctx, candidates), batchDestinationKey{}, &batchDestination{config: i.digest, members: candidates})
		cohort, canBatch := a.journal.(v2.OrdinaryCohortJournal)
		var requests []v2.OrdinaryCandidate
		planTogether := canBatch && (i.canonical && g.callbackCommissioned() || !i.canonical)
		if planTogether {
			// Finish enrollment/routing for the complete physical group before
			// asking the authority for any finite entry permit.
			for _, m := range candidates {
				c, err := a.planOrdinary(ctx, g, m, contacts[m])
				if err != nil {
					if v2.TransientActionError(err) {
						retry(m, contacts[m])
					}
					hold(m, err)
					delete(contacts, m)
					continue
				}
				contacts[m] = c
				if c.pass == nil {
					requests = append(requests, v2.OrdinaryCandidate{Canonical: i.canonical, Member: m, Projection: c.p, Target: c.contact.DispatchTarget, Provenance: g.callbackProvenance(m, c.contact)})
				}
			}
			var admissions []v2.OrdinaryAdmission
			version := g.ledger.stamp()
			if len(requests) > 0 {
				admissions = cohort.AdmitCohort(ctx, requests)
			}
			var refused []v2.OrdinaryReceipt
			for n, request := range requests {
				m := request.Member
				if n >= len(admissions) || admissions[n].Err != nil || !admissions[n].Covered && !admissions[n].Completed && admissions[n].Entry == nil {
					retry(m, contacts[m])
					hold(m, actionHeld)
					delete(contacts, m)
					continue
				}
				if e := admissions[n].Entry; e != nil && (!e.LocalValid() || !e.ForMember(m) || request.Projection.State == "firing" && m.ProviderSource().Resolved()) {
					// An earlier chunk may have included a short existing permit.
					// Keep usable siblings for the exact-subset render and entry guard.
					refused = append(refused, v2.OrdinaryReceipt{Entry: e, Outcome: "no_effect", Evidence: "FENCED_BEFORE_PROVIDER_ENTRY"})
					hold(m, actionHeld)
					delete(contacts, m)
					continue
				}
				if admissions[n].Completed || admissions[n].Covered && joinedCovered(m) {
					accepted = append(accepted, m)
					ordinaryAcceptance = true
				}
				if admissions[n].Covered || admissions[n].Completed {
					k := ledgerKeyFor(ctx, receiver, name, index, m)
					g.ledger.settled(k, epoch, admissions[n].Completed)
					if until := admissions[n].CoveredUntil; admissions[n].Covered && !until.IsZero() && !joinedCovered(m) { // ask again until it is logged
						g.ledger.cover(k, epoch, snapOf(request.Projection, m, start), until, version)
					}
					delete(contacts, m)
					continue
				}
				c := contacts[m]
				c.admission = &admissions[n]
				c.target = v2.TargetResult{Target: request.Target, TargetKey: admissions[n].TargetKey, State: "pending"}
				contacts[m] = c
			}
			if len(refused) > 0 {
				// Late settlement needs only the original tokens. A slow settlement
				// must not consume the other members' remaining provider-entry time.
				defer func() {
					if err := cohort.SettleCohort(ctx, refused); err != nil {
						// SetNotifies logs accepted siblings before reporting the hold.
						held = errors.Join(held, err)
					}
				}()
			}
		}
		for _, m := range candidates {
			c, exists := contacts[m]
			if !exists {
				continue
			}
			var err error
			if c.admission == nil && (!planTogether || c.pass == nil) {
				c, err = a.ordinaryContact(ctx, g, m, c)
			}
			if err != nil {
				if err.Error() == "NATIVE_SUPPRESSED" && joinedCovered(m) {
					accepted = append(accepted, m)
					ordinaryAcceptance = true
				} else if err.Error() != "NATIVE_SUPPRESSED" {
					if v2.TransientActionError(err) {
						retry(m, contacts[m]) // the planned contact: a failed reserve returns a zero one
					}
					hold(m, err)
				}
				continue
			}
			if c.target.State == "no_effect" {
				// A previous native no-send completed the resolved group lifecycle.
				accepted = append(accepted, m)
				ordinaryAcceptance = true
				continue
			}
			accepted = append(accepted, m)
			if c.target.State == "confirmed" {
				continue
			}
			ordinaryAcceptance = ordinaryAcceptance || c.pass != nil || c.p.State == "resolved"
			pending = append(pending, m)
			entries = append(entries, c)
		}
		if len(pending) > 0 {
			if i.prepared != nil && len(pending) != len(candidates) {
				// A final CAS can observe completion or uncertainty after inspection.
				// Render the remaining, already admitted members in native order.
				// Only the exact same frozen receiver can use these terminal entries.
				var subsetOK bool
				if slices.ContainsFunc(requests, func(c v2.OrdinaryCandidate) bool { return c.Projection.State == "resolved" }) {
					probe := context.WithValue(notify.ForMembers(ctx, pending), batchDestinationKey{}, &batchDestination{config: i.digest, members: pending})
					probe, retained, err := integration.PrepareContent(probe, pending, truncated)
					if err == nil && slices.Equal(retained, pending) {
						digest, err := g.destination(probe, i, entries[0].contact.route, pending[0])
						if err == nil && !slices.ContainsFunc(entries, func(c ordinaryContact) bool { return c.contact.IntegrationDigest != digest }) {
							ctx, subsetOK = probe, true
						}
					}
				}
				if !subsetOK {
					var receipts []v2.OrdinaryReceipt
					for _, c := range entries {
						if c.admission != nil {
							receipts = append(receipts, v2.OrdinaryReceipt{Entry: c.admission.Entry, Outcome: "no_effect", Evidence: "FENCED_BEFORE_PROVIDER_ENTRY"})
						}
					}
					if len(receipts) > 0 {
						_ = cohort.SettleCohort(ctx, receipts)
					}
					if held != nil {
						// A held member blocks its admitted siblings; its tracked hold explains the failure.
						a.blockedGroup(ctx, candidates, len(pending))
						return notify.Unrecoverable(held, notify.DefaultReason)
					}
					return notify.Unrecoverable(actionHeld, notify.DefaultReason)
				}
			}
			if i.prepared == nil && len(pending) != len(candidates) {
				ctx = notify.ForMembers(ctx, pending)
			}
			v, delivered, noSend := a.invoke(ctx, g, integration, pending, entries, truncated)
			providerProgress = len(delivered) > 0 || noSend
			if i.name == "incidentio" && v.Err() == nil && len(delivered) > 0 {
				contentIncomplete = contentIncomplete || len(delivered) != len(pending)
				// The last outstanding member can be a firing member with its own journal receipt.
				ordinaryAcceptance = ordinaryAcceptance || contentIncomplete ||
					incomplete && slices.ContainsFunc(delivered, unacknowledged)
			}
			if !noSend && len(delivered) != len(pending) {
				omitted := make(map[*alert.Alert]bool, len(pending))
				for _, m := range pending {
					omitted[m] = true
				}
				for _, m := range delivered {
					delete(omitted, m)
				}
				accepted = slices.DeleteFunc(accepted, func(m *alert.Alert) bool { return omitted[m] })
			}
			if v.Err() != nil {
				for x, c := range entries {
					retry(pending[x], c)
				}
				return v
			}
		}
		// A tracked member the group log has not acknowledged (a joiner) must be logged,
		// or its later resolve looks never notified and dedup drops it (OSC-544).
		joined := slices.ContainsFunc(accepted, unacknowledged)
		switch {
		case (held != nil || incomplete) && !providerProgress && !joined:
			// Reobserving a previous completion leaves the native repeat clock intact.
			logMembers = nil
		case full && len(sent) > 0 && len(accepted) == len(sent):
			logMembers = members // Native truncation still acknowledges the original ordinary group.
		case ordinaryAcceptance:
			logMembers = accepted // Record successful ordinary siblings even when another contact was covered or held.
		case joined && held == nil:
			logMembers = accepted // A held flush is retried; the joiner is logged once it succeeds.
		default:
			logMembers = nil
		}
		if len(logMembers) > 0 && (incomplete || heldResolved || contentIncomplete) {
			notify.MarkContentIncomplete(ctx, heldResolved || contentIncomplete)
		}
		if len(logMembers) == 0 && held != nil {
			return notify.Unrecoverable(held, notify.DefaultReason)
		}
		return notify.Success()
	}
	return result, nil
}

// inspectCohort removes ineligible members monotonically. Re-evaluate the
// remaining group's rendered destination before creating any reservation. The second
// result holds the members that OSCAR answered completed or covered.
func (a *nativeActions) inspectCohort(ctx context.Context, g *actionGraph, i actionIntegration, contacts map[*alert.Alert]ordinaryContact, members []*alert.Alert, hold func(*alert.Alert, error)) ([]*alert.Alert, []*alert.Alert) {
	type observation struct {
		member *alert.Alert
		digest string
	}
	cache := make(map[observation]string)
	var completed []*alert.Alert
	for range 16 {
		probe := context.WithValue(notify.ForMembers(ctx, members), batchDestinationKey{}, &batchDestination{config: i.digest, members: members})
		due := make([]*alert.Alert, 0, len(members))
		planned := make([]*alert.Alert, 0, len(members))
		var requests []v2.OrdinaryCandidate
		cohort, batched := a.journal.(v2.OrdinaryCohortJournal)
		for _, m := range members {
			c, err := a.planOrdinary(probe, g, m, contacts[m])
			if err != nil {
				hold(m, err)
				continue
			}
			planned = append(planned, m)
			contacts[m] = c
			if _, cached := cache[observation{m, c.contact.IntegrationDigest}]; batched && !cached && c.pass == nil {
				requests = append(requests, v2.OrdinaryCandidate{Canonical: i.canonical, Member: m, Projection: c.p, Target: c.contact.DispatchTarget})
			}
		}
		if len(requests) > 0 {
			states := cohort.InspectCohort(probe, requests)
			for n, request := range requests {
				state := "held"
				if n < len(states) {
					state = states[n]
				}
				cache[observation{request.Member, request.Target.IntegrationDigest}] = state
			}
		}
		for _, m := range planned {
			c := contacts[m]
			var err error
			if c.pass != nil {
				due = append(due, m)
				contacts[m] = c
				continue
			}
			key := observation{m, c.contact.IntegrationDigest}
			state, ok := cache[key]
			if !ok {
				state, err = a.journal.InspectContact(probe, m, c.p, c.contact.DispatchTarget)
				if err != nil {
					hold(m, err)
					continue
				}
				cache[key] = state
			}
			switch state {
			case "due":
				due = append(due, m)
				contacts[m] = c
			case "completed", "covered":
				completed = append(completed, m)
			default:
				hold(m, actionHeld)
			}
		}
		if len(due) == len(members) || len(due) == 0 {
			return due, completed
		}
		members = due
	}
	for _, m := range members {
		hold(m, actionHeld)
	}
	return nil, completed
}

func currentGroup(ctx context.Context, m *alert.Alert, r *dispatch.Route) bool {
	key, _ := notify.GroupKey(ctx)
	return dispatch.GroupKeyForAlert(m, r) == key
}

func (a *nativeActions) reserve(ctx context.Context, member *alert.Alert, p v2.EpisodeProjection, t plannedContact) (ordinaryContact, error) {
	id := uuid.NewString()
	r, err := a.journal.ReserveOrdinary(ctx, id, member, p, t.DispatchTarget)
	if err != nil {
		return ordinaryContact{}, err
	}
	if len(r.Targets) != 1 || r.Targets[0].State != "pending" || r.Targets[0].SuccessorID != nil {
		return ordinaryContact{}, actionHeld
	}
	return ordinaryContact{ordinary: true, operation: id, target: r.Targets[0], contact: t, p: p}, nil
}

// planOrdinary matches an exact outgoing cohort without reserving its contacts.
func (a *nativeActions) planOrdinary(ctx context.Context, g *actionGraph, m *alert.Alert, c ordinaryContact) (ordinaryContact, error) {
	s := m.ProviderSource()
	if c.pass != nil {
		c.legacy = c.contact.integration.canonical && !g.callbackCommissioned()
		if !c.contact.integration.canonical || c.legacy {
			possible, err := g.matchContacts(ctx, s, m, []*alert.Alert{m}, nil)
			if err != nil {
				return c, err
			}
			for _, t := range possible {
				if t.integration.digest == c.contact.integration.digest && currentGroup(ctx, m, t.route) {
					c.contact = t
					return c, nil
				}
			}
			return c, actionHeld
		}
		p, err := a.journal.Project(ctx, s)
		if err != nil {
			return c, err
		}
		view, err := effectiveMember(s, p)
		if err != nil || !m.Labels.Equal(view.Labels) {
			return c, actionHeld
		}
		c.pass, c.p = nil, p
	}
	if c.p.State == "resolved" && !m.TerminalWireValid() {
		return c, actionHeld
	}
	possible, err := g.contacts(ctx, m.ProviderSource(), c.p, nil)
	if err != nil {
		return c, err
	}
	idx := slices.IndexFunc(possible, func(t plannedContact) bool {
		return t.ReceiverID == c.contact.ReceiverID && t.integration.digest == c.contact.integration.digest && currentGroup(ctx, m, t.route)
	})
	if idx < 0 {
		return c, actionHeld
	}
	c.contact = possible[idx]
	return c, nil
}

// ordinaryContact reserves only the final post-filter, encoded cohort.
func (a *nativeActions) ordinaryContact(ctx context.Context, g *actionGraph, m *alert.Alert, c ordinaryContact) (ordinaryContact, error) {
	previous := c.contact
	c, err := a.planOrdinary(ctx, g, m, c)
	if previous.route != nil && !reflect.DeepEqual(previous.DispatchTarget, c.contact.DispatchTarget) {
		return c, actionHeld
	}
	if err != nil || c.pass != nil {
		return c, err
	}
	if c.p.State == "firing" {
		return a.reserve(ctx, m, c.p, c.contact)
	}
	if c.p.State != "resolved" {
		return c, actionHeld
	}
	r, err := a.journal.ReserveTerminal(ctx, m, c.p, c.contact.DispatchTarget)
	if err != nil {
		return c, err
	}
	if len(r.Targets) != 1 || !reflect.DeepEqual(r.Targets[0].Target, c.contact.DispatchTarget) {
		return c, actionHeld
	}
	c.operation, c.target = r.OperationID, r.Targets[0]
	switch c.target.State {
	case "no_effect":
		if c.target.Evidence != nil && *c.target.Evidence == "NATIVE_PROVIDER_NO_SEND" {
			return c, nil
		}
		return c, actionHeld
	case "pending", "confirmed":
		return c, nil
	default:
		return c, actionHeld
	}
}

func (a *nativeActions) invoke(ctx context.Context, g *actionGraph, i *notify.Integration, members []*alert.Alert, contacts []ordinaryContact, truncated uint64) (notify.NotifyVerdict, []*alert.Alert, bool) {
	claimed := make([]v2.Entry, len(members))
	active := make(map[*alert.Alert]bool, len(members))
	selectMembers := func(subset []*alert.Alert) {
		clear(active)
		for _, m := range subset {
			active[m] = true
		}
	}
	selectMembers(members)
	acquired := make([]bool, len(members))
	entered := make([]bool, len(members))
	bound := &notify.ProviderEntry{Truncated: truncated, Select: selectMembers}
	finish := func(v notify.NotifyVerdict) (notify.NotifyVerdict, []*alert.Alert, bool) {
		late, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		sentAt := g.ledger.clock() // before any settle request, so before OSCAR stamps next_eligible
		since := g.ledger.stamp()  // and an invalidation by anyone else after this point drops our cover
		var accepted []*alert.Alert
		var settlement error
		var cohortReceipts []v2.OrdinaryReceipt
		for x, c := range contacts {
			outcome, evidence := "no_effect", "FENCED_BEFORE_PROVIDER_ENTRY"
			if entered[x] {
				if v.Err() != nil {
					outcome, evidence = "unknown", "NATIVE_TRANSPORT_ACCEPTANCE_UNKNOWN"
				} else {
					outcome, evidence = "confirmed", "NATIVE_TRANSPORT_ACCEPTED"
					accepted = append(accepted, members[x])
				}
			} else if v.Err() != nil && v.Reason() == notify.EncodingErrorReason {
				evidence = "NATIVE_ALERT_CONTENT_UNDELIVERABLE"
			} else if bound.NoSend {
				evidence = "NATIVE_PROVIDER_NO_SEND"
			}
			if acquired[x] {
				c.pass.Finish(!entered[x] || v.Err() == nil)
			}
			if c.admission != nil {
				cohortReceipts = append(cohortReceipts, v2.OrdinaryReceipt{Entry: c.admission.Entry, Outcome: outcome, Evidence: evidence})
			} else if e := claimed[x]; e != nil {
				_, err := a.journal.Settle(late, e, outcome, evidence)
				settlement = errors.Join(settlement, err)
			}
		}
		if len(cohortReceipts) > 0 {
			settlement = errors.Join(settlement, a.journal.(v2.OrdinaryCohortJournal).SettleCohort(ctx, cohortReceipts))
		}
		epoch := a.ledgerEpoch()
		own := map[ledgerTarget]uint64{}
		for x, c := range contacts {
			if entered[x] {
				// Any contact that may have been confirmed on this target (ordinary or
				// explicit, any scope) can lower OSCAR's deadline: forget every entry.
				k := ledgerKeyFor(ctx, c.contact.ReceiverID, c.contact.integration.name, c.contact.integration.index, members[x])
				own[k.target] = g.ledger.invalidate(k.target, epoch, since)
				if current := a.snapshot(); current != nil && current != g {
					current.ledger.invalidate(k.target, epoch, 0) // entered before a reload, confirmed after it
				}
			}
		}
		if settlement != nil {
			v = notify.Unrecoverable(settlement, notify.DefaultReason)
		} else if v.Err() == nil {
			// Record ordinary full-scope coverage this process just confirmed.
			for x, c := range contacts {
				done := entered[x] || c.p.State == "resolved" && bound.NoSend
				if !done || !c.ordinary || c.pass != nil || claimed[x] == nil || len(c.contact.Scope) != 0 {
					continue
				}
				k := ledgerKeyFor(ctx, c.contact.ReceiverID, c.contact.integration.name, c.contact.integration.index, members[x])
				repeat := time.Duration(c.contact.RepeatIntervalUS) * time.Microsecond
				// Covered under the stamp of our own invalidation; zero (someone else
				// invalidated the target after since) or any later one drops it.
				g.ledger.cover(k, epoch, snapOf(c.p, members[x], sentAt), sentAt.Add(repeat), own[k.target])
			}
		}
		return v, accepted, bound.NoSend && v.Err() == nil
	}
	for x, c := range contacts {
		s := members[x].ProviderSource()
		var entry v2.Entry
		if c.admission != nil {
			claimed[x] = c.admission.Entry
			bound.RequireContent = true
			if c.contact.integration.canonical {
				bound.Members = append(bound.Members, alert.NativeDeliveryMember{Index: x, Delivery: c.admission.Delivery})
				bound.Key = a.key
			}
			continue
		}
		if c.operation != "" {
			claimCtx := v2.WithCallbackProvenance(ctx, g.callbackProvenance(members[x], c.contact))
			e, err := a.journal.Claim(claimCtx, c.operation, c.target.TargetKey)
			if err != nil {
				return finish(notify.Unrecoverable(err, notify.DefaultReason))
			}
			claimed[x] = e
			bound.RequireContent = true
			if e == nil || !e.ForMember(members[x]) {
				return finish(notify.Unrecoverable(actionHeld, notify.DefaultReason))
			}
			entry = e
			if id := e.LogicalActionID(); id != "" {
				bound.ActionID = id + "|" + c.target.TargetKey
			}
		}
		if c.contact.integration.canonical && !c.legacy {
			operation, err := uuid.Parse(c.operation)
			if entry == nil || err != nil {
				return finish(notify.Unrecoverable(actionHeld, notify.DefaultReason))
			}
			id := uuid.NewSHA1(operation, []byte(c.target.TargetKey)).String()
			stamp, err := a.journal.Delivery(ctx, s, c.contact.ReceiverID, id, entry)
			if err != nil {
				return finish(notify.Unrecoverable(err, notify.DefaultReason))
			}
			bound.Members = append(bound.Members, alert.NativeDeliveryMember{Index: x, Delivery: stamp})
			bound.Key = a.key
		}
	}

	first := contacts[0].contact
	var key []byte
	if g.key != nil {
		key = g.key()
	}
	if first.integration.prepared != nil && len(key) != 32 {
		return finish(notify.Unrecoverable(actionHeld, notify.DefaultReason))
	}
	bound.AddressID = func(fields ...string) string {
		return notify.DestinationDigest(key, first.integration.digest, fields...)
	}
	var prepared bool
	bound.Destination = func(fields ...string) bool {
		if first.integration.prepared != nil {
			digest := notify.DestinationDigest(key, first.integration.digest, fields...)
			for _, c := range contacts {
				if c.contact.IntegrationDigest != digest {
					return false
				}
			}
		}
		prepared = true
		return true
	}
	cohortIssued := slices.ContainsFunc(contacts, func(c ordinaryContact) bool { return c.admission != nil })
	check := func(commit bool) bool {
		if !prepared || len(active) == 0 || ctx.Err() != nil || g != a.snapshot() {
			return false
		}
		if cohortIssued && !a.journal.(v2.OrdinaryCohortJournal).CohortReady() {
			return false
		}
		for x, e := range claimed {
			if active[members[x]] && e != nil && (!e.ForMember(members[x]) || !e.Valid()) {
				return false
			}
		}
		if i.Name() == "slack" {
			frozen, ok := notify.NflogStore(ctx)
			current, err := g.providerStore(ctx, first.ReceiverID, first.integration)
			if !ok || err != nil {
				return false
			}
			for _, field := range []string{"channelId", "threadTs"} {
				before, _ := frozen.GetStr(field)
				after, _ := current.GetStr(field)
				if before != after {
					return false
				}
			}
		}
		if bound.RecheckHTTP != nil && !bound.RecheckHTTP() {
			return false
		}
		// Re-render this exact invocation once after the last blocking authority
		// check. All routing, suppression and local permit checks follow it.
		batch := &batchDestination{config: first.integration.digest, members: members}
		checkCtx := context.WithValue(notify.ForMembers(ctx, members), batchDestinationKey{}, batch)
		digest, err := g.destination(checkCtx, first.integration, first.route, members[0])
		if err != nil || digest != first.IntegrationDigest {
			return false
		}
		for x, c := range contacts {
			m := members[x]
			if !active[m] {
				continue
			}
			var now []plannedContact
			var err error
			if c.pass != nil {
				now, err = g.matchContacts(checkCtx, m.ProviderSource(), m, []*alert.Alert{m}, nil)
			} else {
				now, err = g.contacts(checkCtx, m.ProviderSource(), c.p, c.target.Target.Scope)
			}
			if err != nil || !slices.ContainsFunc(now, func(t plannedContact) bool {
				return t.route == c.contact.route && reflect.DeepEqual(t.DispatchTarget, c.contact.DispatchTarget)
			}) {
				return false
			}
		}
		for x, c := range contacts {
			if !active[members[x]] {
				continue
			}
			if c.pass != nil && !acquired[x] {
				if !c.pass.Enter() {
					return false
				}
				acquired[x] = true
			}
		}
		for x, c := range contacts {
			if !active[members[x]] {
				continue
			}
			if c.pass != nil {
				if c.pass.Valid == nil || !c.pass.Valid() {
					return false
				}
			} else if claimed[x] == nil || !claimed[x].LocalValid() {
				return false
			}
		}
		fence := entryTransition{ctx: ctx}
		now := time.Now()
		for x, c := range contacts {
			m := members[x]
			if !active[m] {
				continue
			}
			s := m.ProviderSource()
			if c.pass != nil {
				if m.ResolvedAt(now) != s.ResolvedAt(now) || m.ResolvedAt(now) && !m.TerminalWireValid() {
					return false
				}
			} else {
				until, current := claimed[x].EntryFence()
				if until.IsZero() || current == nil || c.p.State == "firing" && s.ResolvedAt(now) {
					return false
				}
				if c.p.State == "resolved" && m.EndsAt.IsZero() {
					// A promoted clear frozen firing on the wire must still be inside its original timeout.
					fence.limit(s.EndsAt)
				}
				fence.limit(until)
				fence.witnesses = append(fence.witnesses, current)
			}
			if !s.ResolvedAt(now) {
				fence.limit(s.EndsAt)
			}
			if !m.ResolvedAt(now) {
				fence.limit(m.EndsAt)
			}
		}
		nextEntered := entered
		if commit {
			nextEntered = slices.Clone(entered)
			for x, m := range members {
				nextEntered[x] = nextEntered[x] || active[m]
			}
		}
		return a.finalPublication(g, members, contacts, active, fence, func() { entered = nextEntered })
	}
	bound.Check = func() bool { return check(false) }
	bound.Begin = func() bool { return check(true) }
	v := i.Notify(notify.WithProviderEntry(ctx, bound), members...)
	if !slices.Contains(entered, true) && !bound.NoSend && v.Err() == nil {
		v = notify.Unrecoverable(actionHeld, notify.DefaultReason)
	}
	return finish(v)
}

func actionDestinations(conf *config.Config, receivers map[string][]notify.Integration) (map[string][]actionIntegration, bool, error) {
	digests, err := conf.ActionIntegrationDigests()
	if err != nil {
		return nil, false, err
	}
	out := map[string][]actionIntegration{}
	allSupported := true
	for _, r := range conf.Receivers {
		for _, i := range receivers[r.Name] {
			ds := digests[r.Name][i.Name()]
			if i.Index() >= len(ds) {
				return nil, false, fmt.Errorf("missing configuration for %s/%s", r.Name, i.String())
			}
			target := actionIntegration{name: i.Name(), index: i.Index(), digest: ds[i.Index()]}
			if i.Name() == "webhook" {
				webhook := r.WebhookConfigs[i.Index()]
				target.maxAlerts = webhook.MaxAlerts
				url := string(webhook.URL)
				if webhook.URLFile != "" || strings.Contains(url, "{{") || notify.HasHTTPIdentityFiles(webhook.HTTPConfig) {
					target.prepared = &i
				}
				for _, scheme := range []string{"http", "https"} {
					base := scheme + "://alertmanager-middleware:9400" + alert.NativeCallbackPath
					if url == base || url == base+"?notifier_type=oscaradmin" {
						target.canonical = true
						target.callbackPath = alert.NativeCallbackPath + strings.TrimPrefix(url, base)
						target.prepared = nil
					}
				}
			} else {
				switch i.Name() {
				case "incidentio":
					target.maxAlerts = r.IncidentioConfigs[i.Index()].MaxAlerts
					target.prepared = &i
				case "discord", "email", "jira", "mattermost", "msteams", "msteamsv2", "opsgenie", "pagerduty", "pushover", "rocketchat", "slack", "sns", "telegram", "victorops", "webex", "wechat":
					target.prepared = &i
				default:
					allSupported = false
				}
			}
			out[r.Name] = append(out[r.Name], target)
		}
	}
	return out, allSupported, nil
}
