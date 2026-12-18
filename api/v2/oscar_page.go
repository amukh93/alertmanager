// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package v2

import (
	"container/heap"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-openapi/runtime/middleware"
	model "github.com/prometheus/common/model"

	"github.com/prometheus/alertmanager/alert"
	models "github.com/prometheus/alertmanager/api/v2/models"
	ops "github.com/prometheus/alertmanager/api/v2/restapi/operations/alert"
)

type pageControls struct {
	ServerTime time.Time           `json:"server_time"`
	Silenced   bool                `json:"silenced"`
	Inhibited  bool                `json:"inhibited"`
	Unknown    bool                `json:"unknown"`
	Pending    []persistenceAction `json:"pending"`
}

func (api *API) pageControls(a *alert.Alert, status alert.AlertStatus, now time.Time) pageControls {
	pending, unknown := api.persistenceControls(a, now)
	if pending == nil {
		pending = []persistenceAction{}
	}
	return pageControls{now.UTC(), len(status.SilencedBy) > 0, len(status.InhibitedBy) > 0, unknown, pending}
}

func (c pageControls) matches(filters []string) bool {
	for _, f := range filters {
		if (f == "silenced" && !c.Silenced) || (f == "inhibited" && !c.Inhibited) || (f == "unknown" && !c.Unknown) || (f == "persistence" && len(c.Pending) == 0) {
			return false
		}
	}
	return true
}

type pageCandidate struct {
	projected        bool
	controls         pageControls
	a                *alert.Alert
	status           alert.AlertStatus
	receivers        []string
	key, fingerprint string
	instant          time.Time
}
type pageHeap struct {
	rows          []pageCandidate
	desc, timeKey bool
}

func (h pageHeap) Len() int { return len(h.rows) }
func (h pageHeap) better(a, b pageCandidate) bool {
	cmp := strings.Compare(a.key, b.key)
	if h.timeKey {
		cmp = a.instant.Compare(b.instant)
	}
	if cmp == 0 {
		cmp = strings.Compare(a.fingerprint, b.fingerprint)
	}
	if h.desc {
		return cmp > 0
	}
	return cmp < 0
}
func (h pageHeap) Less(i, j int) bool { return h.better(h.rows[j], h.rows[i]) }
func (h pageHeap) Swap(i, j int)      { h.rows[i], h.rows[j] = h.rows[j], h.rows[i] }
func (h *pageHeap) Push(x any)        { h.rows = append(h.rows, x.(pageCandidate)) }
func (h *pageHeap) Pop() any          { n := len(h.rows); x := h.rows[n-1]; h.rows = h.rows[:n-1]; return x }

func (api *API) getOscarAlertsPageHandler(p ops.GetOscarAlertsPageParams) middleware.Responder {
	q, err := url.ParseQuery(p.HTTPRequest.URL.RawQuery)
	if err != nil {
		return ops.NewGetOscarAlertsPageBadRequest().WithPayload(err.Error())
	}
	return api.oscarAlertsPage(p, q, nil)
}

func (api *API) oscarAlertsPage(p ops.GetOscarAlertsPageParams, q url.Values, scope *pageScope) middleware.Responder {
	bad := func(err error) middleware.Responder {
		return ops.NewGetOscarAlertsPageBadRequest().WithPayload(err.Error())
	}
	var err error
	allowed := map[string]bool{"page": true, "perPage": true, "column": true, "order": true, "active": true, "silenced": true, "inhibited": true, "unprocessed": true, "receiver": true, "severity": true, "quick_search": true, "filter": true, "receiver_matchers": true, "delivery_controls": true, "grid_filter": true, "base_filter": true}
	for k, v := range q {
		if !allowed[k] || ((k != "filter" && k != "receiver_matchers") && (len(v) != 1 || v[0] == "")) {
			return bad(fmt.Errorf("invalid query parameter %q", k))
		}
	}
	var filters []string
	if v := q.Get("delivery_controls"); v != "" {
		for _, f := range strings.SplitN(v, ",", 5) {
			if (f != "silenced" && f != "inhibited" && f != "persistence" && f != "unknown") || slices.Contains(filters, f) {
				return bad(fmt.Errorf("invalid delivery_controls"))
			}
			filters = append(filters, f)
		}
	}
	integer := func(name string, def, max int) (int, error) {
		s := q.Get(name)
		if s == "" {
			return def, nil
		}
		for _, r := range s {
			if r < '0' || r > '9' {
				return 0, fmt.Errorf("invalid %s", name)
			}
		}
		n, e := strconv.Atoi(s)
		if e != nil || n < 1 || n > max {
			return 0, fmt.Errorf("invalid %s", name)
		}
		return n, nil
	}
	page, e := integer("page", 1, 50000)
	if e != nil {
		return bad(e)
	}
	per, e := integer("perPage", 10, 100)
	if e != nil {
		return bad(e)
	}
	if page > int(^uint(0)>>1)/per {
		return bad(fmt.Errorf("page overflow"))
	}
	k := page * per
	boolParam := func(name string) (bool, error) {
		switch q.Get(name) {
		case "", "true":
			return true, nil
		case "false":
			return false, nil
		default:
			return false, fmt.Errorf("invalid %s", name)
		}
	}
	active, e := boolParam("active")
	if e != nil {
		return bad(e)
	}
	silenced, e := boolParam("silenced")
	if e != nil {
		return bad(e)
	}
	inhibited, e := boolParam("inhibited")
	if e != nil {
		return bad(e)
	}
	if _, e = boolParam("unprocessed"); e != nil {
		return bad(e)
	}
	column := q.Get("column")
	if column == "" {
		column = "startsAt"
	}
	switch column {
	case "startsAt", "starts_at", "ends_at", "alertname", "severity", "instance", "summary", "alert_status", "fingerprint":
	default:
		return bad(fmt.Errorf("invalid column"))
	}
	order := q.Get("order")
	if order == "" {
		order = "desc"
	}
	if order != "asc" && order != "desc" {
		return bad(fmt.Errorf("invalid order"))
	}
	if utf8.RuneCountInString(q.Get("quick_search")) > 200 {
		return bad(fmt.Errorf("quick_search too long"))
	}
	matchers, e := parseFilter(q["filter"])
	if e != nil {
		return bad(e)
	}
	rm, e := parseFilter(q["receiver_matchers"])
	if e != nil {
		return bad(e)
	}
	grid, e := parseOscarGridModel(q.Get("grid_filter"))
	if e != nil {
		return bad(e)
	}
	base, e := parseOscarGridModel(q.Get("base_filter"))
	if e != nil {
		return bad(e)
	}
	var receiver *regexp.Regexp
	if s := q.Get("receiver"); s != "" {
		receiver, e = regexp.Compile("^(?:" + s + ")$")
		if e != nil {
			return bad(e)
		}
	}
	api.mtx.RLock()
	route := api.route
	labels := api.receiverLabelsMap()
	statusFn := api.setAlertStatus
	timing := api.timing
	api.mtx.RUnlock()
	ctx := p.HTTPRequest.Context()
	fold := newOscarCaseFolder()
	iter, projected, now, err := api.capturePage(ctx, scope, fold)
	if err != nil {
		return ops.NewGetOscarAlertsPageInternalServerError().WithPayload("active snapshot unavailable")
	}
	defer iter.Close()
	h := &pageHeap{desc: order == "desc", timeKey: column == "startsAt" || column == "starts_at" || column == "ends_at"}

	total := 0

	severity := fold.String(q.Get("severity"))
	search := fold.String(q.Get("quick_search"))
	consider := func(a *alert.Alert, wait *waitProjection) {
		if (wait == nil && !a.EndsAt.IsZero() && a.EndsAt.Before(now)) || !alertMatchesFilterLabels(&a.Alert, matchers) {
			return
		}
		routes := route.Match(a.Labels)
		receivers := make([]string, 0, len(routes))
		for _, r := range routes {
			receivers = append(receivers, r.RouteOpts.Receiver)
		}
		if receiver != nil && !slices.ContainsFunc(receivers, receiver.MatchString) {
			return
		}
		if len(rm) > 0 && !receiversMatchLabels(receivers, rm, labels) {
			return
		}
		status := predictAlertStatus(ctx, statusFn, a)
		if (!active && status.State == alert.AlertStateActive) || (!silenced && len(status.SilencedBy) > 0) || (!inhibited && len(status.InhibitedBy) > 0) {
			return
		}
		if severity != "" && fold.String(string(a.Labels["severity"])) != severity {
			return
		}
		fp := a.ProviderSource().Fingerprint().String()
		if search != "" && !strings.Contains(fold.String(string(a.Labels["alertname"])), search) && !strings.Contains(fold.String(string(status.State)), search) && !strings.Contains(fold.String(string(a.Labels["severity"])), search) && !strings.Contains(fold.String(string(a.Annotations["summary"])), search) && !strings.Contains(fold.String(fp), search) {
			return
		}
		if !base.matchesWithFold(a, status, fp, now, fold) || !grid.matchesWithFold(a, status, fp, now, fold) {
			return
		}
		c := pageCandidate{a: a, status: status, receivers: receivers, fingerprint: fp}
		if wait != nil {
			c.projected = true
			c.controls = pageControls{now.UTC(), len(status.SilencedBy) > 0, len(status.InhibitedBy) > 0, wait.unknown, []persistenceAction{wait.pending}}
		}
		if len(filters) > 0 {
			if wait == nil {
				c.controls = api.pageControls(a, status, now)
			}
			if !c.controls.matches(filters) {
				return
			}
		}
		switch column {
		case "startsAt", "starts_at":
			c.instant = a.StartsAt.UTC().Truncate(time.Millisecond)
		case "ends_at":
			c.instant = a.EndsAt.UTC().Truncate(time.Millisecond)
		case "summary":
			c.key = fold.String(string(a.Annotations["summary"]))
		case "alert_status":
			c.key = fold.String(string(status.State))
		case "fingerprint":
			c.key = fold.String(fp)
		default:
			c.key = fold.String(string(a.Labels[model.LabelName(column)]))
		}
		total++
		if h.Len() < k {
			heap.Push(h, c)
		} else if h.better(c, h.rows[0]) {
			h.rows[0] = c
			heap.Fix(h, 0)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return ops.NewGetOscarAlertsPageInternalServerError().WithPayload(ctx.Err().Error())
		case item, ok := <-iter.Next():
			if !ok {
				if err = iter.Err(); err != nil {
					return ops.NewGetOscarAlertsPageInternalServerError().WithPayload(err.Error())
				}
				goto done
			}
			if scope != nil && (item.Data == nil || !scope.matches(item.Data.ProviderSource(), fold)) {
				continue
			}
			if projected != nil {
				source := item.Data.ProviderSource()
				if !source.EndsAt.IsZero() && source.EndsAt.Before(now) {
					continue
				}
				if wait, ok := projected[source.Fingerprint()]; ok {
					if !source.Labels.Equal(wait.a.Labels) {
						return ops.NewGetOscarAlertsPageInternalServerError().WithPayload("active snapshot unavailable")
					}
					// A refire can overlap the previous provider lease. Present
					// the newest occurrence, preferring the wait during handoff.
					if !source.StartsAt.After(wait.a.StartsAt) {
						continue
					}

				}
			}
			a := api.actionView(item.Data)
			if a == nil {
				continue
			}
			if projected != nil {
				delete(projected, item.Data.ProviderSource().Fingerprint())
			}
			consider(a, nil)
		}
	}
done:
	for _, wait := range projected {
		if ctx.Err() != nil {
			break
		}
		consider(wait.a, &wait)
	}
	if err = ctx.Err(); err != nil {
		return ops.NewGetOscarAlertsPageInternalServerError().WithPayload(err.Error())
	}
	start := (page - 1) * per
	records := models.GettableAlerts{}
	controls := map[string]models.OscarDeliveryControls{}
	sourceSeverityByFingerprint := map[string]string{}
	selected := []pageCandidate{}
	if start < len(h.rows) {
		sort.Slice(h.rows, func(i, j int) bool { return h.better(h.rows[i], h.rows[j]) })
		end := min(start+per, len(h.rows))
		selected = h.rows[start:end]
		var visible map[string]bool
		if scope != nil && (!scope.unrestricted || len(scope.deny) > 0) {
			visible = make(map[string]bool, len(selected))
			for _, c := range selected {
				if !c.projected {
					visible[c.fingerprint] = true
				}
			}
		}
		for _, c := range selected {
			record := AlertToOpenAPIAlert(c.a, c.status, c.receivers, nil)
			if visible != nil && len(c.status.InhibitedBy) > 0 {
				// An inhibitor outside the authorized page has no independently established scope.
				record.Status.InhibitedBy = []string{}
				for _, fp := range c.status.InhibitedBy {
					if visible[fp] {
						record.Status.InhibitedBy = append(record.Status.InhibitedBy, fp)
					}
				}
			}
			if len(filters) == 0 && !c.projected {
				c.controls = api.pageControls(c.a, c.status, now)
			}
			e := c.controls
			pending := make([]*models.OscarPendingAction, len(e.Pending))
			for i, a := range e.Pending {
				pending[i] = &models.OscarPendingAction{Action: &a.Action, AdmittedAt: new(a.AdmittedAt.Format(time.RFC3339Nano)), EligibleAt: new(a.EligibleAt.Format(time.RFC3339Nano)), Revision: &a.Revision, RuleIds: a.RuleIDs}
				if visible != nil {
					pending[i].RuleIds = []string{}
				} else if scope != nil && scope.qualification && c.projected {
					pending[i].Episode = a.Episode
				}
			}
			controls[c.fingerprint] = models.OscarDeliveryControls{ServerTime: new(e.ServerTime.Format(time.RFC3339Nano)), Silenced: &e.Silenced, Inhibited: &e.Inhibited, Unknown: &e.Unknown, Pending: pending}
			records = append(records, record)
			source := strings.ToLower(string(c.a.ProviderSource().Labels["severity"]))
			effective := strings.ToLower(string(c.a.Labels["severity"]))
			if firingRanks[source] > 0 && firingRanks[effective] > firingRanks[source] {
				sourceSeverityByFingerprint[c.fingerprint] = source
			}
		}
	}
	timingStart := time.Now()
	timingByFingerprint, timingStats := timingForPageWithStats(selected, route, timing, timingStart.UTC())
	api.mtx.RLock()
	timingGenerationChanged := api.timing != timing
	api.mtx.RUnlock()
	if timingGenerationChanged {
		for fingerprint, meta := range timingByFingerprint {
			state := timingLookupUnavailable
			meta.RepeatLookupState = &state
			meta.RepeatSchedules = []*models.OscarRepeatSchedule{}
			meta.MutedBy = nil
			timingByFingerprint[fingerprint] = meta
		}
	}
	if api.timingLookups != nil {
		api.timingLookups.Add(float64(timingStats.lookups))
		api.timingInspected.Add(float64(timingStats.inspected))
		api.timingCappedPaths.Add(float64(timingStats.cappedPaths))
		api.timingDuration.Observe(time.Since(timingStart).Seconds())
	}
	count := int64(total)
	pages := int64((total + per - 1) / per)
	version := int64(2)
	if projected != nil {
		version = 3
	}
	return ops.NewGetOscarAlertsPageOK().WithPayload(&models.OscarAlertPage{DeliveryControlsByFingerprint: controls, ContractVersion: &version, Records: records, TotalRecords: &count, TotalPages: &pages, TimingByFingerprint: timingByFingerprint, SourceSeverityByFingerprint: sourceSeverityByFingerprint})
}
