// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package v2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/model"
	"github.com/prometheus/common/promslog"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/alert"
	"github.com/prometheus/alertmanager/config"
	"github.com/prometheus/alertmanager/eventrecorder"
	"github.com/prometheus/alertmanager/provider/mem"
)

type refusalRow struct {
	current, reservation *persistenceEvent
}

// refusalOwner applies the refusal rules of the OSCAR owner (native_persistence.transition).
type refusalOwner struct {
	mu       sync.Mutex
	term     int64
	rows     map[string]*refusalRow
	requests int
	sent     map[string]int
	delay    time.Duration
	// before runs outside the lock and can answer in place of the owner. Status -1 drops the connection.
	before func(persistenceEvent) int
}

func sameEvent(a *persistenceEvent, b persistenceEvent) bool {
	if a == nil {
		return false
	}
	strip := func(e persistenceEvent) map[string]any {
		e.Operation, e.Term = "", 0
		data, _ := json.Marshal(e)
		var m map[string]any
		_ = json.Unmarshal(data, &m)
		return m
	}
	return reflect.DeepEqual(strip(*a), strip(b))
}

func (o *refusalOwner) apply(e persistenceEvent) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.requests++
	o.sent[e.Operation]++
	if e.Term != o.term {
		return http.StatusConflict
	}
	if e.Operation == "wake" {
		return http.StatusOK
	}
	if !managedUUID.MatchString(e.Incarnation) || e.Generation < 1 {
		return http.StatusUnprocessableEntity
	}
	row := o.rows[e.Incarnation]
	if row == nil {
		if e.Operation == "cancel" {
			return http.StatusOK
		}
		if e.Operation != "reserve" || e.Resolved {
			return http.StatusConflict
		}
		for _, other := range o.rows {
			held := other.current
			if held == nil {
				held = other.reservation
			}
			if held != nil && held.Fingerprint == e.Fingerprint && held.StartsAt.Equal(e.StartsAt) && held.EpisodeKey == e.EpisodeKey {
				return http.StatusConflict
			}
		}
		row = &refusalRow{}
	}
	if sameEvent(row.current, e) && e.Operation != "cancel" {
		return http.StatusOK
	}
	if row.current != nil && (row.current.Resolved || e.Generation <= row.current.Generation) {
		return http.StatusConflict
	}
	switch e.Operation {
	case "reserve", "cancel":
		if row.reservation != nil && !sameEvent(row.reservation, e) {
			return http.StatusConflict
		}
		row.reservation = nil
		if e.Operation == "reserve" {
			row.reservation = &e
		} else if row.current == nil {
			delete(o.rows, e.Incarnation)
			return http.StatusOK
		}
	default:
		if row.reservation == nil {
			return http.StatusConflict
		}
		reserved := *row.reservation
		reserved.Alert = e.Alert
		if !sameEvent(&reserved, e) {
			return http.StatusConflict
		}
		row.current, row.reservation = &e, nil
	}
	o.rows[e.Incarnation] = row
	return http.StatusOK
}

func (o *refusalOwner) reservations() (n int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, row := range o.rows {
		if row.reservation != nil {
			n++
		}
	}
	return n
}

func (o *refusalOwner) serve(r *http.Request) (*http.Response, error) {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	time.Sleep(o.delay)
	reply := func(status int, body any) (*http.Response, error) {
		data, err := json.Marshal(body)
		return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(data))}, err
	}
	var e persistenceEvent
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, err
	}
	if e.Operation == "recover" {
		o.mu.Lock()
		defer o.mu.Unlock()
		page := struct {
			Accepted              bool
			Term                  int64
			Records, Reservations []persistenceEvent
		}{Accepted: true, Term: o.term}
		for _, row := range o.rows {
			if row.current != nil && !row.current.Resolved {
				current := *row.current
				current.Term = o.term
				page.Records = append(page.Records, current)
			}
			if row.reservation != nil {
				page.Reservations = append(page.Reservations, *row.reservation)
			}
		}
		return reply(http.StatusOK, page)
	}
	if o.before != nil {
		if status := o.before(e); status < 0 {
			return nil, errors.New("connection closed")
		} else if status != 0 {
			return reply(status, map[string]string{"detail": "test"})
		}
	}
	status := o.apply(e)
	return reply(status, map[string]any{"accepted": status == http.StatusOK})
}

type refusalRig struct {
	*testing.T
	api   *API
	owner *refusalOwner
	log   *bytes.Buffer
}

func newRefusalRig(t *testing.T) *refusalRig {
	t.Helper()
	log := &bytes.Buffer{}
	logger := promslog.New(&promslog.Config{Writer: log})
	owner := &refusalOwner{term: 1, rows: map[string]*refusalRow{}, sent: map[string]int{}}
	client := managedTestClient(t, "http", "")
	client.http.Transport = ownerTransport(owner.serve)
	store, err := mem.NewAlerts(t.Context(), time.Hour, 0, nil, promslog.NewNopLogger(), eventrecorder.NopRecorder(), prometheus.NewRegistry(), nil)
	require.NoError(t, err)
	t.Cleanup(store.Close)
	p := newPersistence(t.TempDir())
	p.verified = false
	api := &API{alerts: store, logger: logger, persistence: p, managedOwner: &managedOwner{client: client}}
	p.current = store.Get
	p.send = api.sendPersistence
	return &refusalRig{t, api, owner, log}
}

func refusalAlert(name string) *alert.Alert {
	now := time.Now().UTC()
	return alert.New(model.Alert{Labels: model.LabelSet{"alertname": model.LabelValue(name)}, StartsAt: now.Add(-time.Hour), EndsAt: now.Add(time.Hour)}, now, false)
}

func refusalEvent(n int, name string, generation int64, resolved bool) persistenceEvent {
	a := refusalAlert(name)
	a.StartsAt = a.StartsAt.Truncate(time.Hour)
	if resolved {
		a.EndsAt = time.Now().UTC().Add(-time.Minute)
	}
	return persistenceEvent{
		Operation: "commit", ReceiptID: fmt.Sprintf("00000000-0000-4000-8000-%012d", n), Incarnation: fmt.Sprintf("10000000-0000-4000-8000-%012d", n),
		Source: "direct", Generation: generation, Fingerprint: a.Fingerprint().String(), StartsAt: a.StartsAt, Alert: a.Alert, Resolved: resolved,
		Persistence: persistenceDecision{AdmittedAt: a.StartsAt, Unknown: true, Pending: []persistenceAction{}},
	}
}

// refusedFile leaves the file of a repeated clear, which the owner has already closed.
func (r *refusalRig) refusedFile(n int) persistenceEvent {
	r.Helper()
	closed := refusalEvent(n, fmt.Sprintf("Refused%d", n), 7, true)
	r.owner.rows[closed.Incarnation] = &refusalRow{current: &closed}
	again := closed
	again.ReceiptID = fmt.Sprintf("20000000-0000-4000-8000-%012d", n)
	again.Generation = 8
	require.NoError(r, r.api.persistence.journal(again))
	return again
}

func (r *refusalRig) validFile(n int) persistenceEvent {
	r.Helper()
	e := refusalEvent(n, fmt.Sprintf("Valid%d", n), 1, false)
	require.NoError(r, r.api.persistence.journal(e))
	return e
}

func (r *refusalRig) sync() error { return r.api.syncPersistence(r.Context(), 1, r.owner.term) }

func (r *refusalRig) open() bool {
	r.api.persistence.mu.RLock()
	defer r.api.persistence.mu.RUnlock()
	return r.api.persistence.term > 0
}

func (r *refusalRig) aside(e persistenceEvent) string {
	return filepath.Join(r.api.persistence.dir, "refused", e.ReceiptID+".json")
}

func (r *refusalRig) active() []string {
	r.Helper()
	files, err := filepath.Glob(filepath.Join(r.api.persistence.dir, "persistence-*.json"))
	require.NoError(r, err)
	return files
}

func (r *refusalRig) idle() bool {
	return !r.api.persistence.debt.Load() && r.api.persistence.scan == nil
}

// post runs one admission the way the provider does.
func (r *refusalRig) post(a *alert.Alert) error {
	receipt, err := r.api.persistence.begin(r.Context(), a)
	if err != nil {
		return err
	}
	if receipt.Accept != nil {
		if err := receipt.Accept(a); err != nil {
			return err
		}
	}
	return receipt.Complete(a)
}

func (r *refusalRig) settle(limit int) (passes int) {
	r.Helper()
	for passes = 1; passes <= limit; passes++ {
		_ = r.sync()
		if r.open() && r.idle() {
			return passes
		}
	}
	r.Fatalf("recovery not idle after %d passes, files %d", limit, len(r.active()))
	return 0
}

func TestPersistenceRefusedFileSetAsideAC1AC2AC4(t *testing.T) {
	t.Parallel()
	for name, prepare := range map[string]func(*refusalRig) persistenceEvent{
		"repeated clear": func(r *refusalRig) persistenceEvent { return r.refusedFile(1) },
		"second incarnation": func(r *refusalRig) persistenceEvent {
			first := refusalEvent(1, "Twice", 3, false)
			r.owner.rows[first.Incarnation] = &refusalRow{current: &first}
			second := refusalEvent(2, "Twice", 1, false)
			require.NoError(r, r.api.persistence.journal(second))
			return second
		},
		"invalid event": func(r *refusalRig) persistenceEvent {
			e := refusalEvent(1, "Invalid", 1, false)
			e.Incarnation = "not-a-uuid"
			require.NoError(r, r.api.persistence.journal(e))
			return e
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRefusalRig(t)
			refused := prepare(r)
			valid := r.validFile(9)
			before, err := os.ReadFile(r.api.persistence.receiptPath(refused))
			require.NoError(t, err)
			require.NoError(t, r.sync())
			require.True(t, r.open(), "one refused file must not keep admission closed")
			r.settle(3)
			require.Empty(t, r.active())
			after, err := os.ReadFile(r.aside(refused))
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.NotNil(t, r.owner.rows[valid.Incarnation].current)
			require.Zero(t, r.owner.reservations())
			line := ""
			for l := range strings.SplitSeq(r.log.String(), "\n") {
				if strings.Contains(l, "set aside") {
					line = l
				}
			}
			require.Contains(t, line, refused.ReceiptID)
			require.Contains(t, line, "HTTP 4")

			require.NoError(t, r.post(refusalAlert("New")))
			later := alert.New(refused.Alert, time.Now(), false)
			later.StartsAt, later.EndsAt = time.Now().UTC(), time.Now().UTC().Add(time.Hour)
			if name != "second incarnation" {
				require.NoError(t, r.post(later))
			}
			require.Empty(t, r.active())

			// The owner holds nothing that needs the file, so the next start recovers.
			next := newPersistence(r.api.persistence.dir)
			next.send, next.current = r.api.sendPersistence, r.api.alerts.Get
			r.api.persistence = next
			r.owner.term++
			require.NoError(t, r.sync())
			require.True(t, r.open())
			require.FileExists(t, r.aside(refused))
		})
	}
}

func TestPersistenceRunningRefusalClearsRecordAC2(t *testing.T) {
	t.Parallel()
	r := newRefusalRig(t)
	require.NoError(t, r.sync())
	p := r.api.persistence
	p.verified = false
	a := refusalAlert("CPU")
	require.NoError(t, r.post(a))
	a.EndsAt = time.Now().UTC()
	require.NoError(t, r.post(a))
	require.Error(t, r.post(a), "the owner refuses a repeated clear")
	for range 3 {
		require.NoError(t, r.sync())
		require.True(t, r.open(), "a running process keeps admission open")
	}
	require.Empty(t, r.active())
	p.verified = false
	a.StartsAt, a.EndsAt = time.Now().UTC(), time.Now().UTC().Add(time.Hour)
	require.NoError(t, r.post(a), "the same alert fires again later")
}

func TestPersistenceDependentFilesAC1(t *testing.T) {
	t.Parallel()
	for _, interrupt := range []string{"", "owner error between"} {
		t.Run(interrupt, func(t *testing.T) {
			t.Parallel()
			r := newRefusalRig(t)
			first := refusalEvent(1, "CPU", 1, false)
			first.Operation = "cancel"
			second := refusalEvent(2, "CPU", 2, false)
			second.Incarnation = first.Incarnation
			require.NoError(t, r.api.persistence.journal(second))
			r.owner.rows[first.Incarnation] = &refusalRow{reservation: &first}
			require.NoError(t, r.api.persistence.journal(first))
			held := true
			failures := 0
			r.owner.before = func(e persistenceEvent) int {
				if e.ReceiptID != first.ReceiptID || !held {
					return 0
				}
				// The dependency is not replayed yet, however the directory is ordered.
				if interrupt != "" && failures < 3 {
					failures++
					return http.StatusServiceUnavailable
				}
				held = false
				return 0
			}
			for range 8 {
				_ = r.sync()
			}
			require.NoDirExists(t, filepath.Join(r.api.persistence.dir, "refused"))
			require.NotNil(t, r.owner.rows[first.Incarnation].current, "the later state is accepted")
			require.Equal(t, second.ReceiptID, r.owner.rows[first.Incarnation].current.ReceiptID)
			require.True(t, r.open() && r.idle())
		})
	}
}

func TestPersistenceChangedEndIsAcceptedAC1(t *testing.T) {
	t.Parallel()
	r := newRefusalRig(t)
	reserved := refusalEvent(1, "CPU", 1, false)
	r.owner.rows[reserved.Incarnation] = &refusalRow{reservation: &reserved}
	stored := reserved
	stored.Alert.EndsAt = stored.Alert.EndsAt.Add(time.Minute)
	require.NoError(t, r.api.persistence.journal(stored))
	require.NoError(t, r.sync())
	require.NotNil(t, r.owner.rows[reserved.Incarnation].current)
	require.Empty(t, r.active())
	require.NoFileExists(t, r.aside(stored))
}

func TestPersistencePagesKeepWorkAC1(t *testing.T) {
	t.Parallel()
	for _, names := range []int{100, 101} {
		t.Run(fmt.Sprint(names), func(t *testing.T) {
			t.Parallel()
			r := newRefusalRig(t)
			var refused persistenceEvent
			// Refuse whichever file the first page reads first.
			r.owner.before = func(e persistenceEvent) int {
				if refused.ReceiptID == "" {
					refused = e
				}
				if e.ReceiptID == refused.ReceiptID {
					return http.StatusConflict
				}
				return 0
			}
			for i := range names {
				r.validFile(i)
			}
			require.ErrorIs(t, r.sync(), errReplayPending)
			require.False(t, r.open())
			require.NoError(t, r.sync())
			require.True(t, r.open())
			require.Len(t, r.active(), 1)
			r.settle(3)
			require.Empty(t, r.active())
			require.FileExists(t, r.aside(refused))
		})
	}
}

func TestPersistenceArrivalsDuringRecoveryAC2(t *testing.T) {
	t.Parallel()
	r := newRefusalRig(t)
	for i := range 150 {
		r.refusedFile(i)
	}
	// A new enrolled alert arrives in every pass, while its admission is closed or open.
	posted, inPass := 0, false
	r.owner.before = func(e persistenceEvent) int {
		if !inPass && strings.HasPrefix(e.ReceiptID, "20000000") {
			inPass = true
			posted++
			r.api.persistence.verified = false
			err := r.post(refusalAlert(fmt.Sprintf("Arrival%d", posted)))
			require.Equal(t, r.open(), err == nil, "open admission accepts, closed admission refuses: %v", err)
		}
		return 0
	}
	require.ErrorIs(t, r.sync(), errReplayPending)
	require.False(t, r.open())
	for pass := 2; pass <= 6; pass++ {
		inPass = false
		_ = r.sync()
		require.True(t, r.open(), "pass %d", pass)
	}
	r.settle(3)
	require.Empty(t, r.active())
	require.Equal(t, 4, min(posted, 4))
	aside, err := os.ReadDir(filepath.Join(r.api.persistence.dir, "refused"))
	require.NoError(t, err)
	require.Len(t, aside, 150)
}

func TestPersistenceBusyFileKeepsAdmissionAC2(t *testing.T) {
	t.Parallel()
	r := newRefusalRig(t)
	refused := r.refusedFile(1)
	p := r.api.persistence
	require.NoError(t, r.sync())
	require.True(t, r.open())
	p.mu.Lock()
	p.inflight[refused.Fingerprint] = true
	p.mu.Unlock()
	for i := range 3 {
		require.NoError(t, r.sync())
		require.True(t, r.open(), "a busy file is not a lost owner")
		require.NoError(t, r.post(refusalAlert(fmt.Sprintf("Other%d", i))))
		require.Len(t, r.active(), 1)
	}
	p.mu.Lock()
	delete(p.inflight, refused.Fingerprint)
	p.mu.Unlock()
	r.settle(4)
	require.FileExists(t, r.aside(refused))
}

func TestPersistenceUnavailableOwnerKeepsFilesAC3(t *testing.T) {
	t.Parallel()
	for name, status := range map[string]int{"error": http.StatusServiceUnavailable, "closed": -1, "lost term": http.StatusConflict} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRefusalRig(t)
			r.refusedFile(1)
			r.validFile(2)
			require.NoError(t, r.sync())
			require.True(t, r.open())
			r.validFile(3)
			r.owner.before = func(persistenceEvent) int { return status }
			for range 4 {
				require.Error(t, r.sync())
				require.False(t, r.open())
				require.Len(t, r.active(), 2)
			}
			require.NoDirExists(t, filepath.Join(r.api.persistence.dir, "refused"))
			r.owner.before = nil
			r.settle(4)
			require.Empty(t, r.active())
		})
	}
}

// The owner answers 503 for one event while its History cannot take it, and settles the others.
func TestPersistenceUnsettledFileKeepsAdmissionAC2AC3(t *testing.T) {
	t.Parallel()
	for operation, status := range map[string]int{"reserve": http.StatusServiceUnavailable, "commit": http.StatusInternalServerError} {
		t.Run(operation, func(t *testing.T) {
			t.Parallel()
			r := newRefusalRig(t)
			r.start()
			stuck, valid, refused := r.validFile(1), r.validFile(2), r.refusedFile(3)
			r.api.persistence.debt.Store(true)
			r.owner.before = func(e persistenceEvent) int {
				if e.ReceiptID == stuck.ReceiptID && e.Operation == operation {
					return status
				}
				return 0
			}
			for range 6 {
				require.NoError(t, r.sync())
				require.True(t, r.open())
			}
			require.Equal(t, []string{r.api.persistence.receiptPath(stuck)}, r.active())
			require.NoFileExists(t, r.aside(stuck))
			require.FileExists(t, r.aside(refused))
			require.NotNil(t, r.owner.rows[valid.Incarnation].current)
			require.Contains(t, r.log.String(), stuck.ReceiptID)
			require.NoError(t, r.put(refusalAlert("New")))
			clear := alert.New(stuck.Alert, time.Now(), false)
			clear.EndsAt = time.Now().Add(-time.Second)
			require.Error(t, r.put(clear), "replay would undo a clear that is accepted before its firing")
			r.owner.before = nil
			r.settle(4)
			require.Empty(t, r.active())
			require.False(t, r.owner.rows[stuck.Incarnation].current.Resolved)
			require.NoError(t, r.put(clear))
			require.True(t, r.owner.rows[stuck.Incarnation].current.Resolved)
		})
	}
}

// Before the first scan ends, native cannot tell a clear of an earlier firing from an unknown one.
func TestPersistenceClearWaitsForRecoveryAC4(t *testing.T) {
	t.Parallel()
	r := newRefusalRig(t)
	r.start()
	require.NoError(t, r.sync())
	firing := refusalAlert("CPU")
	require.NoError(t, r.put(firing))
	e := r.api.persistence.records[identity(firing)]
	clear, unknown := *firing, *refusalAlert("Unknown")
	clear.EndsAt = time.Now().Add(-time.Second)
	unknown.EndsAt = clear.EndsAt

	r.start()
	require.Error(t, r.put(&clear))
	// The overlay can list an earlier occurrence, or a miss with this start that enrolled occurrences have replaced.
	for _, start := range []time.Time{e.StartsAt.Add(-2 * time.Hour), e.StartsAt} {
		r.start()
		p := r.api.persistence
		data, err := json.Marshal(persistenceOverlay{Set: *p.active, Misses: map[string]persistenceMiss{
			e.Fingerprint: {Fingerprint: e.Fingerprint, StartsAt: start, EndsAt: start.Add(time.Hour), Generation: 1},
		}})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(p.dir, "oscar-persistence.json"), data, 0o600))
		require.NoError(t, p.load())
		require.Contains(t, p.records, e.Fingerprint)
		require.Error(t, r.put(&clear), "a stored miss does not prove that the alert is not enrolled")
	}
	require.NoError(t, r.sync())
	require.NoError(t, r.put(&clear))
	require.True(t, r.owner.rows[e.Incarnation].current.Resolved)
	require.NoError(t, r.put(&unknown))

	r.start()
	require.NoError(t, r.api.syncPersistence(t.Context(), -1, 0))
	require.Error(t, r.put(&unknown), "the owner did not answer")
	require.NoError(t, r.api.syncPersistence(t.Context(), 0, 0))
	require.NoError(t, r.put(&unknown), "the owner has no persistence")
}

func TestPersistenceQueuedStateSurvivesRefusalAC4(t *testing.T) {
	t.Parallel()
	r := newRefusalRig(t)
	require.NoError(t, r.sync())
	p := r.api.persistence
	a := refusalAlert("CPU")
	p.verified = false
	r.owner.before = func(persistenceEvent) int { return http.StatusServiceUnavailable }
	require.Error(t, r.post(a))
	first := p.records[identity(a)]
	a.EndsAt = a.EndsAt.Add(time.Minute)
	require.Error(t, r.post(a))
	queued := p.records[identity(a)]
	require.NotEqual(t, first.ReceiptID, queued.ReceiptID)
	before, err := os.ReadFile(p.receiptPath(first))
	require.NoError(t, err)
	// The owner refuses the original for ever and cannot be reached for the queued state yet.
	r.owner.before = func(e persistenceEvent) int {
		switch {
		case e.ReceiptID == first.ReceiptID:
			return http.StatusConflict
		case e.Operation == "wake":
			return 0
		}
		return http.StatusServiceUnavailable
	}
	for range 4 {
		_ = r.sync()
	}
	require.FileExists(t, r.aside(first))
	require.FileExists(t, p.receiptPath(queued))
	a.EndsAt = a.EndsAt.Add(time.Minute)
	require.Error(t, r.post(a))
	latest := p.records[identity(a)]
	require.NoFileExists(t, p.receiptPath(first), "a refresh must not write the refused file again")
	after, err := os.ReadFile(r.aside(first))
	require.NoError(t, err)
	require.Equal(t, before, after)
	r.owner.before = nil
	r.settle(6)
	require.Equal(t, latest.ReceiptID, r.owner.rows[latest.Incarnation].current.ReceiptID)
	require.Empty(t, r.active())
	require.Zero(t, r.owner.reservations())
}

func TestPersistenceSetAsideFilesAreNotScannedAC2(t *testing.T) {
	t.Parallel()
	r := newRefusalRig(t)
	dir := filepath.Join(r.api.persistence.dir, "refused")
	require.NoError(t, os.Mkdir(dir, 0o700))
	for i := range 150 {
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.json", i)), []byte("{}"), 0o600))
	}
	require.NoError(t, r.sync())
	require.True(t, r.open() && r.idle())
}

// start runs a new process on the same directory and owner, with the real provider hooks.
func (r *refusalRig) start() {
	r.Helper()
	store, err := mem.NewAlerts(r.Context(), time.Hour, 0, nil, promslog.NewNopLogger(), eventrecorder.NopRecorder(), prometheus.NewRegistry(), nil)
	require.NoError(r, err)
	r.Cleanup(store.Close)
	store.EnableManaged()
	p := newPersistence(r.api.persistence.dir)
	p.active = &config.PersistenceSet{Revision: 1, Rules: []config.PersistenceRule{{
		ID: "00000000-0000-4000-8000-000000000001", Name: "CPU", DurationSeconds: 1, Actions: []string{"email"},
		Matchers: []config.ManagedInhibitionMatcher{{Label: "alertname", Operator: "=", Value: "CPU"}},
	}}}
	require.NoError(r, p.active.Compile())
	p.verified = true
	p.current, p.send = store.Get, r.api.sendPersistence
	p.restrictions = func(context.Context, *alert.Alert) (bool, bool, error) { return false, false, nil }
	store.SetPersistence(p.admit, func(*alert.Alert) {})
	r.api.alerts, r.api.persistence = store, p
	r.owner.term++
}

func (r *refusalRig) put(a *alert.Alert) error { return r.api.alerts.Put(r.Context(), a) }

func TestPersistenceRestartHoldsQueuedClearAC4(t *testing.T) {
	t.Parallel()
	r := newRefusalRig(t)
	r.start()
	require.NoError(t, r.sync())
	r.owner.before = func(persistenceEvent) int { return http.StatusServiceUnavailable }
	firing := refusalAlert("CPU")
	require.Error(t, r.put(firing))
	clear := *firing
	clear.EndsAt = time.Now().UTC()
	require.Error(t, r.put(&clear))
	require.Len(t, r.active(), 1, "the clear waits in the file of the firing")

	r.owner.before = nil
	r.start()
	require.NoError(t, r.sync())
	require.True(t, r.open())
	require.Len(t, r.active(), 1, "the clear is not sent yet")
	stored, err := r.api.alerts.Get(firing.Fingerprint())
	require.NoError(t, err)
	require.False(t, stored.PersistenceReady(), "a firing with a waiting clear is not sent")
	var row *refusalRow
	for _, row = range r.owner.rows {
	}
	e := row.current
	_, err = r.api.checkPersistence(t.Context(), persistenceCheck{
		Source: e.Source, Incarnation: e.Incarnation, Fingerprint: e.Fingerprint, StartsAt: e.StartsAt,
		Term: r.owner.term, Generation: e.Generation, Revision: e.Persistence.Revision, Digest: e.Persistence.Digest,
	})
	require.Error(t, err, "no action is released")
	require.Error(t, r.put(firing), "a repeated firing does not overtake the clear")
	require.NoError(t, r.put(refusalAlert("Unrelated")))

	r.settle(3)
	require.True(t, row.current.Resolved)
	require.Empty(t, r.active())
	require.NoDirExists(t, filepath.Join(r.api.persistence.dir, "refused"))
}

func TestPersistenceShortOwnerFailureReopensAtOnceAC2(t *testing.T) {
	t.Parallel()
	r := newRefusalRig(t)
	r.start()
	require.NoError(t, r.sync())
	r.owner.before = func(persistenceEvent) int { return -1 }
	enrolled := func(instance int) *alert.Alert {
		a := refusalAlert("CPU").Alert
		a.Labels["instance"] = model.LabelValue(strconv.Itoa(instance))
		return alert.New(a, time.Now(), false)
	}
	for i := range 250 {
		require.Error(t, r.put(enrolled(i)))
	}
	require.ErrorIs(t, r.api.syncPersistence(t.Context(), -1, 0), errUnverified)
	require.False(t, r.open())
	r.owner.before = nil
	_ = r.sync()
	require.NotEmpty(t, r.active(), "the scan is not complete")
	require.True(t, r.open())
	require.NoError(t, r.put(enrolled(250)))

	// Another process took the term: closed again, and no file is lost.
	left := len(r.active())
	r.owner.term++
	require.ErrorIs(t, r.sync(), errUnverified)
	require.False(t, r.open())
	require.Len(t, r.active(), left)
}

func TestPersistenceRepeatFasterThanScanSettlesAC2(t *testing.T) {
	t.Parallel()
	for name, restart := range map[string]bool{"restart": true, "owner outage": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRefusalRig(t)
			r.start()
			if !restart {
				require.NoError(t, r.sync())
			}
			r.owner.before = func(persistenceEvent) int { return -1 }
			firing := refusalAlert("CPU")
			require.Error(t, r.put(firing))
			repeat := func() error {
				firing.EndsAt = firing.EndsAt.Add(time.Minute)
				again := *firing
				return r.put(&again)
			}
			require.Error(t, repeat())
			require.Error(t, r.sync())
			r.owner.before = nil
			// The sender repeats once in every scan.
			require.Eventually(t, func() bool { _ = r.sync(); return r.open() && repeat() == nil }, 5*time.Second, time.Millisecond)
			require.LessOrEqual(t, r.api.persistence.scans, 4)
			r.settle(3)
			require.Empty(t, r.active())
			stored, err := r.api.alerts.Get(firing.Fingerprint())
			require.NoError(t, err)
			require.True(t, stored.PersistenceReady(), "its actions are not held any longer")
		})
	}
}

func TestPersistenceUnrelatedBusyFileAC1(t *testing.T) {
	t.Parallel()
	r := newRefusalRig(t)
	refused, busy := r.refusedFile(1), r.validFile(2)
	r.api.persistence.inflight[busy.Fingerprint] = true
	for range 3 {
		require.NoError(t, r.sync())
		require.True(t, r.open())
	}
	require.FileExists(t, r.aside(refused))
	require.Equal(t, []string{r.api.persistence.receiptPath(busy)}, r.active())
}

func TestPersistenceRefusalRequestsAC1(t *testing.T) {
	t.Parallel()
	r := newRefusalRig(t)
	for i := range 99 {
		r.refusedFile(i)
	}
	require.NoError(t, r.sync())
	require.Equal(t, map[string]int{"reserve": 99, "commit": 99, "cancel": 99, "wake": 1}, r.owner.sent)
	require.NoError(t, r.sync())
	require.Equal(t, map[string]int{"reserve": 198, "commit": 198, "cancel": 198, "wake": 100}, r.owner.sent)
	require.Empty(t, r.active())
}

// The owner takes over between the refusals and the end of the pass.
func TestPersistenceLostTermAfterRefusalAC3(t *testing.T) {
	t.Parallel()
	r := newRefusalRig(t)
	r.refusedFile(1)
	r.owner.before = func(e persistenceEvent) int {
		if e.Operation == "wake" {
			return http.StatusConflict
		}
		return 0
	}
	for range 3 {
		require.Error(t, r.sync())
		require.False(t, r.open())
	}
	require.Len(t, r.active(), 1)
}

func TestPersistenceReservationOfSetAsideFileAC2(t *testing.T) {
	t.Parallel()
	r := newRefusalRig(t)
	reserved := refusalEvent(1, "CPU", 1, false)
	r.owner.rows[reserved.Incarnation] = &refusalRow{reservation: &reserved}
	// The owner accepts neither this commit nor its cancel, and keeps the reservation.
	stored := reserved
	stored.Silenced = true
	require.NoError(t, r.api.persistence.journal(stored))
	r.settle(3)
	require.FileExists(t, r.aside(stored))
	require.Equal(t, 1, r.owner.reservations())
	r.start()
	require.NoError(t, r.sync())
	require.True(t, r.open())
	require.Zero(t, r.owner.reservations())
	require.FileExists(t, r.aside(stored))
}

func TestPersistenceRefusedAnswerKeepsConnection(t *testing.T) {
	t.Parallel()
	peers, short := map[string]bool{}, false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		peers[req.RemoteAddr] = true
		if short {
			w.Header().Set("Content-Length", "100")
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"detail":"native_persistence_conflict"}`))
	}))
	defer server.Close()
	client := managedTestClient(t, "http", "")
	managedTestDial(t, client, server)
	for range 5 {
		require.ErrorIs(t, client.call(t.Context(), "persistence", map[string]any{}, nil), errRefused)
	}
	require.Len(t, peers, 1)
	short = true
	err := client.call(t.Context(), "persistence", map[string]any{}, nil)
	require.Error(t, err)
	require.NotErrorIs(t, err, errRefused, "an answer that was cut off is not a refusal")
}

// Many other files keep the scan going after the state that this alert waits for was delivered (OSC-1684).
func TestPersistenceDeliveredStateEndsTheHoldAC2(t *testing.T) {
	t.Parallel()
	for name, expires := range map[string]bool{"repeat": false, "expiry": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRefusalRig(t)
			r.start()
			require.NoError(t, r.sync())
			r.owner.before = func(persistenceEvent) int { return http.StatusServiceUnavailable }
			firing := refusalAlert("CPU")
			require.Error(t, r.put(firing))
			repeated := *firing
			repeated.EndsAt = repeated.EndsAt.Add(time.Minute)
			require.Error(t, r.put(&repeated))
			r.owner.before = nil
			r.start()
			require.NoError(t, r.sync())
			require.True(t, r.open())
			p := r.api.persistence
			files := r.active()
			require.Len(t, files, 1, "the repeat waits in a file of its own")
			stored, err := r.api.alerts.Get(firing.Fingerprint())
			require.NoError(t, err)
			if expires {
				r.api.persistenceExpired(stored)
				require.Empty(t, p.expiry, "the expiry waits as well")
			}
			require.Error(t, r.put(&repeated), "the state in the file is not delivered yet")
			require.False(t, stored.PersistenceReady())

			// One file of the running scan. The scan itself does not end.
			scans := p.scans
			require.NoError(t, r.api.replayJournal(t.Context(), r.owner.term, files[0]))
			require.Equal(t, scans, p.scans)
			stored, err = r.api.alerts.Get(firing.Fingerprint())
			require.NoError(t, err)
			require.True(t, stored.PersistenceReady(), "its actions are not held any longer")
			if expires {
				require.Len(t, p.expiry, 1)
				require.NoError(t, r.sync())
				require.Len(t, p.expiry, 1, "the expiry is repeated once")
				return
			}
			again := repeated
			again.EndsAt = again.EndsAt.Add(time.Minute)
			require.NoError(t, r.put(&again))
		})
	}
}

// The first scan reads both files of an alert. It can still find a third one, so the hold stays.
func TestPersistenceFirstScanKeepsTheHoldAC4(t *testing.T) {
	t.Parallel()
	r := newRefusalRig(t)
	r.start()
	require.NoError(t, r.sync())
	r.owner.before = func(persistenceEvent) int { return http.StatusServiceUnavailable }
	firing := refusalAlert("CPU")
	require.Error(t, r.put(firing))
	repeated := *firing
	repeated.EndsAt = repeated.EndsAt.Add(time.Minute)
	require.Error(t, r.put(&repeated))
	r.owner.before = nil
	r.start()
	p := r.api.persistence
	for range 2 {
		files := r.active()
		require.Len(t, files, 1)
		require.NoError(t, r.api.replayJournal(t.Context(), r.owner.term, files[0]))
	}
	require.Empty(t, r.active())
	require.True(t, p.held(identity(firing), p.records[identity(firing)]))
	require.NoError(t, r.sync())
	require.False(t, p.held(identity(firing), p.records[identity(firing)]))
}

// The owner refuses the waiting files in the first scan, as it does while another receipt holds the reservation.
func TestPersistenceRestartHoldsRefusedStateAC4(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"clear", "refresh with queued clear", "refused for good"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRefusalRig(t)
			r.start()
			require.NoError(t, r.sync())
			firing := refusalAlert("CPU")
			require.NoError(t, r.put(firing))
			e := r.api.persistence.records[identity(firing)]
			row := r.owner.rows[e.Incarnation]
			require.NotNil(t, row.current)
			next := func(old persistenceEvent, n int, resolved bool) persistenceEvent {
				old.Generation++
				old.ReceiptID = fmt.Sprintf("20000000-0000-4000-8000-%012d", n)
				if resolved {
					old.Resolved, old.Alert.EndsAt = true, time.Now().UTC()
				}
				return old
			}
			waiting := next(e, 1, name != "refresh with queued clear")
			if name == "refresh with queued clear" {
				clear := next(waiting, 2, true)
				clear.original = &waiting
				require.NoError(t, r.api.persistence.journal(clear))
			} else {
				require.NoError(t, r.api.persistence.journal(waiting))
			}
			blocked := true
			r.owner.before = func(sent persistenceEvent) int {
				if blocked && sent.ReceiptID == waiting.ReceiptID {
					return http.StatusConflict
				}
				return 0
			}
			r.start()
			require.NoError(t, r.sync())
			require.True(t, r.open())
			require.NoError(t, r.put(refusalAlert("Unrelated")))
			stored, err := r.api.alerts.Get(firing.Fingerprint())
			require.NoError(t, err)
			require.False(t, stored.PersistenceReady())
			check := func() error {
				_, err := r.api.checkPersistence(t.Context(), persistenceCheck{
					Source: e.Source, Incarnation: e.Incarnation, Fingerprint: e.Fingerprint, StartsAt: e.StartsAt,
					Term: r.owner.term, Generation: e.Generation, Revision: e.Persistence.Revision, Digest: e.Persistence.Digest,
				})
				return err
			}
			require.Error(t, check())
			require.Error(t, r.put(firing), "a repeated firing does not overtake the waiting state")
			r.api.persistenceExpired(stored)
			require.Empty(t, r.api.persistence.expiry, "the expiry waits as well")

			if name == "refused for good" {
				r.settle(3)
				require.FileExists(t, r.aside(waiting))
				require.True(t, stored.PersistenceReady(), "the state that the owner holds is in force again")
				require.NoError(t, check())
				require.NoError(t, r.put(firing))
				require.Len(t, r.api.persistence.expiry, 1)
				return
			}
			blocked = false
			r.settle(4)
			require.True(t, row.current.Resolved)
			require.Empty(t, r.active())
			require.NoDirExists(t, filepath.Join(r.api.persistence.dir, "refused"))
		})
	}
}

// The provider already holds another state of the alert when the owner accepts a file of it.
func TestPersistenceAcceptedFileMeetsNewerAlertAC2(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	at := func(minutes int) time.Time { return now.Add(time.Duration(minutes) * time.Minute) }
	for _, c := range []struct {
		name                     string
		resolved                 bool
		start, end               int // The file.
		storedStart, storedEnd   int // The provider.
		expectedStart, expectEnd int
	}{
		{"clear after the lease has run out", true, -60, -30, -60, -10, -60, -10},
		{"clear while the alert is held firing", true, -60, -30, -60, 60, -60, -30},
		{"firing with an older lease", false, -60, 10, -60, 60, -60, 60},
		{"clear of an earlier occurrence", true, -60, -30, -20, 60, -20, 60},
		{"firing of an earlier occurrence", false, -60, 10, -20, 60, -20, 60},
		{"firing of an earlier occurrence that has ended", false, -60, -30, -20, 60, -20, 60},
		{"firing that overlaps an earlier occurrence", false, -20, 60, -60, -10, -20, 60},
		{"firing while an earlier occurrence fires", false, -20, 30, -60, 60, -20, 30},
		{"clear while an earlier occurrence fires", true, -20, -5, -60, 60, -20, -5},
		{"firing after an earlier occurrence", false, -20, 60, -60, -30, -20, 60},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := newRefusalRig(t)
			r.start()
			e := refusalEvent(1, "CPU", 1, false)
			e.StartsAt = at(c.start)
			e.Alert.StartsAt, e.Alert.EndsAt = e.StartsAt, at(c.end)
			e.Persistence.Unknown = false
			if c.resolved {
				firing := e
				firing.Alert.EndsAt = at(60)
				r.owner.rows[e.Incarnation] = &refusalRow{current: &firing}
				e.Generation, e.Resolved, e.ReceiptID = 2, true, "20000000-0000-4000-8000-000000000001"
			}
			stored := refusalAlert("CPU")
			stored.StartsAt, stored.EndsAt = at(c.storedStart), at(c.storedEnd)
			require.NoError(t, r.api.alerts.Put(context.WithValue(t.Context(), persistenceRestore{}, e), stored))
			require.NoError(t, r.api.persistence.journal(e))
			refused := r.refusedFile(2)
			// The owner page is known already, only the files are left.
			r.api.persistence.ownerRestored, r.api.persistence.claimed = true, r.owner.term
			r.api.persistence.debt.Store(true)

			require.NoError(t, r.sync())
			require.True(t, r.open(), "one accepted file must not keep admission closed")
			require.NoError(t, r.put(refusalAlert("Unrelated")))
			r.settle(3)
			require.Empty(t, r.active())
			require.FileExists(t, r.aside(refused))
			current, err := r.api.alerts.Get(stored.Fingerprint())
			require.NoError(t, err)
			require.Equal(t, at(c.expectedStart), current.StartsAt)
			require.Equal(t, at(c.expectEnd), current.EndsAt)
			require.Equal(t, e.ReceiptID, r.owner.rows[e.Incarnation].current.ReceiptID)
			if !c.resolved && c.expectedStart == c.start {
				require.True(t, current.PersistenceReady())
				result, err := r.api.checkPersistence(t.Context(), persistenceCheck{
					Source: e.Source, Incarnation: e.Incarnation, Fingerprint: e.Fingerprint, StartsAt: e.StartsAt,
					Term: r.owner.term, Generation: e.Generation, Revision: e.Persistence.Revision, Digest: e.Persistence.Digest,
				})
				require.NoError(t, err)
				require.False(t, result.Resolved)
			}
		})
	}
}

// Both occurrences are open at the owner. The order of its page does not decide which one counts.
func TestPersistenceOwnerPageKeepsLaterOccurrenceAC2(t *testing.T) {
	t.Parallel()
	for _, laterFirst := range []bool{true, false} {
		r := newRefusalRig(t)
		r.start()
		earlier, later := refusalEvent(1, "CPU", 1, false), refusalEvent(2, "CPU", 1, false)
		later.StartsAt = later.StartsAt.Add(20 * time.Minute)
		later.Alert.StartsAt = later.StartsAt
		page := []persistenceEvent{earlier, later}
		if laterFirst {
			page = []persistenceEvent{later, earlier}
		}
		for _, e := range page {
			require.NoError(t, r.api.restorePersistence(t.Context(), e))
		}
		current, err := r.api.alerts.Get(later.Alert.Fingerprint())
		require.NoError(t, err)
		require.Equal(t, later.StartsAt, current.StartsAt)
		require.Equal(t, later.Incarnation, r.api.persistence.records[later.Fingerprint].Incarnation)
	}
}

// A post of the same alert is in flight when the first scan reaches its waiting clear, and fails.
func TestPersistenceBusyFileHoldsRestoredAlertAC4(t *testing.T) {
	t.Parallel()
	r := newRefusalRig(t)
	r.start()
	require.NoError(t, r.sync())
	firing := refusalAlert("CPU")
	require.NoError(t, r.put(firing))
	clear := r.api.persistence.records[identity(firing)]
	row := r.owner.rows[clear.Incarnation]
	clear.Generation++
	clear.ReceiptID = "20000000-0000-4000-8000-000000000001"
	clear.Resolved, clear.Alert.EndsAt = true, time.Now().UTC()
	require.NoError(t, r.api.persistence.journal(clear))
	r.start()
	p := r.api.persistence
	busy := func(on bool) {
		p.mu.Lock()
		p.inflight[identity(firing)] = on
		p.mu.Unlock()
	}
	// The post begins after the owner page has restored the firing.
	restored := p.current
	p.current = func(fp model.Fingerprint) (*alert.Alert, error) {
		a, err := restored(fp)
		if err == nil && !p.ownerRestored {
			busy(true)
		}
		return a, err
	}
	for range 2 {
		require.NoError(t, r.sync())
		require.True(t, r.open())
		busy(false)
		stored, err := r.api.alerts.Get(firing.Fingerprint())
		require.NoError(t, err)
		require.False(t, stored.PersistenceReady())
		require.Error(t, r.put(firing))
		busy(true)
	}
	busy(false)
	require.NoError(t, r.put(refusalAlert("Unrelated")))
	r.settle(4)
	require.True(t, row.current.Resolved)
	require.Empty(t, r.active())
}
