// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/alertmanager/config"
	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"
)

func liveFixture(t *testing.T, ceiling string) (*ManagedReceiver, *httptest.Server, Receipt) {
	t.Helper()
	s, _, _ := fixture(t)
	zero, err := s.InitializePublication(Binding{"site", "vm", "infra"})
	require.NoError(t, err)
	r := attachTest(t, s, zero, ceiling)
	h, err := r.PublicationHandler([]byte(strings.Repeat("p", 32)))
	require.NoError(t, err)
	server := httptest.NewTLSServer(h)
	t.Cleanup(server.Close)
	return r, server, zero
}

func TestLivePaired(t *testing.T) {
	python, script := os.Getenv("OSCAR_SCOPE_PYTHON"), os.Getenv("OSCAR_PUBLICATION_SCRIPT")
	if python == "" || script == "" {
		t.Skip("requires paired Correlator fixture")
	}
	r, server, zero := liveFixture(t, "true")
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	cmd := exec.CommandContext(t.Context(), python, script, server.URL, path)
	pins := t.TempDir()
	cmd.Env = append(os.Environ(), "OSCAR_TEST_PINS="+pins)
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, string(output))
	target, err := r.receiver.store.InspectPublication()
	require.NoError(t, err)
	for name, expected := range map[string]struct {
		Confirmed Receipt
		Pending   *Receipt
	}{
		"pending": {zero, &target}, "confirmed": {target, nil},
	} {
		raw, err := json.Marshal(expected)
		require.NoError(t, err)
		actual, err := os.ReadFile(filepath.Join(pins, name))
		require.NoError(t, err)
		require.Equal(t, raw, actual)
	}
	now := time.Now().Add(time.Second)
	r.receiver.now = func() time.Time { return now }
	admitted := 0
	r.receiver.submit = func(_ context.Context, _ model.Alert) error { admitted++; return nil }
	post := func(instance string) {
		a := model.Alert{Labels: model.LabelSet{"alertgroup": "infra", "type": "vmalert", "alertname": "cpu", "instance": model.LabelValue(instance)}, StartsAt: now, EndsAt: now.Add(5 * time.Minute)}
		raw, err := json.Marshal([]model.Alert{a})
		require.NoError(t, err)
		req := httptest.NewRequest("POST", "https://receiver/api/v2/alerts", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+strings.Repeat("x", 32))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		require.Equal(t, 200, w.Code)
	}
	post("node-a")
	require.Zero(t, admitted)
	post("other")
	require.Equal(t, 1, admitted)
	require.Len(t, r.receiver.store.rows(t), 1)
}

func TestLiveProtocol(t *testing.T) {
	r, server, zero := liveFixture(t, "true")
	key := bytes.Repeat([]byte("p"), 32)
	sel := scopeSelection()
	id := uuid.NewString()
	_, rec, err := prepare(zero.Binding, 1, id, sel)
	require.NoError(t, err)
	cmd := liveCommand{"apply", zero, id, rec.Digest, &sel, nil}
	send := func(cmd liveCommand, secret []byte, want int) liveReply {
		raw, err := json.Marshal(cmd)
		require.NoError(t, err)
		prefix := fmt.Sprintf("%d.%032x", time.Now().Unix(), 1)
		proof := prefix + "." + liveMAC(secret, "request", prefix, raw)
		req, err := http.NewRequest("POST", server.URL+livePath, bytes.NewReader(raw))
		require.NoError(t, err)
		req.Header.Set(proofHeader, proof)
		resp, err := server.Client().Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, want, resp.StatusCode)
		if want != 200 {
			return liveReply{}
		}
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, liveMAC(secret, "response", proof, body), resp.Header.Get(proofHeader))
		var reply liveReply
		require.NoError(t, json.Unmarshal(body, &reply))
		return reply
	}
	send(cmd, bytes.Repeat([]byte("q"), 32), 403)
	bad := cmd
	bad.Expected.Producer = "wrong"
	require.Equal(t, "rejected", send(bad, key, 200).Operation)
	bad = cmd
	bad.Expected.Digest = strings.Repeat("0", 64)
	require.Equal(t, "rejected", send(bad, key, 200).Operation)
	bad = cmd
	bad.Digest = strings.Repeat("0", 64)
	require.Equal(t, "rejected", send(bad, key, 200).Operation)
	current, _, err := r.Status()
	require.NoError(t, err)
	require.Equal(t, zero, current)
	_, off, _ := liveFixture(t, "false")
	active := server
	server = off
	require.Equal(t, "rejected", send(cmd, key, 200).Operation)
	server = active
	require.Equal(t, "apply", send(cmd, key, 200).Operation)
	require.Equal(t, "apply", send(cmd, key, 200).Operation)
	changed := scopeSelection()
	changed.Rules[0].DurationSeconds++
	_, different, err := prepare(zero.Binding, 1, id, changed)
	require.NoError(t, err)
	require.Equal(t, "rejected", send(liveCommand{"apply", zero, id, different.Digest, &changed, nil}, key, 200).Operation)
	require.NoError(t, r.receiver.store.Close())
	empty := Selection{[]string{}, []string{}, []config.PersistenceRule{}}
	next := uuid.NewString()
	_, disabled, err := prepare(zero.Binding, 2, next, empty)
	require.NoError(t, err)
	require.Equal(t, "reconcile", send(liveCommand{"apply", rec.Receipt, next, disabled.Digest, &empty, nil}, key, 200).Operation)
	require.Equal(t, "reconcile", send(cmd, key, 200).Operation)
}

func TestLiveMalformed(t *testing.T) {
	r, server, zero := liveFixture(t, "true")
	_, err := r.PublicationHandler([]byte("short"))
	require.ErrorIs(t, err, ErrInvalid)
	send := func(raw []byte, stamp int64, modify func(*http.Request), want int) {
		t.Helper()
		req, err := http.NewRequest("POST", server.URL+livePath, bytes.NewReader(raw))
		require.NoError(t, err)
		prefix := fmt.Sprintf("%d.%032x", stamp, 1)
		req.Header.Set(proofHeader, prefix+"."+liveMAC(bytes.Repeat([]byte("p"), 32), "request", prefix, raw))
		if modify != nil {
			modify(req)
		}
		resp, err := server.Client().Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, want, resp.StatusCode)
	}
	now := time.Now().Unix()
	send([]byte("{"), now, nil, 400)
	send([]byte("{}"), now, nil, 400)
	send([]byte(`{"Operation":"apply","Operation":"status"}`), now, nil, 400)
	send([]byte("{}"), now-60, nil, 403)
	send([]byte("{}"), now, func(req *http.Request) { req.Header.Set(proofHeader, "bad") }, 403)
	send([]byte("{}"), now, func(req *http.Request) { req.Header.Add(proofHeader, "bad") }, 403)
	send([]byte("{}"), now, func(req *http.Request) { req.URL.RawQuery = "extra=true" }, 403)
	send(make([]byte, (2<<20)+1), now, nil, 400)
	for _, cmd := range []liveCommand{
		{Operation: "status", Expected: zero},
		{Operation: "apply", Expected: zero},
		{Operation: "delete", Expected: zero},
	} {
		require.Equal(t, "rejected", r.execute(cmd).Operation)
	}
	got, _, err := r.Status()
	require.NoError(t, err)
	require.Equal(t, zero, got)
}

type deadlineRecorder struct{ *httptest.ResponseRecorder }

func (deadlineRecorder) SetReadDeadline(time.Time) error  { return nil }
func (deadlineRecorder) SetWriteDeadline(time.Time) error { return nil }

type pausedReader struct{ started, resume chan struct{} }

func (r pausedReader) Read([]byte) (int, error) {
	close(r.started)
	<-r.resume
	return 0, io.EOF
}

func TestLiveAdmission(t *testing.T) {
	r, _, _ := liveFixture(t, "true")
	h, err := r.PublicationHandler(bytes.Repeat([]byte("p"), 32))
	require.NoError(t, err)
	request := func(minor int, reader io.Reader) int {
		req := httptest.NewRequest("POST", "https://native"+livePath, reader)
		req.RequestURI = livePath
		req.ProtoMinor = minor
		req.Header.Set(proofHeader, fmt.Sprintf("%d.%032x.%064x", time.Now().Unix(), 1, 1))
		w := deadlineRecorder{httptest.NewRecorder()}
		h.ServeHTTP(w, req)
		return w.Code
	}
	paused := pausedReader{make(chan struct{}), make(chan struct{})}
	done := make(chan int, 1)
	go func() { done <- request(1, paused) }()
	select {
	case <-paused.started:
	case <-time.After(3 * time.Second):
		t.Fatal("handler did not begin reading")
	}
	busy := request(1, nil)
	old := request(0, nil)
	close(paused.resume)
	require.Equal(t, 403, <-done)
	require.Equal(t, 503, busy)
	require.Equal(t, 403, old)
}

func TestLiveExpressionBudget(t *testing.T) {
	r, _, zero := liveFixture(t, "true")
	sel := scopeSelection()
	for _, pattern := range []string{"(a{500}b){2}", "node-[0-9]+", "disk{2,}"} {
		sel.Rules[0].Matchers[0].Operator = "=~"
		sel.Rules[0].Matchers[0].Value = pattern
		require.NoError(t, validateExpressions(sel.Rules))
	}
	sel.Rules[0].Matchers[0].Value = "["
	require.ErrorIs(t, validateExpressions(sel.Rules), ErrInvalid)
	sel.Rules[0].Matchers[0].Value = "(" + strings.Repeat("a", 128) + "){1000}"
	_, err := r.Apply(0, uuid.NewString(), sel)
	require.ErrorIs(t, err, ErrCapacity)
	sel = scopeSelection()
	for range 10 {
		rule := scopeSelection().Rules[0]
		rule.ID = uuid.NewString()
		rule.Matchers[0].Operator = "!~"
		rule.Matchers[0].Value = "(abcdefgh){1000}"
		sel.Rules = append(sel.Rules, rule)
	}
	_, err = r.Apply(0, uuid.NewString(), sel)
	require.ErrorIs(t, err, ErrCapacity)
	got, _, err := r.Status()
	require.NoError(t, err)
	require.Equal(t, zero, got)
	persisted, err := r.receiver.store.InspectPublication()
	require.NoError(t, err)
	require.Equal(t, zero, persisted)
}

func TestArchiveDoesNotRemoveOutstandingDelivery(t *testing.T) {
	t.Parallel()
	s, e, now := fixture(t)
	cmd := released(t, s, e, now)
	changed := cmd
	changed.Reason = "different"
	require.ErrorIs(t, s.RetireAudit(changed), ErrConflict)
	require.NoError(t, s.Release(cmd, now))
	require.NoError(t, s.RetireAudit(cmd))
	require.NoError(t, s.RetireAudit(cmd))
	require.ErrorIs(t, s.Release(cmd, now), ErrStale)
	group := s.deliveries(t)
	require.Len(t, group, 1)
	require.Equal(t, &cmd, group[0].Audit)
}

func TestLiveInvalidStartup(t *testing.T) {
	t.Parallel()
	s, _, _ := fixture(t)
	_, err := s.InitializePublication(Binding{})
	require.ErrorIs(t, err, ErrInvalid)
	_, err = Attach(s, Receipt{}, "true", "bad", nil)
	require.ErrorIs(t, err, ErrInvalid)
	_, _, err = prepare(Binding{"s", "vm", "g"}, 1, "", scopeSelection())
	require.ErrorIs(t, err, ErrInvalid)
	_, _, err = prepare(Binding{"s", "vm", "g"}, 1, uuid.NewString(), Selection{[]string{}, []string{}, []config.PersistenceRule{{ID: uuid.NewString(), Name: "name", DurationSeconds: 60}}})
	require.Error(t, err)
	_, err = Open(s.path, true, 1)
	require.Error(t, err)
	_, err = Open(s.path, false, 0)
	require.ErrorIs(t, err, ErrInvalid)
	path := filepath.Join(t.TempDir(), "missing")
	_, err = Open(path, false, 1)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoError(t, os.WriteFile(path, nil, 0600))
	_, err = Open(path, false, 1)
	require.ErrorIs(t, err, ErrInvalid)
}
