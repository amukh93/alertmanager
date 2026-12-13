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
	r, server, _ := liveFixture(t, "true")
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	cmd := exec.CommandContext(t.Context(), python, script, server.URL, path)
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, string(output))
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
	cmd := liveCommand{"apply", zero, id, rec.Digest, &sel}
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
	require.NoError(t, r.receiver.store.Close())
	empty := Selection{[]string{}, []string{}, []config.PersistenceRule{}}
	next := uuid.NewString()
	_, disabled, err := prepare(zero.Binding, 2, next, empty)
	require.NoError(t, err)
	require.Equal(t, "reconcile", send(liveCommand{"apply", rec.Receipt, next, disabled.Digest, &empty}, key, 200).Operation)
	require.Equal(t, "reconcile", send(cmd, key, 200).Operation)
}
