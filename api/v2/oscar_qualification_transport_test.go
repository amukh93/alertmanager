// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package v2

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	q "github.com/prometheus/alertmanager/internal/qualification"
)

func TestQualificationTransport(t *testing.T) {
	key := bytes.Repeat([]byte("x"), 32)
	group := []q.Delivery{{ID: "fire"}, {ID: "clear"}}
	for _, mode := range []string{"ok", "redirect", "bad-mac", "wrong-id", "missing", "paired"} {
		t.Run(mode, func(t *testing.T) {
			python, script := os.Getenv("OSCAR_SCOPE_PYTHON"), os.Getenv("OSCAR_TRANSPORT_SCRIPT")
			if mode == "paired" && (python == "" || script == "") {
				t.Skip("requires backend ASGI fixture")
			}
			client := &http.Client{Transport: ownerTransport(func(req *http.Request) (*http.Response, error) {
				require.Empty(t, req.Header.Get("Authorization"))
				require.Equal(t, "http://alertmanager-middleware:9400"+qualificationPath, req.URL.String())
				data, err := io.ReadAll(req.Body)
				require.NoError(t, err)
				signature := req.Header.Get(qualificationHeader + "Signature")
				body := []byte(`["fire","clear"]`)
				if mode == "wrong-id" {
					body = []byte(`["clear","fire"]`)
				}
				proof := qualificationMAC(key, "oscar-receipt-v1", signature, qualificationDigest(body))
				if mode == "paired" {
					headers := map[string]string{}
					for k := range req.Header {
						headers[k] = req.Header.Get(k)
					}
					raw, err := json.Marshal(map[string]any{"headers": headers, "body": data})
					require.NoError(t, err)
					cmd := exec.CommandContext(req.Context(), python, script)
					cmd.Stdin = bytes.NewReader(raw)
					var stderr bytes.Buffer
					cmd.Stderr = &stderr
					out, err := cmd.Output()
					require.NoError(t, err, stderr.String())
					var receipt struct {
						Body  []byte
						Proof string
					}
					require.NoError(t, json.Unmarshal(out, &receipt))
					body, proof = receipt.Body, receipt.Proof
				}
				res := &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body))}
				if mode == "bad-mac" {
					proof = strings.Repeat("0", 64)
				}
				if mode != "missing" {
					res.Header.Set(qualificationHeader+"Receipt", proof)
				}
				if mode == "redirect" {
					res.StatusCode = 307
				}
				return res, nil
			})}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			ids, err := qualificationAcceptor(client, "http", key)(ctx, group)
			if mode == "paired" || mode == "ok" {
				require.NoError(t, err)
				require.Equal(t, []string{"fire", "clear"}, ids)
			} else {
				require.ErrorIs(t, err, q.ErrDelivery)
			}
		})
	}
}

func TestQualificationConstructor(t *testing.T) {
	path := t.TempDir() + "/dedicated"
	for _, size := range []int{0, 31, 257} {
		require.NoError(t, os.WriteFile(path, bytes.Repeat([]byte("x"), size), 0600))
		_, err := NewQualificationAcceptor("http", "", path)
		require.Error(t, err)
	}
	require.NoError(t, os.WriteFile(path, []byte(strings.Repeat("x", 32)+"\n"), 0600))
	accept, err := NewQualificationAcceptor("http", "", path)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = accept(ctx, []q.Delivery{{ID: "fire"}})
	require.ErrorIs(t, err, q.ErrDelivery)
	client, err := newManagedClient("http", "", path)
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("x", 32), client.token)
	count := 0
	client.http.Transport = ownerTransport(func(req *http.Request) (*http.Response, error) {
		count++
		require.Empty(t, req.Header.Values("Authorization"))
		require.Equal(t, "alertmanager-middleware:9400", req.Host)
		return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"https://elsewhere.invalid/"}}, Body: http.NoBody}, nil
	})
	_, err = qualificationAcceptor(client.http, client.scheme, []byte(client.token))(t.Context(), []q.Delivery{{ID: "fire"}})
	require.ErrorIs(t, err, q.ErrDelivery)
	require.Equal(t, 1, count)
}

func TestProjectionReceipt(t *testing.T) {
	key := bytes.Repeat([]byte("d"), 32)
	for _, mode := range []string{"show", "skip", "retire", "missing", "duplicate", "duplicate-proof", "clear-show", "wrong-kind", "unknown", "bad-proof", "bad-receipt", "failed"} {
		t.Run(mode, func(t *testing.T) {
			group := []q.Delivery{{ID: "fire"}}
			decision := "show"
			if mode == "skip" {
				decision = "skip"
			}
			if mode == "retire" {
				decision = "retire"
				group[0].Clear = true
			}
			if mode == "clear-show" {
				group[0].Clear = true
			}
			if mode == "wrong-kind" {
				decision = "retire"
			}
			if mode == "unknown" {
				decision = "other"
			}
			client := &http.Client{Transport: ownerTransport(func(req *http.Request) (*http.Response, error) {
				body := []byte(`["fire"]`)
				sig := req.Header.Get(qualificationHeader + "Signature")
				proof := qualificationMAC(key, "oscar-projection-v1", sig, qualificationDigest(body), decision)
				receipt := qualificationMAC(key, "oscar-receipt-v1", sig, qualificationDigest(body))
				if mode == "bad-proof" {
					proof = receipt
				}
				if mode == "bad-receipt" {
					receipt = proof
				}
				h := http.Header{}
				h.Set(qualificationHeader+"Receipt", receipt)
				if mode != "missing" {
					h.Set(qualificationHeader+"Decision", decision)
					h.Set(qualificationHeader+"Projection", proof)
				}
				if mode == "duplicate-proof" {
					h.Add(qualificationHeader+"Projection", proof)
				}
				if mode == "duplicate" {
					h.Add(qualificationHeader+"Decision", decision)
				}
				return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(bytes.NewReader(body))}, nil
			})}
			calls := 0
			accept := projectingAcceptor(client, "http", key, func(ctx context.Context, d q.Delivery, action string) error {
				calls++
				require.Equal(t, group[0], d)
				require.Equal(t, decision, action)
				if mode == "failed" {
					return q.ErrDelivery
				}
				return nil
			})
			ids, err := accept(t.Context(), group)
			if mode == "show" || mode == "skip" || mode == "retire" {
				require.NoError(t, err)
				require.Equal(t, []string{"fire"}, ids)
				require.Equal(t, 1, calls)
				return
			}
			require.ErrorIs(t, err, q.ErrDelivery)
			require.Empty(t, ids)
			if mode == "failed" {
				require.Equal(t, 1, calls)
			} else {
				require.Zero(t, calls)
			}
		})
	}
}
