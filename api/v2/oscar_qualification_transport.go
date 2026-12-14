// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package v2

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	q "github.com/prometheus/alertmanager/internal/qualification"
)

const qualificationPath = "/api/v1/internal/native-qualification/accept"
const qualificationHeader = "X-Oscar-Qualification-"

// NewQualificationAcceptor reuses the internal transport settings only. The
// credential is dedicated to one enrolled source and is never sent on the wire.
func NewQualificationAcceptor(scheme, caFile, keyFile string) (q.Accept, error) {
	client, err := newManagedClient(scheme, caFile, keyFile)
	if err != nil {
		return nil, err
	}
	return qualificationAcceptor(client.http, client.scheme, []byte(client.token)), nil
}

// Projection applies a signed decision to the exact supplied occurrence.
// Implementations must be idempotent, fence older episodes and check lease
// expiry on show. A decision never authorizes ordinary dispatch.
type Projection func(context.Context, q.Delivery, string) error

// NewProjectingAcceptor requires durable signed decisions on every response.
func NewProjectingAcceptor(scheme, caFile, keyFile string, project Projection) (q.Accept, error) {
	if project == nil {
		return nil, q.ErrInvalid
	}
	client, err := newManagedClient(scheme, caFile, keyFile)
	if err != nil {
		return nil, err
	}
	return projectingAcceptor(client.http, client.scheme, []byte(client.token), project), nil
}

func qualificationMAC(key []byte, fields ...string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(strings.Join(fields, "\n")))
	return hex.EncodeToString(mac.Sum(nil))
}

func qualificationDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func qualificationAcceptor(client *http.Client, scheme string, key []byte) q.Accept {
	return projectingAcceptor(client, scheme, key, nil)
}

func projectingAcceptor(client *http.Client, scheme string, key []byte, project Projection) q.Accept {
	return func(ctx context.Context, group []q.Delivery) ([]string, error) {
		if len(group) < 1 || len(group) > 2 {
			return nil, q.ErrInvalid
		}
		raw, err := json.Marshal(group)
		if err != nil || len(raw) > 512<<10 {
			return nil, q.ErrInvalid
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, scheme+"://alertmanager-middleware:9400"+qualificationPath, bytes.NewReader(raw))
		if err != nil {
			return nil, q.ErrDelivery
		}
		stamp := strconv.FormatInt(time.Now().Unix(), 10)
		nonce := uuid.NewString()
		signature := qualificationMAC(key, "oscar-qualification-v1", "POST", qualificationPath, stamp, nonce, qualificationDigest(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(qualificationHeader+"Time", stamp)
		req.Header.Set(qualificationHeader+"Nonce", nonce)
		req.Header.Set(qualificationHeader+"Signature", signature)
		resp, err := client.Do(req)
		if err != nil {
			return nil, q.ErrDelivery
		}
		defer resp.Body.Close()
		proof := resp.Header.Values(qualificationHeader + "Receipt")
		if resp.StatusCode != 200 || len(proof) != 1 || len(resp.Header.Values("Content-Encoding")) != 0 {
			return nil, q.ErrDelivery
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1025))
		if err != nil || len(body) > 1024 {
			return nil, q.ErrDelivery
		}
		expected := qualificationMAC(key, "oscar-receipt-v1", signature, qualificationDigest(body))
		if !hmac.Equal([]byte(proof[0]), []byte(expected)) {
			return nil, q.ErrDelivery
		}
		var ids []string
		wanted := make([]string, len(group))
		for i := range group {
			wanted[i] = group[i].ID
		}
		if json.Unmarshal(body, &ids) != nil || !slices.Equal(ids, wanted) || ctx.Err() != nil {
			return nil, q.ErrDelivery
		}
		if project != nil {
			decisions := resp.Header.Values(qualificationHeader + "Decision")
			proofs := resp.Header.Values(qualificationHeader + "Projection")
			if len(decisions) != 1 || len(proofs) != 1 {
				return nil, q.ErrDelivery
			}
			decision := decisions[0]
			last := group[len(group)-1]
			if (last.Clear && decision != "retire") || (!last.Clear && decision != "show" && decision != "skip") {
				return nil, q.ErrDelivery
			}
			mac := qualificationMAC(key, "oscar-projection-v1", signature, qualificationDigest(body), decision)
			if !hmac.Equal([]byte(proofs[0]), []byte(mac)) || project(ctx, last, decision) != nil || ctx.Err() != nil {
				return nil, q.ErrDelivery
			}
		}
		return ids, nil
	}
}
