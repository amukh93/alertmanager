// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/google/uuid"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const livePath = "/api/v2/internal/whole-publication"
const proofHeader = "X-Oscar-Publication"

var proofFormat = regexp.MustCompile(`^[0-9]{10}\.[0-9a-f]{32}\.[0-9a-f]{64}$`)

type permit struct{ Episode, Actor, Reason string }

func permitID(s string) bool {
	v, err := uuid.Parse(s)
	return err == nil && v != uuid.Nil && v.String() == s
}

// Episode binds a command to this admission, even if a later wait reuses startsAt.
func (r Row) Episode() string {
	return strings.Join([]string{r.Resource, strconv.FormatUint(r.Occurrence, 10), strconv.FormatInt(r.FirstSeen.UnixNano(), 10), strconv.FormatInt(r.Policy.Revision, 10)}, ".")
}

type liveCommand struct {
	Operation string
	Expected  Receipt
	RequestID string
	Digest    string
	Selection *Selection
	Permit    *permit `json:",omitempty"`
}
type liveReply struct {
	Operation string  `json:"operation"`
	Receipt   Receipt `json:"receipt"`
	Allowed   bool    `json:"allowed"`
}

func liveMAC(key []byte, domain, prefix string, body []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("whole-v1 POST " + livePath + " " + domain + "\n" + prefix + "\n"))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func (r *ManagedReceiver) execute(cmd liveCommand) liveReply {
	r.writer.Lock()
	defer r.writer.Unlock()
	current, _, err := r.Status()
	if err != nil {
		return liveReply{Operation: "reconcile"}
	}
	rejected := liveReply{Operation: "rejected"}
	if cmd.Expected.Binding != current.Binding {
		return rejected
	}
	if cmd.Permit != nil && cmd.Operation != "release" {
		return rejected
	}
	switch cmd.Operation {
	case "release":
		p := cmd.Permit
		if p == nil || cmd.Selection != nil || cmd.Digest != "" || cmd.Expected != (Receipt{Binding: current.Binding}) || !permitID(cmd.RequestID) || !permitID(p.Actor) {
			return rejected
		}
		parts := strings.Split(p.Episode, ".")
		if len(parts) != 4 || len(parts[0]) != 64 {
			return rejected
		}
		occurrence, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			return rejected
		}
		rev, err := strconv.ParseInt(parts[3], 10, 64)
		if err != nil {
			return rejected
		}
		c := Release{Key: Key{current.Scope, current.Producer, parts[0]}, Actor: p.Actor, Reason: p.Reason, Episode: p.Episode, Occurrence: occurrence, Revision: rev, Request: cmd.RequestID, Authorized: true}
		if r.receiver.store.release(c, r.receiver.now()) != nil {
			return rejected
		}
	case "status":
		if cmd.Expected != (Receipt{Binding: current.Binding}) || cmd.RequestID != "" || cmd.Digest != "" || cmd.Selection != nil {
			return rejected
		}
	case "preview", "apply":
		if cmd.Selection == nil {
			return rejected
		}
		current, err = r.applyLocked(cmd.Expected.Revision, cmd.RequestID, *cmd.Selection, &cmd.Expected, cmd.Digest, cmd.Operation == "preview")
		if err != nil {
			if r.receiver.policy.Load() == nil {
				return liveReply{Operation: "reconcile"}
			}
			return rejected
		}
	default:
		return rejected
	}
	return liveReply{cmd.Operation, current, r.ceiling == "true"}
}

// PublicationHandler is private to one TLS binding and writer epoch. The caller
// must fence old owners and provision an independent key before mounting.
func (r *ManagedReceiver) PublicationHandler(secret []byte) (http.Handler, error) {
	if len(secret) < 32 || len(secret) > 256 || !bytes.Equal(secret, bytes.TrimSpace(secret)) {
		return nil, ErrInvalid
	}
	key := bytes.Clone(secret)
	slot := make(chan struct{}, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Connection", "close")
		ctl := http.NewResponseController(w)
		start := time.Now()
		if req.TLS == nil || req.ProtoMajor != 1 || req.ProtoMinor != 1 || req.Method != "POST" || req.RequestURI != livePath ||
			len(req.Header.Values(proofHeader)) != 1 || len(req.Header.Values("Content-Encoding")) != 0 ||
			ctl.SetReadDeadline(start.Add(2*time.Second)) != nil || ctl.SetWriteDeadline(start.Add(4*time.Second)) != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		proof := req.Header.Get(proofHeader)
		if !proofFormat.MatchString(proof) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		select {
		case slot <- struct{}{}:
			defer func() { <-slot }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, req.Body, 2<<20))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		stamp, _ := strconv.ParseInt(proof[:10], 10, 64)
		now := time.Now().Unix()
		if stamp < now-30 || stamp > now+30 || !hmac.Equal([]byte(proof[44:]), []byte(liveMAC(key, "request", proof[:43], raw))) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var cmd liveCommand
		if json.Unmarshal(raw, &cmd) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		canonical, err := json.Marshal(cmd)
		if err != nil || !bytes.Equal(raw, canonical) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply, err := json.Marshal(r.execute(cmd))
		if err != nil || len(reply) > 64<<10 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(proofHeader, liveMAC(key, "response", proof, reply))
		_, _ = w.Write(reply)
	}), nil
}
