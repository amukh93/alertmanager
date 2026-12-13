// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

var vmSource = Source{Type: "vmalert", VerifiedScrape: true}

func TestRealVMRefresh(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		file    string
		seconds int
	}{{"vmalert.json", 3}, {"vmalert30.json", 90}} {
		t.Run(tc.file, func(t *testing.T) {
			raw, err := os.ReadFile("testdata/" + tc.file)
			require.NoError(t, err)
			var a []struct {
				VMAlert
				Time    float64
				Blocked bool
			}
			require.NoError(t, json.Unmarshal(raw, &a))
			require.Len(t, a, 7)
			at := func(i int) time.Time { return time.UnixMicro(int64(a[i].Time * 1e6)).UTC() }
			s, e, _ := fixture(t)
			p := policy()
			p.Seconds = tc.seconds
			state, err := s.ObserveVMAlert(e.Key, vmSource, a[0].VMAlert, p, at(0))
			require.NoError(t, err)
			require.Equal(t, Pending, state)
			writes := s.db.Stats().TxStats.Write
			_, err = s.ObserveVMAlert(e.Key, vmSource, a[1].VMAlert, p, at(1))
			require.NoError(t, err)
			require.Equal(t, writes, s.db.Stats().TxStats.Write)
			require.True(t, a[2].Blocked && a[3].Blocked)
			r := restart(t, s, at(3))
			require.NoError(t, r.Advance(at(4)))
			require.Empty(t, r.deliveries(t))
			state, err = r.ObserveVMAlert(e.Key, vmSource, a[4].VMAlert, p, at(4))
			require.NoError(t, err)
			require.Equal(t, Qualified, state)
			require.Equal(t, at(0), r.deliveries(t)[0].FirstSeen)
			_, err = r.ObserveVMAlert(e.Key, vmSource, a[5].VMAlert, p, at(5))
			require.NoError(t, err)
			pair := r.deliveries(t)
			require.Len(t, pair, 2)
			require.True(t, pair[1].Clear)
			for _, d := range pair {
				require.NoError(t, r.Ack(d.ID))
			}
			state, err = r.ObserveVMAlert(e.Key, vmSource, a[6].VMAlert, p, at(6))
			require.NoError(t, err)
			require.Equal(t, Pending, state)
			require.Equal(t, at(6), r.rows(t)[0].FirstSeen)
		})
	}
}

func TestVMRecovery(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"same", "new", "clear", "timeout", "late", "repeat", "older", "twice"} {
		t.Run(mode, func(t *testing.T) {
			s, e, n := fixture(t)
			a := VMAlert{StartsAt: n.Add(-time.Minute), EndsAt: n.Add(2 * time.Minute)}
			_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
			require.NoError(t, err)
			at := n.Add(10 * time.Minute)
			r := restart(t, s, at)
			require.Equal(t, Verifying, r.rows(t)[0].State)
			now := at.Add(30 * time.Second)
			a.EndsAt = now.Add(2 * time.Minute)
			switch mode {
			case "new":
				a.StartsAt = at
			case "older":
				a.StartsAt = n.Add(-2 * time.Minute)
			case "clear":
				a.EndsAt = at
			case "timeout", "twice":
				if mode == "twice" {
					r = restart(t, r, now)
				}
				require.NoError(t, r.Advance(at.Add(2*time.Minute)))
				require.Empty(t, r.rows(t))
				require.Empty(t, r.deliveries(t))
				return
			case "late":
				now = at.Add(2 * time.Minute)
				a.EndsAt = now.Add(time.Minute)
			case "repeat":
				now = n.Add(time.Minute)
				a.EndsAt = n.Add(2 * time.Minute)
			}
			state, err := r.ObserveVMAlert(e.Key, vmSource, a, policy(), now)
			if mode == "older" || mode == "repeat" {
				require.ErrorIs(t, err, ErrStale)
				require.Equal(t, Verifying, r.rows(t)[0].State)
				return
			}
			require.NoError(t, err)
			require.Empty(t, r.deliveries(t))
			if mode == "clear" {
				require.Equal(t, Discarded, state)
				require.Empty(t, r.rows(t))
				return
			}
			require.Equal(t, Pending, state)
			start := n
			if mode == "new" || mode == "late" {
				start = now
			}
			require.Equal(t, start.Add(15*time.Minute), r.rows(t)[0].Deadline)
		})
	}
}

func TestVMNoRefresh(t *testing.T) {
	t.Parallel()
	for _, tick := range []bool{false, true} {
		s, e, n := fixture(t)
		a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Minute)}
		_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
		require.NoError(t, err)
		at := n.Add(17 * time.Minute)
		if tick {
			require.NoError(t, s.Advance(n.Add(16*time.Minute)))
			require.Equal(t, Verifying, s.rows(t)[0].State)
			require.NoError(t, s.Advance(at))
			require.Empty(t, s.rows(t))
		}
		a.EndsAt = at.Add(time.Minute)
		state, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), at)
		require.NoError(t, err)
		require.Equal(t, Pending, state)
		require.Equal(t, at, s.rows(t)[0].FirstSeen)
		require.Empty(t, s.deliveries(t))
	}
}

func TestVMUntrustedNeverWaits(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	require.NoError(t, s.Close())
	for _, src := range []Source{{"webhook", true}, {"smtp", true}, {"snmp", true}, {"vmalert", false}} {
		state, err := s.ObserveVMAlert(e.Key, src, VMAlert{}, policy(), n)
		require.NoError(t, err)
		require.Equal(t, Immediate, state)
	}
}

func TestVMSupersededByBypass(t *testing.T) {
	t.Parallel()
	for _, reason := range []string{"disabled", "critical", "disabled-restart"} {
		s, e, n := fixture(t)
		a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Hour)}
		_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
		require.NoError(t, err)
		if reason == "disabled-restart" {
			s = restart(t, s, n.Add(14*time.Minute))
		}
		next := a
		next.StartsAt = n.Add(14 * time.Minute)
		next.EndsAt = next.StartsAt.Add(2 * time.Minute)
		p := Policy{}
		if reason == "critical" {
			p = policy()
			next.Critical = true
		}
		state, err := s.ObserveVMAlert(e.Key, vmSource, next, p, next.StartsAt)
		require.NoError(t, err)
		require.Equal(t, Immediate, state)
		require.Empty(t, s.rows(t))
		a.EndsAt = a.EndsAt.Add(time.Minute)
		_, err = s.ObserveVMAlert(e.Key, vmSource, a, policy(), n.Add(16*time.Minute))
		require.ErrorIs(t, err, ErrStale)
		require.Empty(t, s.deliveries(t))
	}
}

func TestVMMissingClear(t *testing.T) {
	t.Parallel()
	for _, accepted := range []bool{true, false} {
		s, e, n := fixture(t)
		a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Minute)}
		_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
		require.NoError(t, err)
		at := n.Add(16 * time.Minute)
		a.EndsAt = at.Add(time.Minute)
		_, err = s.ObserveVMAlert(e.Key, vmSource, a, policy(), at)
		require.NoError(t, err)
		if accepted {
			require.NoError(t, s.Ack(s.deliveries(t)[0].ID))
		}
		next := VMAlert{StartsAt: at.Add(time.Minute), EndsAt: at.Add(4 * time.Minute)}
		for range 2 {
			_, err = s.ObserveVMAlert(e.Key, vmSource, next, policy(), at.Add(2*time.Minute))
			var prior *PriorOccurrence
			require.ErrorAs(t, err, &prior)
		}
		out := s.deliveries(t)
		require.True(t, out[len(out)-1].Superseded)
		for _, d := range out {
			require.NoError(t, s.Ack(d.ID))
		}
		state, err := s.ObserveVMAlert(e.Key, vmSource, next, policy(), at.Add(2*time.Minute))
		require.NoError(t, err)
		require.Equal(t, Pending, state)
	}
}

func TestVMKnownDuplicate(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Minute)}
	_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
	require.NoError(t, err)
	a.EndsAt = n.Add(20 * time.Minute)
	state, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n.Add(16*time.Minute))
	require.NoError(t, err)
	require.Equal(t, Qualified, state)
	a.EndsAt = n.Add(21 * time.Minute)
	_, err = s.ObserveVMAlert(e.Key, vmSource, a, policy(), n.Add(17*time.Minute))
	require.NoError(t, err)
	_, err = s.ObserveVMAlert(e.Key, vmSource, a, policy(), n.Add(22*time.Minute))
	require.ErrorIs(t, err, ErrStale)
	require.Len(t, s.deliveries(t), 1)
}

func TestVMPolicyChange(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Minute)}
	_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
	require.NoError(t, err)
	a.EndsAt = n.Add(30 * time.Second)
	state, err := s.ObserveVMAlert(e.Key, vmSource, a, Policy{}, n.Add(31*time.Second))
	require.NoError(t, err)
	require.Equal(t, Discarded, state)
	require.Empty(t, s.rows(t))
}

func TestVMBypassAfterQualification(t *testing.T) {
	t.Parallel()
	for _, ack := range []bool{true, false} {
		for _, reopen := range []bool{true, false} {
			s, e, n := fixture(t)
			a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Minute)}
			_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
			require.NoError(t, err)
			at := n.Add(16 * time.Minute)
			a.EndsAt = at.Add(time.Minute)
			_, err = s.ObserveVMAlert(e.Key, vmSource, a, policy(), at)
			require.NoError(t, err)
			if ack {
				require.NoError(t, s.Ack(s.deliveries(t)[0].ID))
			}
			next := VMAlert{StartsAt: at.Add(time.Minute), EndsAt: at.Add(4 * time.Minute)}
			for range 2 {
				if reopen {
					s = restart(t, s, at.Add(2*time.Minute))
				}
				if ack {
					require.Empty(t, s.rows(t))
				}
				_, err = s.ObserveVMAlert(e.Key, vmSource, next, Policy{}, at.Add(2*time.Minute))
				var prior *PriorOccurrence
				require.ErrorAs(t, err, &prior)
			}
			out := s.deliveries(t)
			require.True(t, out[len(out)-1].Superseded)
			if !ack {
				require.ErrorIs(t, s.Ack(out[1].ID), ErrConflict)
			}
			for _, d := range out {
				require.NoError(t, s.Ack(d.ID))
			}
			state, err := s.ObserveVMAlert(e.Key, vmSource, next, Policy{}, at.Add(2*time.Minute))
			require.NoError(t, err)
			require.Equal(t, Immediate, state)
		}
	}
}

func TestVMExpiredBypass(t *testing.T) {
	t.Parallel()
	for _, advanced := range []bool{false, true} {
		for _, critical := range []bool{false, true} {
			s, e, n := fixture(t)
			a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Minute)}
			_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
			require.NoError(t, err)
			r := restart(t, s, n.Add(time.Minute))
			at := n.Add(3 * time.Minute)
			if advanced {
				require.NoError(t, r.Advance(at))
			}
			a.EndsAt = at.Add(time.Minute)
			p := Policy{}
			if critical {
				p = policy()
				a.Critical = true
			}
			state, err := r.ObserveVMAlert(e.Key, vmSource, a, p, at)
			require.NoError(t, err)
			require.Equal(t, Immediate, state)
			require.Empty(t, r.rows(t))
			require.Empty(t, r.deliveries(t))
		}
	}
}

func TestVMDowntimePastExpiry(t *testing.T) {
	t.Parallel()
	for _, tick := range []bool{false, true} {
		s, e, n := fixture(t)
		a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Minute)}
		_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
		require.NoError(t, err)
		at := n.Add(18 * time.Minute)
		r := restart(t, s, at)
		if tick {
			require.NoError(t, r.Advance(at))
		}
		a.EndsAt = at.Add(time.Minute)
		state, err := r.ObserveVMAlert(e.Key, vmSource, a, Policy{}, at)
		require.NoError(t, err)
		require.Equal(t, Immediate, state)
		require.Empty(t, r.rows(t))
		require.Empty(t, r.deliveries(t))
	}
}

func TestVMUnboundBypassAndLaterClear(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Minute)}
	_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
	require.NoError(t, err)
	later := VMAlert{StartsAt: n.Add(time.Second), EndsAt: n.Add(2 * time.Second)}
	_, err = s.ObserveVMAlert(e.Key, vmSource, later, Policy{}, n.Add(3*time.Second))
	require.ErrorIs(t, err, ErrStale)
	require.Equal(t, n, s.rows(t)[0].StartsAt)
	require.NoError(t, s.Close())
	e.Resource = "unbound"
	state, err := s.ObserveVMAlert(e.Key, vmSource, a, Policy{}, n)
	require.NoError(t, err)
	require.Equal(t, Immediate, state)
}

func TestVMExistingVerificationWindow(t *testing.T) {
	t.Parallel()
	for _, advance := range []bool{false, true} {
		s, e, n := fixture(t)
		a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Minute)}
		_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
		require.NoError(t, err)
		// Model a previously stored unbounded recovery window.
		require.NoError(t, s.db.Update(func(tx *bolt.Tx) error {
			old, err := s.load(tx, e.Key)
			if err != nil {
				return err
			}
			next := old
			next.State = Verifying
			next.VerifyBy = n.Add(20 * time.Minute)
			return s.save(tx, old, next)
		}))
		now := n.Add(18 * time.Minute)
		r := restart(t, s, now)
		require.Equal(t, n.Add(17*time.Minute), r.rows(t)[0].VerifyBy)
		if advance {
			require.NoError(t, r.Advance(now))
		}
		a.EndsAt = now.Add(time.Minute)
		state, err := r.ObserveVMAlert(e.Key, vmSource, a, Policy{}, now)
		require.NoError(t, err)
		require.Equal(t, Immediate, state)
		require.Empty(t, r.rows(t))
		require.Empty(t, r.deliveries(t))
	}
}

func TestVMEligibleAtCutoff(t *testing.T) {
	t.Parallel()
	for _, tick := range []bool{false, true} {
		s, e, n := fixture(t)
		a := VMAlert{StartsAt: n, EndsAt: n.Add(time.Minute)}
		_, err := s.ObserveVMAlert(e.Key, vmSource, a, policy(), n)
		require.NoError(t, err)
		r := restart(t, s, n.Add(16*time.Minute))
		at := n.Add(17 * time.Minute)
		require.Equal(t, at, r.rows(t)[0].VerifyBy)
		if tick {
			require.NoError(t, r.Advance(at))
		}
		a.EndsAt = at.Add(time.Minute)
		state, err := r.ObserveVMAlert(e.Key, vmSource, a, policy(), at)
		require.NoError(t, err)
		require.Equal(t, Pending, state)
		require.Equal(t, at, r.rows(t)[0].FirstSeen)
		require.Empty(t, r.deliveries(t))
	}
}
