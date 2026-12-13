// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

func TestBypassWithoutDatabase(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	require.NoError(t, s.Close())
	for _, p := range []Policy{{}, {Seconds: 900}, {CanConfirm: true, Types: TypeFilter{true}}} {
		state, err := s.Observe(e, p, n)
		require.NoError(t, err)
		require.Equal(t, Immediate, state)
	}
}

func TestNoRenewalWrites(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	p := policy()
	p.Seconds = 7200
	e.ValidUntil = n.Add(90 * time.Second)
	_, err := s.Observe(e, p, n)
	require.NoError(t, err)
	writes := s.db.Stats().TxStats.Write
	for i := 1; i < 240; i++ {
		e.Sequence++
		e.ValidUntil = e.ValidUntil.Add(30 * time.Second)
		state, err := s.Observe(e, p, n.Add(time.Duration(i)*30*time.Second))
		require.NoError(t, err)
		require.Equal(t, Pending, state)
	}
	require.Equal(t, writes, s.db.Stats().TxStats.Write)
	require.NoError(t, s.Advance(n.Add(2*time.Hour+time.Nanosecond)))
	e = confirm(t, s, e, n.Add(2*time.Hour+time.Second))
	require.Equal(t, e.Sequence, s.deliveries(t)[0].Sequence)
}

func TestCrashAfterRenewals(t *testing.T) {
	n := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	e := Event{Key: Key{"site", "producer", "cpu"}, Source: Source{"vmalert", true}, Occurrence: 1, Sequence: 1, ValidUntil: n.Add(time.Minute)}
	if path := os.Getenv("QUALIFICATION_CRASH_DB"); path != "" {
		s, err := Open(path, true, 10)
		require.NoError(t, err)
		for i := 0; i <= 28; i++ {
			e.Sequence = uint64(i + 1)
			at := n.Add(time.Duration(i) * 30 * time.Second)
			e.ValidUntil = at.Add(time.Minute)
			_, err = s.Observe(e, policy(), at)
			require.NoError(t, err)
		}
		os.Exit(17)
	}
	path := filepath.Join(t.TempDir(), "crash.db")
	cmd := exec.Command(os.Args[0], "-test.run=^TestCrashAfterRenewals$")
	cmd.Env = append(os.Environ(), "QUALIFICATION_CRASH_DB="+path)
	out, err := cmd.CombinedOutput()
	require.Error(t, err)
	require.Equal(t, 17, cmd.ProcessState.ExitCode(), string(out))
	r, err := openAt(path, false, 10, n.Add(14*time.Minute+30*time.Second))
	require.NoError(t, err)
	defer r.Close()
	require.NoError(t, r.Advance(n.Add(15*time.Minute)))
	require.Empty(t, r.deliveries(t))
	e.Sequence = 30
	e.ValidUntil = n.Add(16 * time.Minute)
	e.Continuous = true
	e.ConfirmedAt = n.Add(15*time.Minute + 10*time.Second)
	state, err := r.Observe(e, Policy{Owner: Pending}, n.Add(15*time.Minute+10*time.Second))
	require.NoError(t, err)
	require.Equal(t, Qualified, state)
	require.Equal(t, n, r.deliveries(t)[0].FirstSeen)
}

func TestNonmatchAtCapacity(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	s.limit = 1
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	before := s.db.Stats().TxStats.Write
	for i := 0; i < 10000; i++ {
		e.Resource = strconv.Itoa(i)
		state, err := s.Observe(e, Policy{}, n)
		require.NoError(t, err)
		require.Equal(t, Immediate, state)
	}
	require.Equal(t, before, s.db.Stats().TxStats.Write)
}

func TestCorruptDeliveryIsolation(t *testing.T) {
	t.Parallel()
	s, e, n := fixture(t)
	_, err := s.Observe(e, policy(), n)
	require.NoError(t, err)
	require.NoError(t, s.Advance(n.Add(16*time.Minute)))
	confirm(t, s, e, n.Add(16*time.Minute))
	require.NoError(t, s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(queue).Put([]byte("!"), []byte("bad")) }))
	out, err := s.Outbox(2)
	require.ErrorIs(t, err, ErrInvalid)
	require.Len(t, out, 1)
	require.Equal(t, e.Key, out[0].Key)
}

func BenchmarkRenew(b *testing.B) {
	for _, name := range []string{"bypass", "held"} {
		b.Run(name, func(b *testing.B) {
			s, err := Open(filepath.Join(b.TempDir(), "sample.db"), true, 10)
			if err != nil {
				b.Fatal(err)
			}
			defer s.Close()
			n := time.Now()
			e := Event{Key: Key{"site", "producer", "cpu"}, Source: Source{"vmalert", true}, Occurrence: 1, Sequence: 1, ValidUntil: n.Add(time.Minute), Payload: make([]byte, 1024)}
			p := policy()
			if name == "bypass" {
				p = Policy{}
			}
			if _, err = s.Observe(e, p, n); err != nil {
				b.Fatal(err)
			}
			before := s.db.Stats().TxStats.Write
			b.ReportAllocs()
			for b.Loop() {
				e.Sequence++
				if _, err = s.Observe(e, p, n); err != nil {
					b.Fatal(err)
				}
			}
			if s.db.Stats().TxStats.Write != before {
				b.Fatal("unexpected renewal writes")
			}
		})
	}
}
