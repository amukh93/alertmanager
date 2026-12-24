// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestReceiverScope(t *testing.T) {
	t.Parallel()
	settings := TypeSettings{Included: []string{"vmalert"}, Excluded: []string{"webhook", "smtp", "snmp"}}
	f, err := settings.Compile()
	require.NoError(t, err)
	settings.Included[0] = "smtp"
	for _, src := range []Source{{"webhook", true}, {"smtp", true}, {"snmp", true}, {"unknown", true}, {"", true}, {"vmalert", false}, {"VMALERT", true}, {"problem", true}, {"resolution", true}} {
		s, e, now := fixture(t)
		e.Source = src
		p := policy()
		p.Types = f
		state, err := s.Observe(e, p, now)
		require.NoError(t, err)
		require.Equal(t, Immediate, state, src.Type)
		require.Empty(t, s.rows(t))
		require.Empty(t, s.deliveries(t))
	}
	s, e, now := fixture(t)
	p := policy()
	p.Types = f
	e.Resource = "snmp-exporter"
	state, err := s.Observe(e, p, now)
	require.NoError(t, err)
	require.Equal(t, Pending, state)
	p.Types, err = (TypeSettings{Included: []string{"vmalert"}, Excluded: []string{"vmalert"}}).Compile()
	require.NoError(t, err)
	p.Owner = Pending
	e.Sequence++
	state, err = s.Observe(e, p, now.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, Pending, state)
	e.Clear = true
	e.Sequence++
	state, err = s.Observe(e, p, now.Add(2*time.Minute))
	require.NoError(t, err)
	require.Equal(t, Discarded, state)
	e.Clear = false
	p.Owner = ""
	e.Occurrence++
	state, err = s.Observe(e, p, now.Add(3*time.Minute))
	require.NoError(t, err)
	require.Equal(t, Immediate, state)
	require.Empty(t, s.deliveries(t))
}

func TestSettingsValidation(t *testing.T) {
	t.Parallel()
	for _, settings := range []TypeSettings{{Included: []string{"webhook"}}, {Included: []string{"*"}}, {Excluded: []string{"snmp", "snmp"}}, {Excluded: []string{"mistyped"}}} {
		_, err := settings.Compile()
		require.ErrorIs(t, err, ErrInvalid)
	}
	f, err := (TypeSettings{}).Compile()
	require.NoError(t, err)
	require.False(t, f.Allows(Source{"vmalert", true}))
}
