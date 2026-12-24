// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package main

import (
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualificationAddressSelection(t *testing.T) {
	nic := net.Interface{Index: 2, Flags: net.FlagUp | net.FlagRunning | net.FlagBroadcast}
	loop := net.Interface{Flags: net.FlagLoopback}
	interfaces := []net.Interface{loop, nic}
	var listErr, addrErr error
	var addresses []net.Addr
	calls := 0
	resolve := func(raw string, dynamic bool) (string, error) {
		return qualificationAddress([]byte(raw), dynamic, func() ([]net.Interface, error) { calls++; return interfaces, listErr }, func(n *net.Interface) ([]net.Addr, error) {
			require.Equal(t, nic.Index, n.Index)
			return addresses, addrErr
		})
	}
	const marker = "dynamic-v1:9443"
	got, err := resolve("127.0.0.1:1234\n", false)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1:1234", got)
	_, err = resolve(marker, false)
	require.Error(t, err)
	for _, raw := range []string{"", "dynamic-v1:9443\n", "dynamic-v1:9093", "172.18.0.6:9443", " dynamic-v1:9443"} {
		_, err = resolve(raw, true)
		require.Error(t, err)
	}
	require.Zero(t, calls)
	ip := func(s string) net.Addr { v, n, e := net.ParseCIDR(s); require.NoError(t, e); n.IP = v; return n }
	for _, v := range []string{"172.18.0.6", "10.0.0.15", "192.168.1.30"} {
		addresses = []net.Addr{ip(v + "/24"), ip("fe80::1/64")}
		got, err = resolve(marker, true)
		require.NoError(t, err)
		require.Equal(t, v+":9443", got)
	}
	for _, cidr := range []string{"172.18.0.0/31", "172.18.0.1/31", "172.18.0.255/32"} {
		addresses = []net.Addr{ip(cidr)}
		_, err = resolve(marker, true)
		require.NoError(t, err)
	}
	good := ip("172.18.0.6/16")
	for _, bad := range [][]net.Addr{
		nil, {good, ip("::ffff:169.254.1.1/128")}, {good, ip("::1/128")},
		{ip("172.18.0.255/24")},
		{ip("172.18.0.0/24")},
		{good, good},
		{good, ip("fd00::1/64")},
		{ip("127.0.0.1/8")},
		{ip("169.254.1.1/16")},
		{ip("192.0.2.1/24")},
		{ip("224.0.0.1/24")},
		{ip("::ffff:172.18.0.6/128")},
		{good, ip("2001:db8::1/64")}, {&net.IPAddr{IP: net.IPv4zero}}} {
		addresses = bad
		_, err = resolve(marker, true)
		require.Error(t, err)
	}
	addresses = []net.Addr{good}
	for _, links := range [][]net.Interface{nil, {loop}, {nic, nic}, {nic, {}}, {{Index: 2, Flags: net.FlagUp | net.FlagPointToPoint}}, {{Index: 2}}} {
		interfaces = links
		_, err = resolve(marker, true)
		require.Error(t, err)
	}
	interfaces = []net.Interface{nic}
	addrErr = errors.New("address failure")
	_, err = resolve(marker, true)
	require.Error(t, err)
	listErr, addrErr = addrErr, nil
	_, err = resolve(marker, true)
	require.Error(t, err)
}
