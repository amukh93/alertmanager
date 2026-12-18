// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package main

import (
	"bytes"
	"net"
	"net/netip"

	q "github.com/prometheus/alertmanager/internal/qualification"
)

// Resolve only at process startup. Never bind a wildcard or use DNS for the listener.
func qualificationAddress(raw []byte, dynamic bool, list func() ([]net.Interface, error), addrs func(*net.Interface) ([]net.Addr, error)) (string, error) {
	const marker = "dynamic-v1:9443"
	if !dynamic {
		address := string(bytes.TrimSuffix(raw, []byte("\n")))
		if address == marker {
			return "", q.ErrInvalid
		}
		return address, nil
	}
	if string(raw) != marker {
		return "", q.ErrInvalid
	}
	links, err := list()
	if err != nil {
		return "", err
	}
	var link *net.Interface
	for i := range links {
		n := &links[i]
		if n.Flags&net.FlagLoopback != 0 {
			continue
		}
		const required = net.FlagUp | net.FlagRunning | net.FlagBroadcast
		if link != nil || n.Index <= 0 || n.Flags&required != required || n.Flags&net.FlagPointToPoint != 0 {
			return "", q.ErrInvalid
		}
		link = n
	}
	if link == nil {
		return "", q.ErrInvalid
	}
	addresses, err := addrs(link)
	if err != nil {
		return "", err
	}
	var selected netip.Addr
	for _, addr := range addresses {
		network, ok := addr.(*net.IPNet)
		if !ok || network == nil {
			return "", q.ErrInvalid
		}
		ones, bits := network.Mask.Size()
		ip, ok := netip.AddrFromSlice(network.IP)
		if !ok {
			return "", q.ErrInvalid
		}
		if bits == 128 && ip.Is6() && !ip.Is4In6() && ip.IsLinkLocalUnicast() {
			continue
		}
		ip = ip.Unmap()
		if bits != 32 || !ip.Is4() || !ip.IsPrivate() || selected.IsValid() {
			return "", q.ErrInvalid
		}
		// Subnets wider than /31 reserve the first and last addresses.
		subnet := netip.PrefixFrom(ip, ones)
		if ones < 31 && (!subnet.Contains(ip.Prev()) || !subnet.Contains(ip.Next())) {
			return "", q.ErrInvalid
		}
		selected = ip
	}
	if !selected.IsValid() {
		return "", q.ErrInvalid
	}
	return netip.AddrPortFrom(selected, 9443).String(), nil
}
