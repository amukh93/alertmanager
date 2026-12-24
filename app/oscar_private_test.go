// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"
)

func privateFixture(t *testing.T) (*QualificationListener, *http.Client) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"qualification-native"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	raw, err := x509.MarshalPKCS8PrivateKey(private)
	require.NoError(t, err)
	dir := t.TempDir()
	config := &QualificationListener{Address: freeLoopbackAddr(t), CertFile: filepath.Join(dir, "cert.pem"), KeyFile: filepath.Join(dir, "key.pem")}
	require.NoError(t, os.WriteFile(config.CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	require.NoError(t, os.WriteFile(config.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), 0600))
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
	t.Cleanup(client.CloseIdleConnections)
	client.Timeout = 4 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return config, client
}

func TestAppQualificationPrivateTLS(t *testing.T) {
	listener, client := privateFixture(t)
	c := qualificationFixture(t)
	url := "https://" + listener.Address
	for iteration := range 2 {
		opts := testOptions(t)
		opts.Qualification, opts.QualificationListener = c, listener
		a, err := New(opts)
		require.NoError(t, err)
		t.Cleanup(func() { _ = a.Stop(context.Background()) })
		require.NotContains(t, a.Addrs(), listener.Address)
		require.NoError(t, a.Start())
		require.NoError(t, a.Reload())
		checkPublicationURL(t, a, client, url, c)
		qualificationPage(t, client, url, c.PublisherKey, 401)
		if iteration == 0 {
			req, err := http.NewRequest(http.MethodOptions, url, nil)
			require.NoError(t, err)
			req.URL.Path = "*"
			options, err := client.Do(req)
			require.NoError(t, err)
			options.Body.Close()
			require.Equal(t, http.StatusBadRequest, options.StatusCode)
			now := time.Now().UTC()
			raw, err := json.Marshal([]model.Alert{{Labels: model.LabelSet{"type": "vmalert", "alertname": "cpu", "alertgroup": "infra"}, StartsAt: now, EndsAt: now.Add(time.Hour)}})
			require.NoError(t, err)
			for _, tc := range []struct {
				path, token string
				code        int
			}{
				{"/api/v2/alerts", "bad", 401}, {"/api//v2/alerts", c.Token, 404}, {"/api/v2/alerts?extra", c.Token, 404}, {"/-/reload", c.Token, 404}, {"/api/v2/alerts", c.Token, 200}} {
				req, err := http.NewRequest("POST", url+tc.path, bytes.NewReader(raw))
				require.NoError(t, err)
				req.Header.Set("Authorization", "Bearer "+tc.token)
				res, err := client.Do(req)
				require.NoError(t, err)
				res.Body.Close()
				require.Equal(t, tc.code, res.StatusCode)
				require.Equal(t, 1, res.ProtoMajor)
			}
			res, err := client.Post("http://"+listener.Address+"/api/v2/alerts", "application/json", strings.NewReader("[]"))
			require.NoError(t, err)
			res.Body.Close()
			require.Equal(t, 400, res.StatusCode)
			require.Contains(t, qualificationPage(t, client, url, c.ReadKey, 200), `"pending"`)
		} else {
			require.Contains(t, qualificationPage(t, client, url, c.ReadKey, 200), `"verifying"`)
		}
		client.CloseIdleConnections()
		require.NoError(t, a.Stop(t.Context()))
		assertPrivateReleased(t, listener.Address)
	}
}

func assertPrivateReleased(t *testing.T, address string) {
	t.Helper()
	l, err := net.Listen("tcp", address)
	require.NoError(t, err)
	require.NoError(t, l.Close())
}

func TestAppQualificationPrivateSetup(t *testing.T) {
	c := qualificationFixture(t)
	for _, addr := range []string{"", ":9000", "0.0.0.0:9000", "127.0.0.1:0", "8.8.8.8:9000", "localhost:9000", "[::]:9000", "[::ffff:0.0.0.0]:9000", "[::ffff:8.8.8.8]:9000", "[::1%zone]:9000", "224.0.0.1:9000"} {
		require.Error(t, validateQualificationAddress(addr))
	}
	live, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer live.Close()
	cfg, _ := privateFixture(t)
	for _, kind := range []string{"unenrolled", "missing key", "occupied", "never started", "missing volume"} {
		t.Run(kind, func(t *testing.T) {
			opts := testOptions(t)
			listener := *cfg
			wait := *c
			opts.Qualification, opts.QualificationListener = &wait, &listener
			switch kind {
			case "unenrolled":
				opts.Qualification = nil
			case "missing key":
				listener.KeyFile += ".missing"
			case "occupied":
				listener.Address = live.Addr().String()
			case "missing volume":
				wait.Path += ".missing"
			}
			a, err := New(opts)
			if kind == "occupied" {
				require.Error(t, err)
				require.NotContains(t, err.Error(), listener.Address)
				require.ErrorContains(t, err, "qualification listener bind failed")
			}
			if kind == "never started" || kind == "missing volume" {
				require.NoError(t, err)
				if kind == "missing volume" {
					require.Error(t, a.Start())
					assertPrivateReleased(t, cfg.Address)
				}
				require.NoError(t, a.Stop(t.Context()))
			} else {
				require.Error(t, err)
			}
			assertPrivateReleased(t, cfg.Address)
		})
	}
}

func TestAppQualificationPrivateFailure(t *testing.T) {
	opts := testOptions(t)
	opts.Qualification = qualificationFixture(t)
	opts.QualificationListener, _ = privateFixture(t)
	a, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, a.Stop(context.Background())) })
	require.NoError(t, a.qualification.listener.Close())
	require.NoError(t, a.Start())
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	require.ErrorContains(t, a.serveLoop(ctx), "HTTP listener failed")
}

func TestAppQualificationTLSRedaction(t *testing.T) {
	c, _ := privateFixture(t)
	data := pem.EncodeToMemory(&pem.Block{Type: "SYNTHETIC SENTINEL", Bytes: []byte("test")})
	require.NoError(t, os.WriteFile(c.CertFile, data, 0600))
	err := new(App).setupQualificationListener(c)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "SYNTHETIC SENTINEL")
	require.EqualError(t, err, "qualification TLS certificate or key unavailable or invalid")
}

func TestAppQualificationSender(t *testing.T) {
	python, script := os.Getenv("OSCAR_SCOPE_PYTHON"), os.Getenv("OSCAR_READINESS_SCRIPT")
	if python == "" || script == "" {
		t.Skip("requires paired sender fixture")
	}
	listener, _ := privateFixture(t)
	opts := testOptions(t)
	opts.Qualification = qualificationFixture(t)
	opts.Qualification.SharedNotifier = true
	opts.QualificationListener = listener
	a, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = a.Stop(context.Background()) })
	require.NoError(t, a.Start())
	_, port, err := net.SplitHostPort(listener.Address)
	require.NoError(t, err)
	output, err := exec.CommandContext(t.Context(), python, script, port, listener.CertFile).CombinedOutput()
	require.NoError(t, err, string(output))
}
