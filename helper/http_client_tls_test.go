// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package helper_test

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/oathkeeper/helper"
)

// mlkemOnlyServer serves HTTPS accepting only pure MLKEM1024 key
// establishment over TLS 1.3, like Keto's native HTTPS listener.
func mlkemOnlyServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, writeCertPEM(t, srv)
}

func writeCertPEM(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	require.NoError(t, os.WriteFile(path, pemBytes, 0o600))
	return path
}

func mlkemPin(caFile string) helper.HTTPClientConfig {
	return helper.HTTPClientConfig{TLS: &helper.HTTPClientTLSConfig{
		CurvePreferences: []string{"MLKEM1024"},
		MinVersion:       "1.3",
		CAFile:           caFile,
	}}
}

func TestHTTPClientTLSPinMLKEM1024Handshake(t *testing.T) {
	t.Parallel()
	srv, caFile := mlkemOnlyServer(t)

	client, err := helper.NewBoundedHTTPClient(mlkemPin(caFile), nil)
	require.NoError(t, err)
	res, err := client.Get(srv.URL)
	require.NoError(t, err, "pinned client must reach an MLKEM1024-only server")
	defer func() { _ = res.Body.Close() }()
	assert.Equal(t, http.StatusOK, res.StatusCode)
	require.NotNil(t, res.TLS)
	assert.Equal(t, tls.MLKEM1024, res.TLS.CurveID)
	assert.Equal(t, uint16(tls.VersionTLS13), res.TLS.Version)
}

func TestHTTPClientTLSNoPinFailsMLKEM1024OnlyServer(t *testing.T) {
	t.Parallel()
	srv, caFile := mlkemOnlyServer(t)

	// CA trust alone is not enough: Go's default client does not offer
	// pure MLKEM1024, so the handshake must fail without the pin.
	client, err := helper.NewBoundedHTTPClient(helper.HTTPClientConfig{
		TLS: &helper.HTTPClientTLSConfig{CAFile: caFile},
	}, nil)
	require.NoError(t, err)
	_, err = client.Get(srv.URL)
	require.Error(t, err, "unpinned client must not reach an MLKEM1024-only server")
}

func TestHTTPClientTLSPinRejectsClassicalOnlyServer(t *testing.T) {
	t.Parallel()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
	srv.StartTLS()
	defer srv.Close()

	client, err := helper.NewBoundedHTTPClient(mlkemPin(writeCertPEM(t, srv)), nil)
	require.NoError(t, err)
	_, err = client.Get(srv.URL)
	require.Error(t, err, "MLKEM1024-pinned client must refuse a classical-only server")
}

func TestHTTPClientTLSPinSystemRoots(t *testing.T) {
	// Not parallel: SSL_CERT_FILE is process-wide. The Keto deployment
	// trusts ca-mldsa87 through SSL_CERT_FILE, with no ca_file in config.
	srv, caFile := mlkemOnlyServer(t)
	t.Setenv("SSL_CERT_FILE", caFile)

	cfg := mlkemPin("")
	client, err := helper.NewBoundedHTTPClient(cfg, nil)
	require.NoError(t, err)
	res, err := client.Get(srv.URL)
	require.NoError(t, err, "pinned client must verify against the system pool (SSL_CERT_FILE)")
	defer func() { _ = res.Body.Close() }()
	assert.Equal(t, http.StatusOK, res.StatusCode)
}

func TestHTTPClientTLSPinComposesWithGuardAndRetryTransport(t *testing.T) {
	t.Parallel()
	srv, caFile := mlkemOnlyServer(t)

	// Private-IP guard on (loopback carve-out) plus the transport the
	// retrying handlers (remote_json, oauth2_introspection, hydrator)
	// install into their resilient client: the pin must survive both
	// layers instead of being dropped by a transport replacement.
	deny := false
	cfg := mlkemPin(caFile)
	cfg.AllowPrivateIPs = &deny
	transport, err := helper.BoundedTransport(cfg)
	require.NoError(t, err)
	wrapped := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		return transport.RoundTrip(req)
	})
	client := &http.Client{Transport: wrapped}
	res, err := client.Get(srv.URL)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	assert.Equal(t, http.StatusOK, res.StatusCode)
	require.NotNil(t, res.TLS)
	assert.Equal(t, tls.MLKEM1024, res.TLS.CurveID)
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestHTTPClientTLSDefaultUnchanged(t *testing.T) {
	t.Parallel()
	client, err := helper.NewBoundedHTTPClient(helper.HTTPClientConfig{}, nil)
	require.NoError(t, err)
	tr, ok := client.Transport.(*http.Transport)
	require.True(t, ok)
	if tr.TLSClientConfig != nil {
		assert.Empty(t, tr.TLSClientConfig.CurvePreferences, "unset tls config must not pin curves")
		assert.Zero(t, tr.TLSClientConfig.MinVersion, "unset tls config must not pin a minimum version")
		assert.Nil(t, tr.TLSClientConfig.RootCAs, "unset tls config must keep default roots")
		assert.False(t, tr.TLSClientConfig.InsecureSkipVerify)
	}
}

func TestHTTPClientTLSValidation(t *testing.T) {
	t.Parallel()
	invalid := map[string]helper.HTTPClientConfig{
		"empty tls block":       {TLS: &helper.HTTPClientTLSConfig{}},
		"unknown curve":         {TLS: &helper.HTTPClientTLSConfig{CurvePreferences: []string{"MLKEM768"}}},
		"lowercase curve":       {TLS: &helper.HTTPClientTLSConfig{CurvePreferences: []string{"mlkem1024"}}},
		"duplicate curve":       {TLS: &helper.HTTPClientTLSConfig{CurvePreferences: []string{"MLKEM1024", "MLKEM1024"}}},
		"empty curve list":      {TLS: &helper.HTTPClientTLSConfig{CurvePreferences: []string{}}},
		"old min version":       {TLS: &helper.HTTPClientTLSConfig{MinVersion: "1.1"}},
		"bogus min version":     {TLS: &helper.HTTPClientTLSConfig{MinVersion: "tls1.3"}},
		"mlkem with tls1.2 min": {TLS: &helper.HTTPClientTLSConfig{CurvePreferences: []string{"MLKEM1024"}, MinVersion: "1.2"}},
	}
	for name, cfg := range invalid {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, _, _, err := cfg.Resolved()
			require.Error(t, err)
			_, err = helper.NewBoundedHTTPClient(cfg, nil)
			require.Error(t, err)
			_, err = helper.BoundedTransport(cfg)
			require.Error(t, err)
		})
	}

	// A bad CA file fails at client build, not at first request.
	_, err := helper.NewBoundedHTTPClient(helper.HTTPClientConfig{
		TLS: &helper.HTTPClientTLSConfig{CAFile: filepath.Join(t.TempDir(), "missing.pem")},
	}, nil)
	require.Error(t, err)

	badPEM := filepath.Join(t.TempDir(), "bad.pem")
	require.NoError(t, os.WriteFile(badPEM, []byte("not a certificate"), 0o600))
	_, err = helper.NewBoundedHTTPClient(helper.HTTPClientConfig{
		TLS: &helper.HTTPClientTLSConfig{CAFile: badPEM},
	}, nil)
	require.Error(t, err)
}

func TestHTTPClientTLSPinFailClosedOnUnpinnableBase(t *testing.T) {
	t.Parallel()
	cfg := mlkemPin("")

	// A custom RoundTripper cannot take a TLSClientConfig; silently
	// returning it would drop the pin, so this must error.
	_, err := helper.NewBoundedHTTPClient(cfg, roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		return nil, http.ErrUseLastResponse
	}))
	require.Error(t, err)

	// A base transport that dials TLS itself ignores TLSClientConfig.
	_, err = helper.NewBoundedHTTPClient(cfg, &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, nil
		},
	})
	require.Error(t, err)

	// InsecureSkipVerify on the base would silently defeat the pin.
	_, err = helper.NewBoundedHTTPClient(cfg, &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test fixture
	})
	require.Error(t, err)
}
