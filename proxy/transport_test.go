// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpstreamTransportTLSConfig(t *testing.T) {
	require.NotNil(t, upstreamTransport.TLSClientConfig)
	assert.Equal(t, uint16(tls.VersionTLS13), upstreamTransport.TLSClientConfig.MinVersion)
	assert.Equal(t, []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}, upstreamTransport.TLSClientConfig.CurvePreferences)
	assert.Nil(t, upstreamTransport.TLSClientConfig.RootCAs)
}

// TestUpstreamTransportMLKEM1024Handshake proves the upstream transport can
// reach a server that only accepts ML-KEM-1024 key establishment, which is
// what the billing and notification upstreams require.
func TestUpstreamTransportMLKEM1024Handshake(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	}
	srv.StartTLS()
	defer srv.Close()

	tr := upstreamTransport.Clone()
	tr.TLSClientConfig = upstreamTransport.TLSClientConfig.Clone()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr.TLSClientConfig.RootCAs = pool
	client := &http.Client{Transport: tr}

	res, err := client.Get(srv.URL)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	assert.Equal(t, http.StatusOK, res.StatusCode)
	require.NotNil(t, res.TLS)
	assert.Equal(t, tls.MLKEM1024, res.TLS.CurveID)
}
