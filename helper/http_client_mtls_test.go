// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package helper_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/oathkeeper/helper"
)

// writeClientCertPair creates a throwaway CA and a client leaf signed
// by it, returning the CA pool for the server plus cert/key paths.
// ECDSA here only exercises the loading/presentation plumbing; the
// deployed leaf is ML-DSA-87 from the internal PKI, loaded through
// the same tls.LoadX509KeyPair path.
func writeClientCertPair(t *testing.T) (*x509.CertPool, string, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "oathkeeper-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "oathkeeper"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caCert, &leafKey.PublicKey, caKey)
	require.NoError(t, err)

	dir := t.TempDir()
	certFile := filepath.Join(dir, "client.crt")
	keyFile := filepath.Join(dir, "client.key")
	require.NoError(t, os.WriteFile(certFile,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o600))
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyFile,
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pool, certFile, keyFile
}

// Item 11: remote_json to Keto must present a client certificate
// while keeping the pure MLKEM1024 pin, so Keto write client_auth
// can later flip from optional to required.
func TestHTTPClientTLSClientCertWithMLKEM1024Pin(t *testing.T) {
	t.Parallel()
	clientCAs, certFile, keyFile := writeClientCertPair(t)

	var peerCN string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			peerCN = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        clientCAs,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	caFile := writeCertPEM(t, srv)

	cfg := mlkemPin(caFile)
	cfg.TLS.CertFile = certFile
	cfg.TLS.KeyFile = keyFile
	client, err := helper.NewBoundedHTTPClient(cfg, nil)
	require.NoError(t, err)
	res, err := client.Get(srv.URL)
	require.NoError(t, err, "client-cert + MLKEM1024-pinned client must reach an mTLS MLKEM1024-only server")
	defer func() { _ = res.Body.Close() }()
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, tls.MLKEM1024, res.TLS.CurveID)
	assert.Equal(t, "oathkeeper", peerCN, "server must see the presented client certificate")

	// Without the pair the same server rejects the handshake.
	anon, err := helper.NewBoundedHTTPClient(mlkemPin(caFile), nil)
	require.NoError(t, err)
	_, err = anon.Get(srv.URL)
	require.Error(t, err, "client without a certificate must be rejected")
}

func TestHTTPClientTLSClientCertValidation(t *testing.T) {
	t.Parallel()
	_, certFile, keyFile := writeClientCertPair(t)

	for name, tlsCfg := range map[string]*helper.HTTPClientTLSConfig{
		"cert without key": {CertFile: certFile},
		"key without cert": {KeyFile: keyFile},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := helper.HTTPClientConfig{TLS: tlsCfg}
			_, _, _, err := cfg.Resolved()
			require.Error(t, err)
			_, err = helper.NewBoundedHTTPClient(cfg, nil)
			require.Error(t, err)
		})
	}

	// Missing or mismatched pair files fail at client build.
	_, err := helper.NewBoundedHTTPClient(helper.HTTPClientConfig{
		TLS: &helper.HTTPClientTLSConfig{
			CertFile: filepath.Join(t.TempDir(), "missing.crt"),
			KeyFile:  keyFile,
		},
	}, nil)
	require.Error(t, err)

	_, otherCert, _ := writeClientCertPair(t)
	_, err = helper.NewBoundedHTTPClient(helper.HTTPClientConfig{
		TLS: &helper.HTTPClientTLSConfig{CertFile: otherCert, KeyFile: keyFile},
	}, nil)
	require.Error(t, err, "mismatched cert/key pair must fail closed at build time")
}
