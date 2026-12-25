// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package helper_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/oathkeeper/helper"
)

func TestBoundedHTTPClientDefaults(t *testing.T) {
	t.Parallel()
	cfg := helper.HTTPClientConfig{}
	timeout, maxBytes, allowPrivate, err := cfg.Resolved()
	require.NoError(t, err)
	assert.Equal(t, 30*time.Second, timeout)
	assert.Equal(t, int64(5<<20), maxBytes)
	assert.True(t, allowPrivate, "internal Keto/Kratos/Hydra endpoints are private by design")
}

func TestBoundedHTTPClientTimeoutAndSizeCap(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			time.Sleep(2 * time.Second)
		}
		_, _ = io.WriteString(w, strings.Repeat("x", 4096))
	}))
	defer srv.Close()

	client, err := helper.NewBoundedHTTPClient(helper.HTTPClientConfig{Timeout: "100ms", MaxResponseBytes: 1024}, nil)
	require.NoError(t, err)

	_, err = client.Get(srv.URL + "/slow")
	require.Error(t, err, "slow upstream must time out")

	res, err := client.Get(srv.URL + "/big")
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	_, err = helper.ReadBoundedBody(res, helper.HTTPClientConfig{MaxResponseBytes: 1024})
	require.Error(t, err, "oversized upstream response must be rejected")
	assert.Contains(t, err.Error(), "exceeds")
}

func TestBoundedHTTPClientPrivateIPControls(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	deny := false
	client, err := helper.NewBoundedHTTPClient(helper.HTTPClientConfig{AllowPrivateIPs: &deny}, nil)
	require.NoError(t, err)

	// Loopback carve-out: internal services on loopback stay reachable.
	res, err := client.Get(srv.URL)
	require.NoError(t, err)
	_ = res.Body.Close()

	// Link-local cloud metadata address is blocked before dialing.
	_, err = client.Get("http://169.254.169.254/latest/meta-data/")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "private")

	// Explicit internal-host carve-out (e.g. Keto) is honored by hostname.
	client, err = helper.NewBoundedHTTPClient(helper.HTTPClientConfig{
		AllowPrivateIPs:     &deny,
		AllowedPrivateHosts: []string{"169.254.169.254"},
		Timeout:             "200ms",
	}, nil)
	require.NoError(t, err)
	_, err = client.Get("http://169.254.169.254/latest/meta-data/")
	if err != nil {
		assert.NotContains(t, err.Error(), "private IP", "carve-out host must not be blocked by the private-IP guard")
	}
}

func TestBoundedHTTPClientValidation(t *testing.T) {
	t.Parallel()
	_, err := helper.NewBoundedHTTPClient(helper.HTTPClientConfig{Timeout: "bogus"}, nil)
	require.Error(t, err)
	_, err = helper.NewBoundedHTTPClient(helper.HTTPClientConfig{MaxResponseBytes: -2}, nil)
	require.Error(t, err)
	neg := -1
	_, err = helper.NewBoundedHTTPClient(helper.HTTPClientConfig{Retries: &neg}, nil)
	require.Error(t, err)
}
