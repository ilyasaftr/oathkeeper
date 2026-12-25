// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package authn_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/oathkeeper/internal"
	. "github.com/ory/oathkeeper/pipeline/authn"
)

// Sibling-subdomain session abuse: a page on evil.dev.klawu.net must not be
// able to act with the victim's cookie against api.dev.klawu.net, while the
// real app origin (app.dev.klawu.net, same-site but cross-origin) keeps
// working via csrf.trusted_origins.
func TestAuthenticatorCookieSessionCSRF(t *testing.T) {
	t.Parallel()
	reg := internal.NewRegistry(t)
	pipelineAuthenticator, err := reg.PipelineAuthenticator("cookie_session")
	require.NoError(t, err)

	testServer, _ := makeServer(t, 200, `{"subject": "123", "extra": {}}`)
	cfg := json.RawMessage(fmt.Sprintf(`{
		"check_session_url": "%s",
		"csrf": {"enabled": true, "trusted_origins": ["https://app.dev.klawu.net"]}
	}`, testServer.URL))

	run := func(method string, headers map[string]string) error {
		req := makeRequest(method, "/billing/transfer", "", map[string]string{"ory_kratos_session": "zyx"}, "")
		req.Host = "api.dev.klawu.net"
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		return pipelineAuthenticator.Authenticate(req, new(AuthenticationSession), cfg, nil)
	}

	t.Run("sibling subdomain POST is not responsible", func(t *testing.T) {
		err := run("POST", map[string]string{
			"Origin":         "https://evil.dev.klawu.net",
			"Sec-Fetch-Site": "same-site",
			"Sec-Fetch-Mode": "cors",
		})
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrAuthenticatorNotResponsible), "got %v", err)
	})

	t.Run("cross-site POST without fetch metadata is not responsible", func(t *testing.T) {
		err := run("POST", map[string]string{"Origin": "https://evil.example.com"})
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrAuthenticatorNotResponsible), "got %v", err)
	})

	t.Run("no origin no fetch metadata POST is not responsible", func(t *testing.T) {
		err := run("POST", nil)
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrAuthenticatorNotResponsible), "got %v", err)
	})

	t.Run("trusted app origin POST passes", func(t *testing.T) {
		err := run("POST", map[string]string{
			"Origin":         "https://app.dev.klawu.net",
			"Sec-Fetch-Site": "same-site",
			"Sec-Fetch-Mode": "cors",
		})
		require.NoError(t, err)
	})

	t.Run("same-origin POST passes without trusted origin entry", func(t *testing.T) {
		err := run("POST", map[string]string{
			"Origin":         "https://api.dev.klawu.net",
			"Sec-Fetch-Site": "same-origin",
			"Sec-Fetch-Mode": "cors",
		})
		require.NoError(t, err)
	})

	t.Run("GET navigation passes", func(t *testing.T) {
		err := run("GET", map[string]string{
			"Sec-Fetch-Site": "cross-site",
			"Sec-Fetch-Mode": "navigate",
		})
		require.NoError(t, err)
	})

	t.Run("GET subresource cross-site is not responsible", func(t *testing.T) {
		err := run("GET", map[string]string{
			"Origin":         "https://evil.example.com",
			"Sec-Fetch-Site": "cross-site",
			"Sec-Fetch-Mode": "no-cors",
		})
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrAuthenticatorNotResponsible), "got %v", err)
	})

	t.Run("disabled csrf keeps legacy behaviour", func(t *testing.T) {
		legacy := json.RawMessage(fmt.Sprintf(`{"check_session_url": "%s"}`, testServer.URL))
		req := makeRequest("POST", "/billing/transfer", "", map[string]string{"ory_kratos_session": "zyx"}, "")
		req.Header.Set("Origin", "https://evil.dev.klawu.net")
		err := pipelineAuthenticator.Authenticate(req, new(AuthenticationSession), legacy, nil)
		require.NoError(t, err)
	})

	var _ = http.MethodGet
}
