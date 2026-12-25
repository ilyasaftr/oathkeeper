// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package authz_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/oathkeeper/internal"
	"github.com/ory/oathkeeper/pipeline/authn"
	. "github.com/ory/oathkeeper/pipeline/authz"
	"github.com/ory/oathkeeper/rule"
)

// C10: the remote_json -> Keto check must fail closed on oversized or
// hung authorizer responses instead of ignoring the body entirely.
func TestAuthorizerRemoteJSONBounded(t *testing.T) {
	t.Parallel()
	reg := internal.NewRegistry(t)
	a := NewAuthorizerRemoteJSON(reg)

	authorize := func(serverURL, httpClient string) error {
		config := json.RawMessage(fmt.Sprintf(
			`{"remote":%q,"payload":"{}","http_client":%s}`, serverURL, httpClient))
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.dev.klawu.net/", nil)
		require.NoError(t, err)
		return a.Authorize(r, &authn.AuthenticationSession{Subject: "123"}, config, &rule.Rule{})
	}

	t.Run("oversized Keto response fails closed", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, strings.Repeat("x", 8192))
		}))
		defer server.Close()
		err := authorize(server.URL, `{"max_response_bytes":1024}`)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceeds")
	})

	t.Run("hung Keto times out", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(2 * time.Second)
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()
		start := time.Now()
		err := authorize(server.URL, `{"timeout":"100ms","retries":0}`)
		require.Error(t, err)
		assert.Less(t, time.Since(start), 1500*time.Millisecond)
	})

	t.Run("normal Keto allow still passes", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"allowed":true}`)
		}))
		defer server.Close()
		require.NoError(t, authorize(server.URL, `{}`))
	})
}
