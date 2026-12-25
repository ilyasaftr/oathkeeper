// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package credentials_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ory/x/logrusx"

	"github.com/ory/oathkeeper/credentials"
	"github.com/ory/oathkeeper/internal"
	"github.com/ory/oathkeeper/x"
)

// Item 4: JWKS fetching is bounded (timeout, 1 MiB body cap, max 3
// redirects) via the C10 bounded client, so a hostile or broken
// JWKS endpoint cannot stream unbounded input into the decoder.
func TestFetcherDefaultBounds(t *testing.T) {
	t.Parallel()
	reg := internal.NewRegistry(t)
	_ = logrusx.NewT(t)
	s := credentials.NewFetcherDefault(reg, 5*time.Second, time.Minute)

	t.Run("oversized body is rejected and not cached", func(t *testing.T) {
		t.Parallel()
		// Valid JSON shape padded past the 1 MiB cap.
		body := `{"keys":[{"use":"sig","kty":"oct","kid":"big","k":"` +
			strings.Repeat("A", (1<<20)+1024) + `","alg":"ML-DSA-87"}]}`
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)

		_, err := s.ResolveKey(t.Context(), []url.URL{*x.ParseURLOrPanic(srv.URL)}, "big", "sig")
		require.Error(t, err, "JWKS body over the cap must not resolve a key")
	})

	t.Run("redirect chain beyond the bound is rejected", func(t *testing.T) {
		t.Parallel()
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var n int
			_, _ = fmt.Sscanf(r.URL.Path, "/r%d", &n)
			http.Redirect(w, r, fmt.Sprintf("/r%d", n+1), http.StatusFound)
		}))
		t.Cleanup(srv.Close)

		_, err := s.ResolveKey(t.Context(), []url.URL{*x.ParseURLOrPanic(srv.URL + "/r0")}, "any", "sig")
		require.Error(t, err, "endless JWKS redirects must stop at the bound")
	})

	t.Run("redirect within the bound still resolves", func(t *testing.T) {
		t.Parallel()
		mux := http.NewServeMux()
		mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(sets[0])
		})
		mux.HandleFunc("/old", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/jwks", http.StatusFound)
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)

		key, err := s.ResolveKey(t.Context(), []url.URL{*x.ParseURLOrPanic(srv.URL + "/old")},
			"c61308cc-faef-4b98-99c3-839f513ac296", "sig")
		require.NoError(t, err)
		require.Equal(t, "c61308cc-faef-4b98-99c3-839f513ac296", key.KeyID)
	})
}
