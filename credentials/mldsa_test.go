// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package credentials_test

import (
	"crypto/mldsa"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	. "github.com/ory/oathkeeper/credentials"
	"github.com/ory/oathkeeper/internal"
	"github.com/ory/oathkeeper/x"
)

// TestMLDSA44SignerVerifierRoundTrip covers the id_token mutator signing
// path (AKP JWKS file, ML-DSA-44) and the jwt authenticator verifier.
func TestMLDSA44SignerVerifierRoundTrip(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: priv, KeyID: "mldsa-1", Algorithm: string(jose.MLDSA44), Use: "sig",
	}}}
	raw, err := json.Marshal(set)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "jwks.json")
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	loc := "file://" + path

	reg := internal.NewRegistry(t)
	token, err := NewSignerDefault(reg).Sign(t.Context(), x.ParseURLOrPanic(loc), jwt.MapClaims{
		"sub": "user-1", "iss": "http://oathkeeper:4455", "aud": "klawu-core-api",
		"exp": time.Now().Add(time.Minute).Unix(),
	})
	require.NoError(t, err)
	t.Logf("ML-DSA-44 id_token bytes=%d", len(token))

	verifier := NewVerifierDefault(reg)
	parsed, err := verifier.Verify(t.Context(), token, &ValidationContext{
		Algorithms: []string{string(jose.MLDSA44)},
		Issuers:    []string{"http://oathkeeper:4455"},
		Audiences:  []string{"klawu-core-api"},
		KeyURLs:    []url.URL{*x.ParseURLOrPanic(loc)},
	})
	require.NoError(t, err)
	require.True(t, parsed.Valid)
	sub, err := parsed.Claims.GetSubject()
	require.NoError(t, err)
	require.Equal(t, "user-1", sub)

	// Not allowlisted: must not verify.
	_, err = verifier.Verify(t.Context(), token, &ValidationContext{
		Algorithms: []string{"RS256"},
		KeyURLs:    []url.URL{*x.ParseURLOrPanic(loc)},
	})
	require.Error(t, err)
}
