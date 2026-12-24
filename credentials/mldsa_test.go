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

func writeJWKS(t *testing.T, priv *mldsa.PrivateKey, alg jose.SignatureAlgorithm) string {
	t.Helper()
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: priv, KeyID: "mldsa-1", Algorithm: string(alg), Use: "sig",
	}}}
	raw, err := json.Marshal(set)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "jwks.json")
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	return "file://" + path
}

// TestMLDSA87SignerVerifierRoundTrip covers the id_token mutator signing
// path (AKP JWKS file, ML-DSA-87) and the jwt authenticator verifier.
func TestMLDSA87SignerVerifierRoundTrip(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	loc := writeJWKS(t, priv, jose.MLDSA87)

	reg := internal.NewRegistry(t)
	token, err := NewSignerDefault(reg).Sign(t.Context(), x.ParseURLOrPanic(loc), jwt.MapClaims{
		"sub": "user-1", "iss": "http://oathkeeper:4455", "aud": "klawu-core-api",
		"exp": time.Now().Add(time.Minute).Unix(),
	})
	require.NoError(t, err)
	t.Logf("ML-DSA-87 id_token bytes=%d", len(token))

	verifier := NewVerifierDefault(reg)
	parsed, err := verifier.Verify(t.Context(), token, &ValidationContext{
		Algorithms: []string{AlgorithmMLDSA87},
		Issuers:    []string{"http://oathkeeper:4455"},
		Audiences:  []string{"klawu-core-api"},
		KeyURLs:    []url.URL{*x.ParseURLOrPanic(loc)},
	})
	require.NoError(t, err)
	require.True(t, parsed.Valid)
	sub, err := parsed.Claims.GetSubject()
	require.NoError(t, err)
	require.Equal(t, "user-1", sub)

	// Classical or middle-tier algorithms in the validation context are
	// rejected outright, even for a valid ML-DSA-87 token.
	for _, alg := range []string{"RS256", "ES256", "HS256", "ML-DSA-44", "ML-DSA-65"} {
		_, err = verifier.Verify(t.Context(), token, &ValidationContext{
			Algorithms: []string{alg},
			KeyURLs:    []url.URL{*x.ParseURLOrPanic(loc)},
		})
		require.Error(t, err, alg)
	}
}

// TestMLDSA44RejectedEverywhere pins the middle-tier rule: ML-DSA-44 is
// neither signed nor verified, with no historical-evidence exception on
// this surface.
func TestMLDSA44RejectedEverywhere(t *testing.T) {
	priv44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	loc44 := writeJWKS(t, priv44, jose.MLDSA44)
	reg := internal.NewRegistry(t)

	// Signing with an ML-DSA-44 key fails closed.
	_, err = NewSignerDefault(reg).Sign(t.Context(), x.ParseURLOrPanic(loc44), jwt.MapClaims{"sub": "user-1"})
	require.Error(t, err)

	// A well-formed ML-DSA-44 token (signed directly via go-jose, as a
	// legacy issuer would) does not verify, even when the caller
	// allowlists ML-DSA-44.
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.MLDSA44, Key: priv44},
		(&jose.SignerOptions{}).WithHeader("kid", "mldsa-1").WithType("JWT"),
	)
	require.NoError(t, err)
	payload, err := json.Marshal(jwt.MapClaims{
		"sub": "user-1", "exp": time.Now().Add(time.Minute).Unix(),
	})
	require.NoError(t, err)
	obj, err := signer.Sign(payload)
	require.NoError(t, err)
	token44, err := obj.CompactSerialize()
	require.NoError(t, err)

	verifier := NewVerifierDefault(reg)
	for _, algs := range [][]string{{AlgorithmMLDSA87}, {"ML-DSA-44"}, {AlgorithmMLDSA87, "ML-DSA-44"}} {
		_, err = verifier.Verify(t.Context(), token44, &ValidationContext{
			Algorithms: algs,
			KeyURLs:    []url.URL{*x.ParseURLOrPanic(loc44)},
		})
		require.Error(t, err, algs)
	}
}
