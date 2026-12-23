// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package api_test

import (
	"crypto/mldsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/x/configx"
	"github.com/ory/x/httprouterx"

	"github.com/ory/oathkeeper/driver/configuration"
	"github.com/ory/oathkeeper/internal"
	"github.com/ory/oathkeeper/rule"
)

func TestCredentialsHandler(t *testing.T) {
	r := internal.NewRegistry(t, configx.SkipValidation(), configx.WithValues(map[string]any{
		configuration.MutatorIDTokenIsEnabled:         true,
		configuration.MutatorIDTokenJWKSURL:           "file://../test/stub/jwks-mldsa87.json",
		configuration.MutatorIDTokenIssuerURL:         "https://example.com",
		configuration.AuthenticatorAnonymousIsEnabled: true,
		configuration.AuthorizerAllowIsEnabled:        true,
	}))

	require.NoError(t, r.RuleRepository().Set(
		t.Context(),
		[]rule.Rule{{
			Match:          &rule.Match{URL: "http://example.com/*"},
			Authenticators: []rule.Handler{{Handler: "anonymous"}},
			Authorizer:     rule.Handler{Handler: "allow"},
			Mutators: []rule.Handler{{
				Handler: "id_token",
				Config: json.RawMessage(`
{
	"jwks_url": "file://../test/stub/jwks-mldsa87-single.json",
	"issuer_url": "https://example.com"
}
`)}}}}),
	)

	router := httprouterx.NewRouter()
	r.CredentialHandler().SetRoutes(router)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)

	res, err := server.Client().Get(server.URL + "/.well-known/jwks.json")
	require.NoError(t, err)
	t.Cleanup(func() { _ = res.Body.Close() })
	require.Equal(t, http.StatusOK, res.StatusCode)

	var j jose.JSONWebKeySet
	require.NoError(t, json.NewDecoder(res.Body).Decode(&j))
	require.Len(t, j.Key("test-mldsa87-1"), 1, "The public key should be broadcasted")
	require.Len(t, j.Key("test-mldsa87-2"), 1, "The public key should be broadcasted")
	require.Len(t, j.Key("test-mldsa87-single"), 1, "The public key generated from the private key should be broadcasted")
	assert.IsType(t, new(mldsa.PublicKey), j.Key("test-mldsa87-1")[0].Key, "Ensure a public key")
	assert.IsType(t, new(mldsa.PublicKey), j.Key("test-mldsa87-single")[0].Key, "Ensure a public key")
	assert.IsType(t, new(mldsa.PublicKey), j.Key("test-mldsa87-2")[0].Key, "Ensure a public key")
	assert.Len(t, j.Keys, 3, "There should not be any unexpected keys")
}
