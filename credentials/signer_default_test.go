// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package credentials_test

import (
	"fmt"
	"net/url"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	. "github.com/ory/oathkeeper/credentials"
	"github.com/ory/oathkeeper/internal"
	"github.com/ory/oathkeeper/x"
)

func TestSignerDefault(t *testing.T) {
	reg := internal.NewRegistry(t)
	signer := NewSignerDefault(reg)
	verifier := NewVerifierDefault(reg)

	for _, src := range []string{
		"file://../test/stub/jwks-mldsa87.json",
		"file://../test/stub/jwks-mldsa87-single.json",
	} {
		t.Run(fmt.Sprintf("src=%s", src), func(t *testing.T) {
			token, err := signer.Sign(t.Context(), x.ParseURLOrPanic(src), jwt.MapClaims{"sub": "foo"})
			require.NoError(t, err)

			parsed, err := verifier.Verify(t.Context(), token, &ValidationContext{
				Algorithms: []string{AlgorithmMLDSA87},
				KeyURLs:    []url.URL{*x.ParseURLOrPanic(src)},
			})
			require.NoError(t, err)
			require.True(t, parsed.Valid)
		})
	}

	// Classical signing keys fail closed.
	for _, src := range []string{
		"file://../test/stub/jwks-hs.json",
		"file://../test/stub/jwks-rsa-single.json",
		"file://../test/stub/jwks-ecdsa.json",
	} {
		t.Run(fmt.Sprintf("reject src=%s", src), func(t *testing.T) {
			_, err := signer.Sign(t.Context(), x.ParseURLOrPanic(src), jwt.MapClaims{"sub": "foo"})
			require.Error(t, err)
		})
	}
}
