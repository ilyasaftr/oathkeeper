// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package credentials

import (
	"context"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/json"
	"net/url"
	"reflect"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/pkg/errors"
	"golang.org/x/crypto/ed25519"
)

var _ Signer = new(DefaultSigner)

type DefaultSigner struct {
	r FetcherRegistry
}

func NewSignerDefault(r FetcherRegistry) *DefaultSigner {
	return &DefaultSigner{r: r}
}

func (s *DefaultSigner) Sign(ctx context.Context, location *url.URL, claims jwt.Claims) (string, error) {
	key, id, err := s.key(ctx, location)
	if err != nil {
		return "", err
	}

	// ML-DSA-44 (RFC 9964 AKP) has no golang-jwt signing method; sign via
	// go-jose, which already parsed the AKP JWKS.
	if key.Algorithm == string(jose.MLDSA44) {
		signer, err := jose.NewSigner(
			jose.SigningKey{Algorithm: jose.MLDSA44, Key: key.Key},
			(&jose.SignerOptions{}).WithHeader("kid", id).WithType("JWT"),
		)
		if err != nil {
			return "", errors.WithStack(err)
		}
		payload, err := json.Marshal(claims)
		if err != nil {
			return "", errors.WithStack(err)
		}
		obj, err := signer.Sign(payload)
		if err != nil {
			return "", errors.WithStack(err)
		}
		return obj.CompactSerialize()
	}

	method := jwt.GetSigningMethod(key.Algorithm)
	if method == nil {
		return "", errors.Errorf(`credentials: signing key "%s" declares unsupported algorithm "%s"`, key.KeyID, key.Algorithm)
	}

	token := jwt.NewWithClaims(method, claims)
	token.Header["kid"] = id

	signed, err := token.SignedString(key.Key)
	if err != nil {
		return "", errors.WithStack(err)
	}

	return signed, nil
}

func (s *DefaultSigner) key(ctx context.Context, location *url.URL) (*jose.JSONWebKey, string, error) {
	keys, err := s.r.CredentialsFetcher().ResolveSets(ctx, []url.URL{*location})
	if err != nil {
		return nil, "", err
	}

	if len(keys) == 0 {
		return nil, "", errors.Errorf("credentials: expected at least one JSON Web Key Set to be returned but got: %d", len(keys))
	}

	var pk jose.JSONWebKey
	var kid string
	for _, key := range keys[0].Keys {
		switch key.Key.(type) {
		case *mldsa.PrivateKey:
			pk = key
		case *mldsa.PublicKey:
			kid = key.KeyID

		case ed25519.PrivateKey:
			pk = key
		case ed25519.PublicKey:
			kid = key.KeyID

		case *ecdsa.PrivateKey:
			pk = key
		case *ecdsa.PublicKey:
			kid = key.KeyID

		case *rsa.PrivateKey:
			pk = key
		case *rsa.PublicKey:
			kid = key.KeyID

		case []byte:
			pk = key
			kid = key.KeyID

		default:
			return nil, "", errors.Errorf("credentials: unknown key type '%s'", reflect.TypeOf(key))
		}

		if pk.Key != nil && kid != "" {
			break
		}
	}

	if pk.KeyID == "" {
		return nil, "", errors.Errorf("credentials: no suitable key could be found")
	}

	if kid == "" {
		kid = pk.KeyID
	}

	return &pk, kid, nil
}
