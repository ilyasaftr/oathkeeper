// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package credentials

import (
	"context"
	"encoding/json"
	"net/url"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/pkg/errors"
)

var _ Signer = new(DefaultSigner)

type DefaultSigner struct {
	r FetcherRegistry
}

func NewSignerDefault(r FetcherRegistry) *DefaultSigner {
	return &DefaultSigner{r: r}
}

// Sign signs claims with the first ML-DSA-87 private key in the JWKS at
// location. Any other key type or declared algorithm fails closed: the
// id_token mutator is a Klawu-controlled surface and must never emit a
// classical or ML-DSA-44/65 token.
func (s *DefaultSigner) Sign(ctx context.Context, location *url.URL, claims jwt.Claims) (string, error) {
	key, err := s.key(ctx, location)
	if err != nil {
		return "", err
	}

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.MLDSA87, Key: key.Key},
		(&jose.SignerOptions{}).WithHeader("kid", key.KeyID).WithType("JWT"),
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

func (s *DefaultSigner) key(ctx context.Context, location *url.URL) (*jose.JSONWebKey, error) {
	keys, err := s.r.CredentialsFetcher().ResolveSets(ctx, []url.URL{*location})
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.Errorf("credentials: expected at least one JSON Web Key Set to be returned but got: %d", len(keys))
	}

	for _, key := range keys[0].Keys {
		if !IsMLDSA87PrivateKey(key.Key) {
			continue
		}
		if key.Algorithm != "" && key.Algorithm != AlgorithmMLDSA87 {
			return nil, errors.Errorf(`credentials: signing key "%s" declares unsupported algorithm "%s", only %s is allowed`, key.KeyID, key.Algorithm, AlgorithmMLDSA87)
		}
		if key.KeyID == "" {
			return nil, errors.Errorf("credentials: ML-DSA-87 signing key has no kid")
		}
		return &key, nil
	}

	return nil, errors.Errorf("credentials: no ML-DSA-87 signing key could be found")
}
