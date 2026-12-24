// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package jwksx

import (
	"crypto/mldsa"
	"crypto/x509"

	"github.com/go-jose/go-jose/v4"
	"github.com/gofrs/uuid"
	"github.com/pkg/errors"
)

// GenerateSigningKeys generates a JSON Web Key Set for signing. Only
// ML-DSA-87 keys are generated: Klawu-controlled signing surfaces are
// CNSA-2.0-aligned with no classical or middle parameter-set fallback.
// The bits parameter is retained for call-site compatibility and must be
// zero, as ML-DSA-87 has a fixed key size.
func GenerateSigningKeys(id, alg string, bits int) (*jose.JSONWebKeySet, error) {
	if alg != string(jose.MLDSA87) {
		return nil, errors.Errorf(`jwksx: available algorithms are "%+v" but unknown algorithm was requested: "%s"`, GenerateSigningKeysAvailableAlgorithms(), alg)
	}
	if bits != 0 {
		return nil, errors.Errorf(`jwksx: "%s" does not support arbitrary key length`, alg)
	}
	if id == "" {
		id = uuid.Must(uuid.NewV4()).String()
	}

	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, errors.Wrapf(err, "jwks: unable to generate key")
	}

	return &jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{
			{
				Algorithm:    alg,
				Use:          "sig",
				Key:          key,
				KeyID:        id,
				Certificates: []*x509.Certificate{},
			},
		},
	}, nil
}

// GenerateSigningKeysAvailableAlgorithms lists available algorithms that are supported by GenerateSigningKeys.
func GenerateSigningKeysAvailableAlgorithms() []string {
	return []string{string(jose.MLDSA87)}
}
