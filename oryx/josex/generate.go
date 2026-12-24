/*-
 * Copyright 2019 Square Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package josex

import (
	"crypto"
	"crypto/mldsa"
	"errors"
	"fmt"

	"github.com/go-jose/go-jose/v4"
)

// NewSigningKey generates an ML-DSA-87 keypair. It is the only signing
// algorithm offered: Klawu-controlled surfaces are CNSA-2.0-aligned with
// no classical or middle parameter-set fallback. The bits parameter must
// be zero, as ML-DSA-87 has a fixed key size.
func NewSigningKey(alg jose.SignatureAlgorithm, bits int) (crypto.PublicKey, crypto.PrivateKey, error) {
	if alg != jose.MLDSA87 {
		return nil, nil, fmt.Errorf("unknown algorithm %s for signing key", alg)
	}
	if bits != 0 {
		return nil, nil, errors.New("invalid key size, ML-DSA-87 does not support arbitrary size")
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, nil, err
	}
	return key.PublicKey(), key, nil
}

// NewEncryptionKey is retained only to fail closed: no classical JOSE
// key-encryption algorithm (RSA/ECDH-ES) is offered in the
// CNSA-2.0-aligned profile.
func NewEncryptionKey(alg jose.KeyAlgorithm, _ int) (crypto.PublicKey, crypto.PrivateKey, error) {
	return nil, nil, fmt.Errorf("unknown algorithm %s for encryption key", alg)
}
