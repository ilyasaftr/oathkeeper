// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package credentials

import (
	"crypto/mldsa"

	"github.com/go-jose/go-jose/v4"
)

// AlgorithmMLDSA87 is the only JOSE signature algorithm Oathkeeper signs or
// verifies. Oathkeeper controls both ends of its internal JWT surfaces
// (id_token mutator signing, jwt authenticator verification), so the
// CNSA-2.0-aligned profile requires pure ML-DSA-87 with no classical or
// middle parameter-set fallback.
const AlgorithmMLDSA87 = string(jose.MLDSA87)

// IsMLDSA87PublicKey reports whether key is an ML-DSA-87 public key.
func IsMLDSA87PublicKey(key any) bool {
	pub, ok := key.(*mldsa.PublicKey)
	return ok && pub.Parameters() == mldsa.MLDSA87()
}

// IsMLDSA87PrivateKey reports whether key is an ML-DSA-87 private key.
func IsMLDSA87PrivateKey(key any) bool {
	priv, ok := key.(*mldsa.PrivateKey)
	return ok && priv.PublicKey().Parameters() == mldsa.MLDSA87()
}
