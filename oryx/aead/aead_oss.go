// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package aead

import (
	"crypto/aes"
	"crypto/cipher"

	"github.com/pkg/errors"
)

// New returns an AES-256-GCM AEAD for a 32-byte key. This is the only
// symmetric encryption construction in the CNSA-2.0-aligned profile;
// ChaCha/XChaCha and secretbox are not offered.
func New(key [32]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, errors.Wrap(err, "cannot create AES-256 cipher")
	}
	a, err := cipher.NewGCM(block)
	return a, errors.Wrap(err, "cannot create AES-256-GCM AEAD")
}
