package hasherx

import (
	"context"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"math"
	"regexp"
	"strings"

	"github.com/pkg/errors"
	"golang.org/x/crypto/pbkdf2"
)

var ErrUnknownHashAlgorithm = errors.New("unknown hash algorithm")

// Compare the given password with the given hash. Only
// PBKDF2-HMAC-SHA-512 hashes are understood; bcrypt/argon2 and weaker
// PBKDF2 digests fail closed.
func Compare(ctx context.Context, password []byte, hash []byte) error {
	if IsPbkdf2Hash(hash) {
		return ComparePbkdf2(ctx, password, hash)
	}
	return errors.WithStack(ErrUnknownHashAlgorithm)
}

func ComparePbkdf2(_ context.Context, password []byte, hash []byte) error {
	p, salt, hash, err := decodePbkdf2Hash(string(hash))
	if err != nil {
		return err
	}
	if p.Algorithm != "sha512" {
		return errors.WithStack(ErrUnknownHashAlgorithm)
	}

	otherHash := pbkdf2.Key(password, salt, int(p.Iterations), int(p.KeyLength), sha512.New)

	if subtle.ConstantTimeCompare(hash, otherHash) == 1 {
		return nil
	}
	return errors.WithStack(ErrMismatchedHashAndPassword)
}

var isPbkdf2Hash = regexp.MustCompile(`^\$pbkdf2-sha512\$`)

func IsPbkdf2Hash(hash []byte) bool {
	return isPbkdf2Hash.Match(hash)
}

// decodePbkdf2Hash decodes PBKDF2 encoded password hash.
// format: $pbkdf2-<digest>$i=<iterations>,l=<length>$<salt>$<hash>
func decodePbkdf2Hash(encodedHash string) (p *PBKDF2Config, salt, hash []byte, err error) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 5 {
		return nil, nil, nil, ErrInvalidHash
	}

	p = new(PBKDF2Config)
	digestParts := strings.SplitN(parts[1], "-", 2)
	if len(digestParts) != 2 {
		return nil, nil, nil, ErrInvalidHash
	}
	p.Algorithm = digestParts[1]

	_, err = fmt.Sscanf(parts[2], "i=%d,l=%d", &p.Iterations, &p.KeyLength)
	if err != nil {
		return nil, nil, nil, err
	}

	salt, err = base64.RawStdEncoding.Strict().DecodeString(parts[3])
	if err != nil {
		return nil, nil, nil, err
	}
	saltLength := uint(len(salt))
	if saltLength > math.MaxUint32 {
		return nil, nil, nil, ErrInvalidHash
	}
	p.SaltLength = uint32(saltLength)

	hash, err = base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil {
		return nil, nil, nil, err
	}
	keyLength := uint(len(hash))
	if keyLength > math.MaxUint32 {
		return nil, nil, nil, ErrInvalidHash
	}
	p.KeyLength = uint32(keyLength)

	return p, salt, hash, nil
}
