package hasherx

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"fmt"

	"github.com/pkg/errors"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	"golang.org/x/crypto/pbkdf2"

	"github.com/ory/x/otelx"
)

type (
	// PBKDF2 is a PBKDF2 hasher.
	PBKDF2 struct {
		c PBKDF2Configurator
	}

	// PBKDF2Config is the configuration for a PBKDF2 hasher.
	PBKDF2Config struct {
		// Algorithm must be sha512 (PBKDF2-HMAC-SHA-512 is the only password
		// hashing construction in the CNSA-2.0-aligned profile).
		Algorithm string
		// Iterations is the number of iterations to use.
		Iterations uint32
		// KeyLength is the length of the salt.
		SaltLength uint32
		// KeyLength is the length of the key.
		KeyLength uint32
	}

	// PBKDF2Configurator is a configurator for a PBKDF2 hasher.
	PBKDF2Configurator interface {
		HasherPBKDF2Config(ctx context.Context) *PBKDF2Config
	}
)

// NewHasherPBKDF2 creates a new PBKDF2 hasher.
func NewHasherPBKDF2(c PBKDF2Configurator) *PBKDF2 {
	return &PBKDF2{c: c}
}

// Generate generates a hash for the given password.
func (h *PBKDF2) Generate(ctx context.Context, password []byte) (hash []byte, err error) {
	ctx, span := otel.GetTracerProvider().Tracer("").Start(ctx, "hash.PBKDF2.Generate")
	defer otelx.End(span, &err)

	conf := h.c.HasherPBKDF2Config(ctx)
	if conf.Algorithm != "" && conf.Algorithm != "sha512" {
		return nil, errors.Errorf("pbkdf2 algorithm %q is not supported; only sha512 is allowed", conf.Algorithm)
	}
	salt := make([]byte, conf.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}

	key := pbkdf2.Key(password, salt, int(conf.Iterations), int(conf.KeyLength), sha512.New)

	var b bytes.Buffer
	if _, err := fmt.Fprintf(
		&b,
		"$pbkdf2-sha512$i=%d,l=%d$%s$%s",
		conf.Iterations,
		conf.KeyLength,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	); err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return nil, errors.WithStack(err)
	}

	return b.Bytes(), nil
}

// Understands checks if the given hash is in the correct format.
func (h *PBKDF2) Understands(hash []byte) bool {
	return IsPbkdf2Hash(hash)
}
