// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package rule

import (
	"net/http"
	"net/url"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pkg/errors"

	"github.com/ory/herodot"
)

// ErrInvalidRequest is returned when a request path is ambiguous enough
// that different servers could interpret it as different resources. Matching
// fails closed instead of guessing which interpretation an upstream would use.
func ErrInvalidRequest() *herodot.DefaultError {
	return &herodot.DefaultError{
		ErrorField:  "The request is not valid",
		CodeField:   http.StatusBadRequest,
		StatusField: http.StatusText(http.StatusBadRequest),
	}
}

// NormalizePath canonicalizes a raw (still percent-encoded) request path for
// access-rule matching and for forwarding to the upstream.
//
// The path is percent-decoded exactly once and then cleaned, so dot
// segments, duplicate slashes, and encoded dots resolve before matching:
// "/public/%2e%2e/admin" and "//admin" both become "/admin" and therefore
// cannot match a permissive "/public/<**>" rule while an upstream serves the
// admin resource.
//
// Ambiguous encodings are rejected rather than normalized, because upstreams
// disagree on how to interpret them:
//   - encoded separators and delimiters (%2f, %5c, %3f, %23), backslashes,
//     semicolons (matrix parameters), control characters, and invalid UTF-8
//     (including overlong encodings such as %c0%af);
//   - double encoding of structural characters (for example %252e, %252f),
//     which a second decoding pass upstream would turn into a separator or
//     dot segment after matching.
//
// An empty path stays empty, matching the historical behaviour for rules
// that match a bare host.
func NormalizePath(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if !strings.HasPrefix(raw, "/") {
		return "", errors.WithStack(ErrInvalidRequest())
	}
	if strings.ContainsAny(raw, "\\;# ") {
		return "", errors.WithStack(ErrInvalidRequest())
	}

	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return "", errors.WithStack(ErrInvalidRequest())
	}
	if !utf8.ValidString(decoded) {
		return "", errors.WithStack(ErrInvalidRequest())
	}
	for _, r := range decoded {
		if unicode.IsControl(r) || r == '\\' || r == ';' {
			return "", errors.WithStack(ErrInvalidRequest())
		}
		// Unicode look-alikes that some upstreams fold into separators.
		switch r {
		case '⁄', '∕', '╲', '／', '＼':
			return "", errors.WithStack(ErrInvalidRequest())
		}
	}

	// Encoded separators/delimiters in the raw path, and double-encoded
	// structural characters, are ambiguous: reject them.
	for i := 0; i+2 < len(raw); i++ {
		if raw[i] != '%' {
			continue
		}
		b, ok := decodeHexByte(raw[i+1], raw[i+2])
		if !ok {
			return "", errors.WithStack(ErrInvalidRequest())
		}
		if isStructuralByte(b) {
			return "", errors.WithStack(ErrInvalidRequest())
		}
		i += 2
	}
	for i := 0; i+2 < len(decoded); i++ {
		if decoded[i] != '%' {
			continue
		}
		b, ok := decodeHexByte(decoded[i+1], decoded[i+2])
		if !ok {
			// A literal percent sign that does not form an escape, for
			// example from %25zz, is unambiguous.
			continue
		}
		if isStructuralByte(b) || b == '%' || b == '.' {
			return "", errors.WithStack(ErrInvalidRequest())
		}
		i += 2
	}

	return path.Clean(decoded), nil
}

func isStructuralByte(b byte) bool {
	switch b {
	case '/', '\\', '?', '#', ';':
		return true
	}
	return b < 0x20 || b == 0x7f
}

func decodeHexByte(hi, lo byte) (byte, bool) {
	h, ok1 := fromHex(hi)
	l, ok2 := fromHex(lo)
	if !ok1 || !ok2 {
		return 0, false
	}
	return h<<4 | l, true
}

func fromHex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// NormalizeURLPath normalizes u in place using its escaped form, so the
// original percent-encoding is taken into account. After normalization
// RawPath is cleared so the escaped form is derived from the normalized
// path when the request is forwarded upstream.
func NormalizeURLPath(u *url.URL) error {
	normalized, err := NormalizePath(u.EscapedPath())
	if err != nil {
		return err
	}
	u.Path = normalized
	u.RawPath = ""
	return nil
}
